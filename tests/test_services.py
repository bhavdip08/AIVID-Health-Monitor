"""Monitored services: per-server TCP ports chosen in Server setup, checked by each server itself."""
from __future__ import annotations

import asyncio
import copy
import socket
import time
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from aivid_health import prometheus
from aivid_health.collectors import Collector, metrics, tcp_probe
from aivid_health.config import DEFAULT_SETTINGS, validate_services, validate_settings
from aivid_health.incidents import resource_label
from aivid_health.presentation import normalize_settings
from aivid_health.web import create_app
from test_core import Fixture, sample


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def services_sample(*items):
    value = sample()
    value["sampled_at"] = time.time() + time.monotonic() % 1  # always newer than the last evaluation
    value["services"] = [{"name": n, "port": p, "status": st, "detail": "test detail"} for n, p, st in items]
    return value


class ValidationTests(unittest.TestCase):
    def test_clean_list(self):
        self.assertEqual(validate_services([{"name": " MySQL ", "port": "3306"}, {"name": "Payments API", "port": 8443}]),
                         [{"name": "MySQL", "port": 3306}, {"name": "Payments API", "port": 8443}])
        self.assertEqual(validate_services(None), [])
        self.assertEqual(validate_services([]), [])

    def test_rejects_bad_entries(self):
        for bad in ([{"name": "", "port": 80}], [{"name": "a/b", "port": 80}], [{"name": "Web", "port": 0}],
                    [{"name": "Web", "port": 70000}], [{"name": "Web", "port": 80}, {"name": "Other", "port": 80}],
                    [{"name": "Web", "port": 80}, {"name": "web", "port": 81}], [{"name": "Web", "port": 80, "x": 1}],
                    "MySQL:3306", [{"name": f"s{i}", "port": 1000 + i} for i in range(21)]):
            with self.assertRaises(ValueError, msg=bad):
                validate_services(bad)

    def test_settings_keep_lists_per_server_and_old_settings_get_none(self):
        value = copy.deepcopy(DEFAULT_SETTINGS)
        value["server_services"] = {"server2": [{"name": "Redis", "port": 6379}], "server3": []}
        self.assertEqual(validate_settings(value)["server_services"], {"server2": [{"name": "Redis", "port": 6379}]})
        old = copy.deepcopy(DEFAULT_SETTINGS); del old["server_services"]
        self.assertEqual(normalize_settings(old)["server_services"], {})


class ProbeTests(unittest.TestCase):
    def test_open_closed_and_silent_ports(self):
        with socket.socket() as listening:
            listening.bind(("127.0.0.1", 0)); listening.listen(4)
            port, closed = listening.getsockname()[1], closed_port()
            started = time.monotonic()
            result = tcp_probe([port, closed], ["127.0.0.1"], timeout=1)
        self.assertEqual(result[port]["status"], "ok")
        self.assertEqual(result[closed]["status"], "error")
        self.assertIn("refused", result[closed]["detail"])
        self.assertLess(time.monotonic() - started, 1.5)

    def test_any_answering_address_counts(self):
        with socket.socket() as listening:
            listening.bind(("127.0.0.1", 0)); listening.listen(4)
            port = listening.getsockname()[1]
            # 192.0.2.1 (TEST-NET) never answers; loopback does.
            result = tcp_probe([port], ["192.0.2.1", "127.0.0.1"], timeout=0.5)
        self.assertEqual(result[port]["status"], "ok")
        self.assertIn("127.0.0.1", result[port]["detail"])


class CollectorTests(Fixture, unittest.TestCase):
    def setUp(self): self.setup()
    def tearDown(self):
        asyncio.run(self.engine.close())
        self.teardown()

    def test_no_services_no_probes(self):
        with patch("aivid_health.collectors.tcp_probe") as probe:
            self.assertEqual(Collector(self.config).check_services(), [])
        probe.assert_not_called()

    def test_failure_is_confirmed_before_it_is_reported(self):
        c = Collector(self.config)
        c.services = [{"name": "MySQL", "port": 3306}]
        answers = iter(["ok", "error", "error", "ok"])
        fake = lambda ports, hosts: {p: {"status": next(answers), "detail": "x"} for p in ports}
        with patch("aivid_health.collectors.tcp_probe", side_effect=fake):
            self.assertEqual(c.check_services()[0]["status"], "ok")
            self.assertEqual(c.check_services()[0]["status"], "ok")      # healthy: cached for a minute
            c.services_at -= 61
            self.assertEqual(c.check_services()[0]["status"], "ok")      # one failure is not reported
            self.assertEqual(c.check_services()[0]["status"], "error")   # retried at once and confirmed
            self.assertEqual(c.check_services()[0]["status"], "ok")
        self.assertEqual(c.check_services()[0]["name"], "MySQL")

    def test_list_change_probes_at_once(self):
        c = Collector(self.config)
        calls = []
        fake = lambda ports, hosts: calls.append(list(ports)) or {p: {"status": "ok", "detail": "x"} for p in ports}
        with patch("aivid_health.collectors.tcp_probe", side_effect=fake):
            c.services = [{"name": "Web", "port": 80}]; c.check_services()
            c.services = [{"name": "Web", "port": 80}, {"name": "Redis", "port": 6379}]; c.check_services()
        self.assertEqual(calls, [[80], [80, 6379]])
        self.assertIn("127.0.0.1", __import__("aivid_health.collectors", fromlist=["x"]).service_hosts(self.config))

    def test_only_confirmed_results_become_alert_metrics(self):
        m = metrics(services_sample(("MySQL", 3306, "error"), ("Redis", 6379, "ok"), ("Web", 80, "checking")))
        self.assertEqual(m["service:MySQL (TCP 3306)"], ("service_down", True))
        self.assertEqual(m["service:Redis (TCP 6379)"], ("service_down", False))
        self.assertNotIn("service:Web (TCP 80)", m)
        self.assertEqual(resource_label("service:MySQL (TCP 3306)"), ("Service", "MySQL (TCP 3306)"))

    def test_incident_opens_recovers_and_closes_when_removed(self):
        e, r = self.engine, self.store.record()
        def evaluate(*items):
            e.sample = services_sample(*items)
            e.evaluate(r)
            time.sleep(0.002)
        for _ in range(3): evaluate(("MySQL", 3306, "error"))
        self.assertEqual([x["kind"] for x in r["events"]], ["open"])
        self.assertIn("MySQL is not answering on TCP port 3306", r["events"][0]["detail"])
        evaluate(("MySQL", 3306, "ok")); evaluate(("MySQL", 3306, "ok"))
        self.assertEqual([x["kind"] for x in r["events"]], ["open", "recovered"])
        self.assertEqual(r["events"][-1]["detail"], "MySQL (TCP 3306) is answering again")
        for _ in range(3): evaluate(("MySQL", 3306, "error"))
        self.assertEqual(r["events"][-1]["kind"], "open")
        evaluate()                                    # taken off the list while down
        self.assertEqual(r["events"][-1]["kind"], "recovered")
        self.assertIn("no longer monitored", r["events"][-1]["detail"])
        evaluate()
        self.assertEqual(len(r["events"]), 4)

    def test_prometheus_reports_service_up(self):
        self.engine.sample = services_sample(("MySQL", 3306, "error"), ("Redis", 6379, "ok"))
        text = prometheus.render(self.config, self.engine, self.store.record())
        self.assertIn('aivid_service_up{', text)
        self.assertRegex(text, r'aivid_service_up\{[^}]*service="MySQL"[^}]*\} 0')
        self.assertRegex(text, r'aivid_service_up\{[^}]*service="Redis"[^}]*\} 1')


class ApiTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_edit_server_saves_its_services(self):
        e = self.engine
        e.leader, e.deadline, e.epoch = "server1", time.monotonic() + 60, 1
        app = create_app(config=self.config, store=self.store, engine=e, start_engine=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1:18001") as client:
            initial = (self.config.path.parent / "credentials.txt").read_text().split("Initial password: ")[1].splitlines()[0]
            r = await client.post("/api/login", json={"username": "admin", "password": initial})
            await client.post("/api/password", json={"current": initial, "new": "BetterPasswordHere123"},
                              headers={"x-csrf-token": r.json()["csrf"]})
            r = await client.post("/api/login", json={"username": "admin", "password": "BetterPasswordHere123"})
            headers = {"x-csrf-token": r.json()["csrf"]}
            saved = {}
            async def capture(record):
                saved["record"] = copy.deepcopy(record)
                return True
            current = lambda self: normalize_settings(saved["record"]["settings"]) if saved else normalize_settings(copy.deepcopy(DEFAULT_SETTINGS))
            node = self.config.by_id["server2"]
            body = {"node_id": "server2", "name": node["name"], "url": node["url"], "priority": node["priority"]}
            services = [{"name": "MySQL", "port": 3306}, {"name": "Payments API", "port": 8443}]
            with patch.object(e, "replicate", side_effect=capture), patch.object(type(e), "settings", current), \
                 patch.object(e.membership, "begin", new=AsyncMock(return_value={"pending": True})) as begin:
                r = await client.post("/api/setup/servers", json={**body, "services": services}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                begin.assert_not_called()
                self.assertEqual(saved["record"]["settings"]["server_services"], {"server2": services})
                self.assertEqual((await client.get("/api/setup")).json()["server_services"], {"server2": services})
                r = await client.post("/api/setup/servers", json={**body, "services": [{"name": "X", "port": 99999}]}, headers=headers)
                self.assertEqual(r.status_code, 400)
                r = await client.post("/api/setup/servers", json={**body, "services": []}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(saved["record"]["settings"]["server_services"], {})
                # The engine hands this server's own list to its collector.
                saved["record"]["settings"]["server_services"] = {"server1": [{"name": "Web", "port": closed_port()}]}
                with patch.object(e.collector, "collect", return_value=sample()):
                    e.sample = None
                    await e.tick()
                self.assertEqual(e.collector.services[0]["name"], "Web")


if __name__ == "__main__":
    unittest.main()
