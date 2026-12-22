"""SSH service check: probe, confirmation, alert lifecycle, dashboard setting and metrics."""
from __future__ import annotations

import asyncio
import socket
import threading
import time
import unittest
from unittest.mock import patch

import httpx

from aivid_health import prometheus
from aivid_health.collectors import Collector, metrics, ssh_probe
from aivid_health.incidents import resource_label
from aivid_health.web import create_app
from test_core import Fixture, sample


class FakeServer:
    """One-shot TCP server that sends a greeting and records what the client sends."""

    def __init__(self, greeting):
        self.greeting, self.received = greeting, b""
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.sock.accept()
        with conn:
            conn.settimeout(2)
            conn.sendall(self.greeting)
            try:
                while chunk := conn.recv(256):
                    self.received += chunk
            except OSError:
                pass

    def close(self):
        self.thread.join(3)
        self.sock.close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ssh_sample(status, port=22, **extra):
    return {**sample(), "ssh": {"status": status, "port": port, "detail": "test detail"}, **extra}


class ProbeTests(unittest.TestCase):
    def test_ssh_banner_is_ok_and_monitor_identifies_itself(self):
        server = FakeServer(b"SSH-2.0-OpenSSH_9.6 Test\r\n")
        result = ssh_probe("127.0.0.1", server.port)
        server.close()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["detail"], "SSH-2.0-OpenSSH_9.6 Test")
        self.assertTrue(server.received.startswith(b"SSH-2.0-AIVIDHealthMonitor\r\n"))

    def test_lines_before_the_banner_are_allowed(self):
        server = FakeServer(b"Authorized use only\r\nSSH-2.0-Test\r\n")
        result = ssh_probe("127.0.0.1", server.port)
        server.close()
        self.assertEqual(result["status"], "ok")

    def test_other_service_on_the_port_is_an_error(self):
        server = FakeServer(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        result = ssh_probe("127.0.0.1", server.port)
        server.close()
        self.assertEqual(result["status"], "error")
        self.assertIn("not with an SSH banner", result["detail"])

    def test_closed_port_is_an_error(self):
        result = ssh_probe("127.0.0.1", free_port())
        self.assertEqual(result["status"], "error")
        self.assertIn("refused", result["detail"])

    def test_silent_port_times_out(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            started = time.monotonic()
            result = ssh_probe("127.0.0.1", s.getsockname()[1], timeout=0.3)
        self.assertEqual(result["status"], "error")
        self.assertLess(time.monotonic() - started, 2)


class CollectorTests(Fixture, unittest.TestCase):
    def setUp(self): self.setup()
    def tearDown(self):
        asyncio.run(self.engine.close())
        self.teardown()

    def test_target_is_this_servers_cluster_address(self):
        calls = []
        with patch("aivid_health.collectors.ssh_probe", side_effect=lambda h, p: calls.append((h, p)) or {"status": "ok", "detail": "x"}):
            Collector(self.config).ssh()
        self.assertEqual(calls, [("127.0.0.1", 22)])

    def test_one_failed_probe_is_not_reported_two_are(self):
        results = iter([{"status": "ok", "detail": "x"}, {"status": "error", "detail": "refused"},
                        {"status": "error", "detail": "refused"}, {"status": "ok", "detail": "x"}])
        c = Collector(self.config)
        with patch("aivid_health.collectors.ssh_probe", side_effect=lambda h, p: next(results)):
            self.assertEqual(c.ssh()["status"], "ok")
            self.assertEqual(c.ssh()["status"], "ok")       # healthy: cached, not probed again
            c.ssh_at -= 61
            self.assertEqual(c.ssh()["status"], "ok")       # first failure: not reported yet
            self.assertEqual(c.ssh()["status"], "error")    # retried at once and confirmed
            self.assertEqual(c.ssh()["status"], "ok")       # retried at once and recovered

    def test_first_ever_failure_reports_checking(self):
        c = Collector(self.config)
        with patch("aivid_health.collectors.ssh_probe", return_value={"status": "error", "detail": "refused"}):
            self.assertEqual(c.ssh()["status"], "checking")
            self.assertEqual(c.ssh()["status"], "error")

    def test_port_zero_turns_the_check_off(self):
        self.config.data["ssh_port"] = 0
        with patch("aivid_health.collectors.ssh_probe") as probe:
            self.assertEqual(Collector(self.config).ssh()["status"], "disabled")
        probe.assert_not_called()

    def test_only_confirmed_results_become_alert_metrics(self):
        self.assertEqual(metrics(ssh_sample("error"))["ssh"], ("ssh_service", True))
        self.assertEqual(metrics(ssh_sample("ok"))["ssh"], ("ssh_service", False))
        for status in ("checking", "disabled"):
            self.assertNotIn("ssh", metrics(ssh_sample(status)))
        self.assertNotIn("ssh", metrics(sample()))   # older peers send no SSH data

    def test_ssh_incident_opens_once_and_recovers(self):
        e = self.engine
        r = self.store.record()
        def evaluate(status):
            e.sample = ssh_sample(status)
            e.evaluate(r)
        evaluate("error"); evaluate("error")
        self.assertEqual(r["events"], [])
        evaluate("error")
        self.assertEqual([x["kind"] for x in r["events"]], ["open"])
        self.assertEqual(r["events"][0]["severity"], "critical")
        self.assertIn("SSH is not answering", r["events"][0]["detail"])
        self.assertIn("test detail", r["events"][0]["detail"])
        for _ in range(4): evaluate("error")
        self.assertEqual(len(r["events"]), 1)
        evaluate("ok"); evaluate("ok")
        self.assertEqual([x["kind"] for x in r["events"]], ["open", "recovered"])
        self.assertEqual(r["events"][-1]["detail"], "SSH is answering again")
        self.assertEqual(resource_label("ssh"), ("SSH service", ""))

    def test_prometheus_reports_ssh_up(self):
        self.engine.sample = ssh_sample("error", port=2222)
        text = prometheus.render(self.config, self.engine, self.store.record())
        self.assertIn('aivid_ssh_up{', text)
        self.assertIn('port="2222"} 0', text)
        self.engine.sample = ssh_sample("checking")
        self.assertNotIn("aivid_ssh_up{", prometheus.render(self.config, self.engine, self.store.record()))


class SettingTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_dashboard_sets_and_validates_the_ssh_port(self):
        app = create_app(config=self.config, store=self.store, engine=self.engine, start_engine=False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1:18001") as client:
            initial = (self.config.path.parent / "credentials.txt").read_text().split("Initial password: ")[1].splitlines()[0]
            r = await client.post("/api/login", json={"username": "admin", "password": initial})
            await client.post("/api/password", json={"current": initial, "new": "BetterPasswordHere123"},
                              headers={"x-csrf-token": r.json()["csrf"]})
            r = await client.post("/api/login", json={"username": "admin", "password": "BetterPasswordHere123"})
            self.assertEqual(r.status_code, 200, r.text)
            headers = {"x-csrf-token": r.json()["csrf"]}
            status = (await client.get("/api/setup")).json()
            self.assertEqual(status["ssh_port"], 22)
            body = {"gpu_required": False, "metrics_seconds": 30}
            for bad in (-1, 70000, "22", True, 22.5):
                r = await client.post("/api/setup/local", json={**body, "ssh_port": bad}, headers=headers)
                self.assertEqual(r.status_code, 400, bad)
            r = await client.post("/api/setup/local", json={**body, "ssh_port": 2222}, headers=headers)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(self.config.data["ssh_port"], 2222)
            self.assertEqual((await client.get("/api/setup")).json()["ssh_port"], 2222)
            r = await client.post("/api/setup/local", json=body, headers=headers)   # older dashboards omit it
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(self.config.data["ssh_port"], 2222)


if __name__ == "__main__":
    unittest.main()
