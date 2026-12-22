"""Per-server alert recipients: To the server's own list with the defaults in Cc, else To the defaults."""
from __future__ import annotations

import copy
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from aivid_health.config import DEFAULT_SETTINGS, parse_recipients, validate_settings
from aivid_health.engine import Engine, alert_recipients
from aivid_health.mail import deliver, make_message
from aivid_health.presentation import normalize_settings
from aivid_health.web import create_app
from test_core import Fixture

DEFAULT = ["ops@example.com", "noc@example.com"]


def settings(routes=None):
    value = copy.deepcopy(DEFAULT_SETTINGS)
    value["smtp"].update(enabled=True, host="smtp.example.com", sender="alerts@example.com", recipients=list(DEFAULT),
                         auth="none", security="plain", port=25)
    value["server_recipients"] = routes or {}
    return value


def event(node="server2", kind="open"):
    e = Engine.new_event({"id": node, "name": node}, "cpu_percent", kind, "critical", "high")
    return e


class RoutingTests(unittest.TestCase):
    def test_server_without_recipients_goes_to_the_defaults(self):
        self.assertEqual(alert_recipients(settings(), event()), (DEFAULT, []))
        self.assertEqual(alert_recipients(settings({"server3": ["a@x.com"]}), event()), (DEFAULT, []))

    def test_server_recipients_are_to_and_defaults_are_cc(self):
        to, cc = alert_recipients(settings({"server2": ["team@example.com"]}), event())
        self.assertEqual(to, ["team@example.com"])
        self.assertEqual(cc, DEFAULT)

    def test_an_address_in_both_lists_is_only_in_to(self):
        to, cc = alert_recipients(settings({"server2": ["OPS@example.com"]}), event())
        self.assertEqual(to, ["OPS@example.com"])
        self.assertEqual(cc, ["noc@example.com"])

    def test_test_email_always_goes_to_the_defaults(self):
        self.assertEqual(alert_recipients(settings({"server2": ["team@example.com"]}), event(kind="test")), (DEFAULT, []))

    def test_settings_saved_before_this_change_have_no_routes(self):
        old = copy.deepcopy(DEFAULT_SETTINGS); del old["server_recipients"]
        self.assertEqual(normalize_settings(old)["server_recipients"], {})
        self.assertNotIn("server_recipients", old)
        self.assertEqual(alert_recipients(normalize_settings(old), event()), ([], []))


class ValidationTests(unittest.TestCase):
    def test_parse_recipients(self):
        self.assertEqual(parse_recipients(" a@x.com; b@x.com,\nA@x.com ,, "), ["a@x.com", "b@x.com"])
        self.assertEqual(parse_recipients(""), [])
        self.assertEqual(parse_recipients(None), [])
        for bad in ("not-an-email", "Name <a@x.com>", ["a@x.com", 5], 7):
            with self.assertRaises(ValueError):
                parse_recipients(bad)
        with self.assertRaisesRegex(ValueError, "30"):
            parse_recipients([f"u{i}@x.com" for i in range(31)])

    def test_settings_validation_cleans_routes(self):
        value = validate_settings(settings({"server2": "team@example.com, b@example.com", "server3": ""}))
        self.assertEqual(value["server_recipients"], {"server2": ["team@example.com", "b@example.com"]})
        for bad in ({"server2": ["nope"]}, {"bad id!": ["a@x.com"]}, ["a@x.com"]):
            with self.assertRaises(ValueError):
                validate_settings(settings(bad) if isinstance(bad, dict) else {**settings(), "server_recipients": bad})


class MessageTests(unittest.TestCase):
    def smtp(self, **extra):
        return {**settings()["smtp"], **extra}

    def test_headers_carry_to_and_cc(self):
        m = make_message(event(), self.smtp(recipients=["team@example.com"], cc=DEFAULT), "server1")
        self.assertEqual(m["To"], "team@example.com")
        self.assertEqual(m["Cc"], "ops@example.com, noc@example.com")
        self.assertIsNone(make_message(event(), self.smtp(), "server1")["Cc"])

    def test_every_to_and_cc_address_receives_it_once(self):
        c = MagicMock()
        c.mail.return_value = (250, b"ok"); c.rcpt.return_value = (250, b"ok"); c.data.return_value = (250, b"ok")
        with patch("aivid_health.mail.smtplib.SMTP", return_value=c):
            deliver(event(), self.smtp(recipients=["team@example.com", "ops@example.com"], cc=DEFAULT), "", "server1")
        self.assertEqual([call.args[0] for call in c.rcpt.call_args_list],
                         ["team@example.com", "ops@example.com", "noc@example.com"])


class DispatchTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_dispatch_routes_and_records_recipients(self):
        e = self.engine
        e.leader, e.deadline, e.epoch = "server1", time.monotonic() + 60, 1
        value = validate_settings(settings({"server2": ["team@example.com"]}))
        sent = []
        e.sender = lambda ev, smtp, secret, observer: sent.append((ev["node"], smtp["recipients"], smtp["cc"])) or {"detail": "SMTP accepted"}
        record = self.store.record()
        record["events"] = [event("server2"), event("server3")]
        saved = {"record": record}
        async def replicate(r):
            saved["record"] = copy.deepcopy(r)
            return True
        with patch.object(e, "settings", return_value=value), patch.object(e, "replicate", side_effect=replicate), \
             patch.object(e.store, "record", side_effect=lambda: copy.deepcopy(saved["record"])):
            await e.dispatch()
        self.assertEqual(sent, [("server2", ["team@example.com"], DEFAULT), ("server3", DEFAULT, [])])
        stored = {ev["node"]: ev for ev in saved["record"]["events"]}
        self.assertEqual(stored["server2"]["mail_to"], ["team@example.com"])
        self.assertEqual(stored["server2"]["mail_cc"], DEFAULT)
        self.assertEqual(stored["server3"]["status"], "sent")


class ApiTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_edit_only_recipients_skips_the_directory_change(self):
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
            # Start from SMTP settings that would fail full validation (enabled, no sender):
            # saving a server's recipients must still work and only check the recipient lists.
            broken = copy.deepcopy(DEFAULT_SETTINGS); broken["smtp"]["enabled"] = True
            current = lambda self: normalize_settings(saved["record"]["settings"]) if saved else normalize_settings(copy.deepcopy(broken))
            node = self.config.by_id["server2"]
            body = {"node_id": "server2", "name": node["name"], "url": node["url"], "priority": node["priority"]}
            with patch.object(e, "replicate", side_effect=capture), patch.object(type(e), "settings", current), \
                 patch.object(e.membership, "begin", new=AsyncMock(return_value={"pending": True})) as begin:
                r = await client.post("/api/setup/servers", json={**body, "recipients": "team@example.com; lead@example.com"}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                begin.assert_not_called()
                self.assertEqual(saved["record"]["settings"]["server_recipients"], {"server2": ["team@example.com", "lead@example.com"]})
                status = (await client.get("/api/setup")).json()
                self.assertEqual(status["server_recipients"], {"server2": ["team@example.com", "lead@example.com"]})
                r = await client.post("/api/setup/servers", json={**body, "recipients": "not an email"}, headers=headers)
                self.assertEqual(r.status_code, 400)
                r = await client.post("/api/setup/servers", json={**body, "recipients": ""}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertEqual(saved["record"]["settings"]["server_recipients"], {})
                r = await client.post("/api/setup/servers", json={**body, "name": "Renamed", "recipients": ""}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                begin.assert_called_once()       # a real directory change still goes through membership


if __name__ == "__main__":
    unittest.main()
