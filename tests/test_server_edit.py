"""Edit server: every detail, from any dashboard, with a reason whenever a change has to wait."""
from __future__ import annotations

import time
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from aivid_health.config import Config, validate_options
from aivid_health.engine import Engine
from aivid_health.store import Store
from aivid_health.web import create_app
from test_core import Fixture

OPTIONS = {"metrics_seconds": 60, "ssh_port": 2222, "gpu_required": True}


class OptionTests(unittest.TestCase):
    def test_validation(self):
        self.assertEqual(validate_options(OPTIONS), OPTIONS)
        for bad in ({"metrics_seconds": 5}, {"metrics_seconds": True}, {"ssh_port": 70000}, {"ssh_port": "22"}, {"gpu_required": 1}, {"extra": 1}):
            with self.assertRaises(ValueError, msg=bad):
                validate_options({**OPTIONS, **bad})
        with self.assertRaises(ValueError):
            validate_options({"ssh_port": 22})


class EditTests(Fixture, unittest.IsolatedAsyncioTestCase):
    """server1 and server2 run for real and reach each other through signed requests; server3 is off."""

    async def asyncSetUp(self):
        self.setup()
        config2 = Config(self.config.path.parents[1] / "server2/node.json")
        self.store2 = Store(config2.state_dir / "test.sqlite3", 4)
        self.engine2 = Engine(config2, self.store2)
        self.off = {"server3"}
        self.http = {}
        for name, config, store, engine in (("server1", self.config, self.store, self.engine), ("server2", config2, self.store2, self.engine2)):
            app = create_app(config=config, store=store, engine=engine, start_engine=False)
            self.http[name] = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=config.local["url"])
            engine.client = self.Network(self)
        # server2 is the alert sender, as after giving it priority 1.
        self.engine2.leader, self.engine2.deadline, self.engine2.epoch = "server2", time.monotonic() + 60, 1
        self.engine.leader = "server2"
        initial = (self.config.path.parent / "credentials.txt").read_text().split("Initial password: ")[1].splitlines()[0]
        r = await self.http["server1"].post("/api/login", json={"username": "admin", "password": initial})
        await self.http["server1"].post("/api/password", json={"current": initial, "new": "BetterPasswordHere123"}, headers={"x-csrf-token": r.json()["csrf"]})
        r = await self.http["server1"].post("/api/login", json={"username": "admin", "password": "BetterPasswordHere123"})
        self.headers = {"x-csrf-token": r.json()["csrf"]}

    class Network:
        def __init__(self, test): self.test = test
        async def request(self, method, url, **kw):
            node = next(n for n in self.test.nodes if url.startswith(n["url"]))
            if node["id"] in self.test.off:
                raise httpx.ConnectError("off")
            return await self.test.http[node["id"]].request(method, url, **kw)
        async def aclose(self): pass

    async def asyncTearDown(self):
        for client in self.http.values(): await client.aclose()
        await self.engine.close(); await self.engine2.close()
        self.store2.close(); self.teardown()

    async def save(self, node_id, **changes):
        node = self.config.by_id[node_id]
        return await self.http["server1"].post("/api/setup/servers", headers=self.headers, json={
            "node_id": node_id, "name": node["name"], "url": node["url"], "priority": node["priority"], "recipients": "", "services": [], **changes})

    async def test_a_dashboard_that_is_not_the_sender_passes_the_change_on(self):
        with patch.object(self.engine2.membership, "begin", new=AsyncMock(return_value={"pending": True})) as begin:
            r = await self.save("server3", priority=9)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual([n["priority"] for n in begin.call_args.args[0]], [1, 2, 9])

    async def test_options_of_every_running_server_can_be_changed(self):
        for node_id, config in (("server1", self.config), ("server2", self.engine2.config)):
            r = await self.save(node_id, options=OPTIONS)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(config.options, OPTIONS)
        status = (await self.http["server1"].get("/api/setup")).json()
        self.assertEqual(status["nodes"][0]["options"], OPTIONS)
        self.assertEqual(Config(self.config.path).options["ssh_port"], 22)      # kept in the database, not in the file
        self.assertEqual(self.store2.get("config_override")["ssh_port"], 2222)

    async def test_options_work_without_an_alert_sender(self):
        self.engine.leader = None
        self.assertEqual((await self.save("server1", options=OPTIONS)).status_code, 200)
        r = await self.save("server1", name="Renamed")
        self.assertEqual(r.status_code, 400)
        self.assertIn("alert sender", r.text)

    async def test_failures_name_the_server(self):
        r = await self.save("server3", options=OPTIONS)
        self.assertIn("Server 3 is not answering", r.text)
        r = await self.save("server2", name="Renamed")
        self.assertIn("Server 3 is not answering", r.text)
        self.assertFalse(self.engine2.membership.blocked)
        r = await self.save("server3", priority=1)
        self.assertIn("already used by Server 1", r.text)
        self.off.add("server2")
        self.assertIn("Server 2 is not answering", (await self.save("server1", name="Renamed")).text)

    async def test_a_waiting_change_says_who_it_waits_for(self):
        self.off.discard("server3")
        async def ready(node, path, payload=None, timeout=None):
            return {"node_id": node["id"], "certificate": self.config.cert.read_text()}
        with patch.object(self.engine2, "request_node", new=ready):
            await self.engine2.membership.begin([{**n, "priority": n["priority"] + 1} for n in self.engine2.config.nodes])
        self.off.update(("server1", "server3"))
        await self.engine2.membership.progress()
        self.assertTrue(self.engine2.membership.blocked)
        self.assertIn("Server 1 is not answering", self.engine2.membership.status()["error"])

    async def test_an_older_sender_is_explained(self):
        response = httpx.Response(404, request=httpx.Request("POST", "https://x"), json={"detail": "Not Found"})
        with patch.object(self.engine, "request_node", new=AsyncMock(side_effect=httpx.HTTPStatusError("404", request=response.request, response=response))):
            self.assertIn("older build", (await self.save("server1", name="Renamed")).text)

    async def test_peer_routes_need_a_signature_and_never_add_servers(self):
        for path in ("/peer/servers", "/peer/options"):
            self.assertEqual((await self.http["server2"].post(path, json=OPTIONS)).status_code, 401)
        with self.assertRaises(httpx.HTTPStatusError):
            await self.engine.request_node(self.config.by_id["server2"], "/peer/servers", {"pair_code": "x"})


if __name__ == "__main__":
    unittest.main()
