import re
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import httpx
from aivid_health import prometheus
from aivid_health.web import create_app
from aivid_installer.healthctl import metrics_token
from aivid_installer.wizard import configure_local, create_first

SAMPLE = {
    "sampled_at": 1767000000.5, "hostname": "h", "cpu_percent": 12.5, "cpu_count": 8,
    "memory_percent": 40.0, "memory_total_bytes": 16 * 2**30, "memory_available_bytes": 9 * 2**30,
    "swap_percent": 0.0, "uptime_seconds": 3600.0,
    "disks": [{"path": "/", "disk_percent": 55.5, "total_bytes": 10**12, "free_bytes": 4 * 10**11, "status": "ok"},
              {"path": '/data "x"', "disk_percent": None, "status": "error"}],
    "gpu": {"status": "ok", "detail": "", "devices": [
        {"id": "GPU-abc", "name": "NVIDIA A10", "gpu_percent": 77.0, "gpu_memory_percent": 50.0,
         "gpu_temperature": 61.0, "power_watts": 120.5}]},
}
LINE = re.compile(r'^[a-z_]+\{([a-z_]+="(?:[^"\\]|\\.)*",?)*\} -?[0-9.e+]+$')


class MetricsAPITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(); root = Path(self.temp.name)
        self.file, _ = create_first(root / "setup", ["127.0.0.1:18441", "127.0.0.1:18442", "127.0.0.1:18443"])
        configure_local(self.file, input_fn=lambda p, d: "/" if "Disks" in p else "n", password_fn=lambda _: "pw")
        self.app = create_app(self.file, start_engine=False)
        self.app.state.engine.sample = dict(SAMPLE)
        self.app.state.engine.last_tick = time.time()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="https://127.0.0.1:18441")

    async def asyncTearDown(self):
        await self.client.aclose(); await self.app.state.engine.close(); self.app.state.store.close(); self.temp.cleanup()

    def enable(self):
        out = StringIO()
        with redirect_stdout(out):
            metrics_token(conf_dir=self.file.parent)
        return out.getvalue().splitlines()[1]

    async def test_disabled_by_default(self):
        self.assertFalse((self.file.parent / prometheus.TOKEN_FILE).exists())
        self.assertEqual((await self.client.get("/metrics")).status_code, 404)

    async def test_token_required_and_only_digest_stored(self):
        token = self.enable()
        stored = (self.file.parent / prometheus.TOKEN_FILE).read_text()
        self.assertNotIn(token, stored)
        self.assertEqual((self.file.parent / prometheus.TOKEN_FILE).stat().st_mode & 0o777, 0o640)
        self.assertEqual((await self.client.get("/metrics")).status_code, 401)
        bad = await self.client.get("/metrics", headers={"Authorization": "Bearer wrong"})
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(bad.headers["www-authenticate"], "Bearer")
        ok = await self.client.get("/metrics", headers={"Authorization": "Bearer " + token})
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(ok.headers["content-type"].startswith("text/plain; version=0.0.4"))
        self.assertEqual(ok.headers["cache-control"], "no-store")

    async def test_rotation_and_disable_need_no_restart(self):
        first = self.enable(); second = self.enable()
        self.assertEqual((await self.client.get("/metrics", headers={"Authorization": "Bearer " + first})).status_code, 401)
        self.assertEqual((await self.client.get("/metrics", headers={"Authorization": "Bearer " + second})).status_code, 200)
        with redirect_stdout(StringIO()):
            metrics_token(disable=True, conf_dir=self.file.parent)
        self.assertEqual((await self.client.get("/metrics", headers={"Authorization": "Bearer " + second})).status_code, 404)

    async def test_exposition_content(self):
        token = self.enable()
        text = (await self.client.get("/metrics", headers={"Authorization": "Bearer " + token})).text
        node = self.app.state.engine.config.node_id
        for expected in (
            f'aivid_cpu_percent{{node="{node}",',
            'aivid_memory_total_bytes{', ' 17179869184',
            'aivid_disk_percent{', 'path="/"} 55.5',
            'aivid_disk_read_error{', 'path="/data \\"x\\""} 1',
            'aivid_gpu_utilization_percent{', 'gpu_uuid="GPU-abc",gpu_name="NVIDIA A10"} 77.0',
            'aivid_gpu_power_watts{', 'aivid_gpu_status{', 'status="ok"} 1',
            'aivid_sample_timestamp_seconds{', '} 1767000000.5',
            'aivid_open_incidents{', 'severity="critical"}', 'aivid_peer_up{', 'aivid_build_info{',
        ):
            self.assertIn(expected, text)
        for line in text.splitlines():
            if not line.startswith("#"):
                self.assertRegex(line, LINE)
        names = [l.split()[2] for l in text.splitlines() if l.startswith("# TYPE")]
        self.assertEqual(len(names), len(set(names)))


class TokenTests(unittest.TestCase):
    def test_authorized_parsing(self):
        token, digest = prometheus.new_token()
        self.assertTrue(prometheus.authorized(digest, "Bearer " + token))
        self.assertTrue(prometheus.authorized(digest, "bearer  " + token + " "))
        for header in (None, "", token, "Basic " + token, "Bearer ", "Bearer " + token + "x"):
            self.assertFalse(prometheus.authorized(digest, header), header)

    def test_corrupt_token_file_disables(self):
        with tempfile.TemporaryDirectory() as temp:
            class C: path = Path(temp) / "node.json"
            (Path(temp) / prometheus.TOKEN_FILE).write_text("not-a-digest\n")
            self.assertIsNone(prometheus.stored_digest(C))


if __name__ == "__main__":
    unittest.main()
