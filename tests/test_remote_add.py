"""Adding a server from the dashboard: install over SSH, then pair (with a fake SSH session)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from aivid_health.membership import canonical
from aivid_health.remote import PAIR_COMMAND, RemoteError, RemoteJobs, as_admin, key_fingerprint, validate_target
from aivid_health.web import create_app, password_hash
from test_core import Fixture

PAIR = "AIVID2.example-pairing-code"
LOGIN = {"username": "admin", "password_hash": password_hash("SamePasswordAsMain1")}


def target(**extra):
    return validate_target({"host": "10.0.0.9", "ssh_port": 22, "username": "ubuntu", "password": "ssh-pass", **extra})


class FakeSession:
    """Records commands; answers like an Ubuntu server with sudo."""

    def __init__(self, installed=False, fail_on=None, pair=PAIR):
        self.installed, self.fail_on, self.pair = installed, fail_on, pair
        self.commands, self.uploads, self.closed = [], [], False
        self.fingerprint, self.key_type = "SHA256:" + "A" * 43, "ssh-ed25519"

    def __call__(self, host, port, username, password, expected=None):
        self.connected = (host, port, username, password, expected)
        return self

    def run(self, command, stdin=b"", timeout=60):
        self.commands.append((command, stdin))
        if self.fail_on and self.fail_on in command:
            return 1, "", "Installation needs attention: disk full"
        if command.startswith("cat /etc/os-release"):
            return 0, 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n\nx86_64\n', ""
        if "test -e /etc/aivid-health/node.json" in command:
            return 0, "installed\n" if self.installed else "fresh\n", ""
        if command.startswith("mktemp"):
            return 0, "/tmp/aivid-add.abc12345\n", ""
        if "pair-code" in command:
            return 0, self.pair + "\n", ""
        return 0, "", ""

    def upload(self, local, remote, progress=None):
        self.uploads.append((Path(local).name, remote))
        if progress:
            progress(1, 1)

    def close(self):
        self.closed = True


class RemoteStepTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.run_file = self.folder / "AIVID-Health-Monitor.run"
        self.run_file.write_bytes(b"#!/usr/bin/env bash\n")

    def jobs(self, session):
        jobs = RemoteJobs(session_factory=session, installer=lambda: self.run_file, wait=lambda url: None)
        jobs.start(target(), "UAT1")
        return jobs

    def test_validate_target(self):
        t = target()
        self.assertEqual((t["host"], t["ssh_port"], t["url"]), ("10.0.0.9", 22, "https://10.0.0.9:8282"))
        self.assertEqual(t["sudo_password"], "ssh-pass")                       # blank sudo password = SSH password
        self.assertEqual(target(host="UAT1.Example.com", ssh_port="")["url"], "https://uat1.example.com:8282")
        self.assertEqual(target(sudo_password="other")["sudo_password"], "other")
        for bad in ({"host": "10.0.0.9; rm -rf /"}, {"host": ""}, {"ssh_port": 0}, {"ssh_port": "22"},
                    {"username": "bad user"}, {"username": "$(id)"}, {"password": ""}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                target(**bad)

    def test_sudo_gets_the_password_on_stdin_and_root_runs_directly(self):
        command, stdin = as_admin(target(), "id -u")
        self.assertEqual(command, "sudo -S -p '' -- sh -c 'id -u'")
        self.assertEqual(stdin, b"ssh-pass\n")
        self.assertEqual(as_admin(target(username="root"), "id -u"), ("id -u", b""))

    def test_fingerprint_uses_openssh_format(self):
        # sha256(b"key") in unpadded base64, as `ssh-keygen -lf` prints it
        self.assertEqual(key_fingerprint(b"key"), "SHA256:LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM")

    def test_fresh_server_is_installed_and_paired(self):
        session = FakeSession()
        jobs = self.jobs(session)
        self.assertEqual(jobs.install(target(), session.fingerprint, LOGIN), PAIR)
        self.assertEqual(session.connected[4], session.fingerprint)           # host key pinned to the confirmed one
        self.assertEqual(session.uploads, [("AIVID-Health-Monitor.run", "/tmp/aivid-add.abc12345/AIVID-Health-Monitor.run")])
        commands = [c for c, _ in session.commands]
        login = next(stdin for c, stdin in session.commands if c.startswith("umask 077 && cat > ") and c.endswith("login.json"))
        self.assertEqual(json.loads(login), LOGIN)                            # only the hash, never a plaintext password
        install = next(c for c in commands if "--credentials-file" in c)
        self.assertIn("--address https://10.0.0.9:8282", install)
        self.assertTrue(install.startswith("sudo -S"))
        self.assertTrue(all(stdin in (b"", b"ssh-pass\n") or c.startswith("umask") for c, stdin in session.commands))
        self.assertIn("rm -rf -- /tmp/aivid-add.abc12345", commands)
        self.assertTrue(any(PAIR_COMMAND in c for c in commands))
        self.assertTrue(session.closed)
        self.assertEqual([s["status"] for s in jobs.job["steps"]], ["done"] * 5 + ["pending"])

    def test_installed_server_is_paired_without_reinstalling(self):
        session = FakeSession(installed=True)
        jobs = self.jobs(session)
        self.assertEqual(jobs.install(target(), session.fingerprint, LOGIN), PAIR)
        self.assertEqual(session.uploads, [])
        self.assertFalse(any("--credentials-file" in c for c, _ in session.commands))
        self.assertEqual(jobs.job["steps"][1]["status"], "skipped")

    def test_failed_install_reports_the_error_and_cleans_up(self):
        session = FakeSession(fail_on="--credentials-file")
        jobs = self.jobs(session)
        with self.assertRaises(RemoteError) as caught:
            jobs.install(target(), session.fingerprint, LOGIN)
        self.assertIn("disk full", str(caught.exception))
        self.assertIn("rm -rf -- /tmp/aivid-add.abc12345", [c for c, _ in session.commands])
        self.assertTrue(session.closed)
        jobs.fail(caught.exception)
        self.assertEqual(jobs.job["state"], "failed")
        self.assertEqual(jobs.job["steps"][2]["status"], "failed")

    def test_no_kept_installer_stops_before_changing_anything(self):
        session = FakeSession()
        jobs = RemoteJobs(session_factory=session, installer=lambda: None, wait=lambda url: None)
        jobs.start(target(), "UAT1")
        with self.assertRaises(RemoteError):
            jobs.install(target(), session.fingerprint, LOGIN)
        self.assertEqual(session.uploads, [])
        self.assertFalse(any(c.startswith("mktemp") for c, _ in session.commands))

    def test_only_one_job_at_a_time(self):
        jobs = self.jobs(FakeSession())
        with self.assertRaises(ValueError):
            jobs.start(target(), "UAT2")


class InstallerTests(unittest.TestCase):
    def test_credentials_file_can_carry_a_password_hash(self):
        from aivid_installer.dashboard import choose_login
        folder = Path(tempfile.mkdtemp())
        file = folder / "login.json"
        file.write_text(json.dumps(LOGIN)); file.chmod(0o600)
        self.assertEqual(choose_login(file), ("admin", LOGIN["password_hash"]))
        file.write_text(json.dumps({"username": "admin", "password_hash": "not-a-hash"}))
        with self.assertRaises(ValueError):
            choose_login(file)

    def test_installer_keeps_a_copy_of_the_run_file(self):
        from aivid_installer.cli import KEPT_INSTALLER, keep_installer
        folder = Path(tempfile.mkdtemp())
        run = folder / "download.run"; run.write_bytes(b"signed installer")
        target_dir = folder / "release"; target_dir.mkdir()
        with patch.dict(os.environ, {"AIVID_INSTALLER_FILE": str(run)}):
            keep_installer(target_dir)
        self.assertEqual((target_dir / KEPT_INSTALLER).read_bytes(), b"signed installer")
        self.assertEqual((target_dir / KEPT_INSTALLER).stat().st_mode & 0o777, 0o644)


class ApiTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.setup()
    async def asyncTearDown(self):
        await self.engine.close()
        self.teardown()

    async def test_check_then_install_adds_the_server(self):
        e = self.engine
        e.leader, e.deadline, e.epoch = "server1", time.monotonic() + 60, 1
        app = create_app(config=self.config, store=self.store, engine=e, start_engine=False)
        run_file = Path(tempfile.mkdtemp()) / "AIVID-Health-Monitor.run"; run_file.write_bytes(b"x")
        code = "AIVID2." + base64.urlsafe_b64encode(canonical({"id": "server-new1", "url": "https://10.0.0.9:8282",
                "certificate": self.config.cert.read_text(), "token": "a" * 64})).decode().rstrip("=")
        session = FakeSession(pair=code)
        jobs = app.state.remote_jobs
        jobs.session_factory, jobs.installer, jobs.wait = session, (lambda: run_file), (lambda url: None)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1:18001") as client:
            initial = (self.config.path.parent / "credentials.txt").read_text().split("Initial password: ")[1].splitlines()[0]
            r = await client.post("/api/login", json={"username": "admin", "password": initial})
            await client.post("/api/password", json={"current": initial, "new": "BetterPasswordHere123"},
                              headers={"x-csrf-token": r.json()["csrf"]})
            r = await client.post("/api/login", json={"username": "admin", "password": "BetterPasswordHere123"})
            headers = {"x-csrf-token": r.json()["csrf"]}
            body = {"host": "10.0.0.9", "ssh_port": 22, "username": "ubuntu", "password": "ssh-pass"}
            r = await client.post("/api/setup/remote/check", json=body, headers=headers)
            self.assertEqual(r.status_code, 200, r.text)
            facts = r.json()
            self.assertEqual((facts["os"], facts["installed"], facts["installer_ready"]), ("Ubuntu 22.04.5 LTS", False, True))
            existing = self.config.nodes[1]["url"]
            r = await client.post("/api/setup/remote/check", json={**body, "host": existing.split("//")[1].split(":")[0]}, headers=headers)
            self.assertEqual(r.status_code, 400)                              # already in the list
            r = await client.post("/api/setup/remote/install", json={**body, "name": "UAT1"}, headers=headers)
            self.assertEqual(r.status_code, 400)                              # host key not confirmed
            with patch.object(e.membership, "begin", new=AsyncMock(return_value={"pending": True})) as begin:
                r = await client.post("/api/setup/remote/install", json={**body, "name": "UAT1", "fingerprint": facts["fingerprint"]}, headers=headers)
                self.assertEqual(r.status_code, 200, r.text)
                for _ in range(100):
                    job = (await client.get("/api/setup/remote/job")).json()["job"]
                    if job["state"] != "running":
                        break
                    await asyncio.sleep(0.05)
                self.assertEqual(job["state"], "done", job)
                nodes, pair = begin.call_args.args
                self.assertEqual(nodes[-1]["name"], "UAT1")
                self.assertEqual(pair["id"], "server-new1")
            self.assertEqual(session.connected[3], "ssh-pass")
            self.assertNotIn("ssh-pass", json.dumps(job))
            rows = [tuple(row) for row in self.store.db.execute("SELECT * FROM audit").fetchall()]
            audit = [row[1] for row in rows]
            self.assertIn("remote_install_finished", audit)
            self.assertNotIn("ssh-pass", repr(rows))                      # no password in the audit log


if __name__ == "__main__":
    unittest.main()
