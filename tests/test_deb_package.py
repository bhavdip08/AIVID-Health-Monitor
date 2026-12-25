"""The Debian package: metadata, contents and maintainer scripts, using a stand-in signed installer."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_deb

# Records how it was called; FAKE_EXIT makes it fail like a rolled-back upgrade.
FAKE_INSTALL = '#!/bin/bash\nprintf "%s\\n" "$@" > "$FAKE_LOG"\nexit "${FAKE_EXIT:-0}"\n'


def fake_run(folder, build_id="1.1.0-test.2"):
    top = "aivid-health-enterprise-1.1.0"
    archive = folder / f"{build_id}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, text in (("RELEASE_MANIFEST.json", json.dumps({"version": "1.1.0", "build_id": build_id})),
                           ("LICENSE", "All rights reserved.\n"), ("install.sh", FAKE_INSTALL)):
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode, info.mtime = len(text.encode()), 0o755, 1_700_000_000
            tar.addfile(info, io.BytesIO(text.encode()))
    run = folder / "AIVID-Health-Monitor.run"
    subprocess.run([sys.executable, ROOT / "tools/build_easy_installer.py", archive, run], check=True, stdout=subprocess.DEVNULL)
    return run


class VersionTests(unittest.TestCase):
    def test_build_ids_that_are_debian_versions(self):
        for good in ("1.1.0-build.10", "1.1.0-ci.1.1.0-2", "1.1.0"):
            self.assertEqual(build_deb.deb_version(good), good)
        for bad in ("build.1", "1.1.0_x", "1.1.0-", "1.1.0 1", ""):
            with self.assertRaises(ValueError, msg=bad):
                build_deb.deb_version(bad)


class ReleaseContentTests(unittest.TestCase):
    def test_internal_notes_are_not_packed_for_customers(self):
        source = (ROOT / "tools/build_release.py").read_text(encoding="utf-8")
        for name in ("CLAUDE.md", ".github", ".git", "*.key", "*.pem"):
            self.assertIn(f'"{name}"', source)


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("dpkg"), "needs dpkg")
class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.run_file = fake_run(self.tmp)

    def field(self, deb, name):
        return subprocess.check_output(["dpkg-deb", "-f", deb, name], text=True).strip()

    def test_metadata_contents_and_checksum(self):
        deb = build_deb.build(self.run_file, self.tmp / "out")
        self.assertEqual(deb.name, "aivid-health-monitor_1.1.0-test.2_amd64.deb")
        self.assertEqual(self.field(deb, "Version"), "1.1.0-test.2")
        self.assertEqual(self.field(deb, "Architecture"), "amd64")
        listing = subprocess.check_output(["dpkg-deb", "-c", deb], text=True)
        self.assertIn("./usr/sbin/aivid-health-setup", listing)
        self.assertTrue(all(" root/root " in line for line in listing.splitlines()), listing)
        subprocess.run(["dpkg-deb", "-x", deb, self.tmp / "x"], check=True)
        packed = self.tmp / "x/usr/lib/aivid-health-monitor/AIVID-Health-Monitor.run"
        self.assertEqual(packed.read_bytes(), self.run_file.read_bytes())
        subprocess.run(["sha256sum", "-c", deb.name + ".sha256"], cwd=deb.parent, check=True, stdout=subprocess.DEVNULL)

    def test_same_installer_gives_the_same_package(self):
        first = build_deb.build(self.run_file, self.tmp / "a").read_bytes()
        self.assertEqual(first, build_deb.build(self.run_file, self.tmp / "b").read_bytes())

    def test_damaged_installer_is_refused(self):
        self.run_file.write_bytes(self.run_file.read_bytes()[:-1] + b"X")
        with self.assertRaisesRegex(ValueError, "damaged"):
            build_deb.build(self.run_file, self.tmp / "out")

    def test_later_builds_sort_higher(self):
        for old, new in (("1.1.0-build.9", "1.1.0-build.10"), ("1.1.0-acme.12", "1.1.0-build.13"), ("1.1.0-build.10", "1.2.0")):
            subprocess.run(["dpkg", "--compare-versions", new, "gt", old], check=True)


@unittest.skipUnless(shutil.which("dpkg-deb"), "needs dpkg-deb")
class ScriptTests(unittest.TestCase):
    """Maintainer scripts run against a scratch root through DPKG_ROOT, as dpkg itself does."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root, self.log = self.tmp / "root", self.tmp / "called"
        deb = build_deb.build(fake_run(self.tmp), self.tmp)
        subprocess.run(["dpkg-deb", "-x", deb, self.root], check=True)
        subprocess.run(["dpkg-deb", "-e", deb, self.tmp / "control"], check=True)

    def script(self, name, *args, stdin=subprocess.DEVNULL, **env):
        return subprocess.run([self.tmp / "control" / name, *args], capture_output=True, text=True, stdin=stdin,
                              env={**os.environ, "DEBIAN_FRONTEND": "", "DPKG_ROOT": str(self.root), "FAKE_LOG": str(self.log), **env})

    def terminal(self):
        ends = pty.openpty()
        for end in ends: self.addCleanup(os.close, end)
        return ends[1]

    def put(self, path, text="x"):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def installed(self, build="1.1.0-test.1"):
        self.put("etc/aivid-health/node.json")
        self.put("opt/aivid-healthmonitor/data/monitor.sqlite3")
        self.put(f"opt/aivid-health/releases/{build}/release.json")
        current = self.root / "opt/aivid-health/current"
        current.unlink(missing_ok=True)
        current.symlink_to(self.root / "opt/aivid-health/releases" / build)

    def test_new_server_is_set_up_by_the_installation_itself(self):
        r = self.script("postinst", "configure", stdin=self.terminal())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.log.read_text().split(), ["--prefix", str(self.root), "--no-systemd"])
        self.assertNotIn("aivid-health-setup", r.stdout + r.stderr)

    def test_unfinished_setup_fails_the_package_so_it_can_be_retried(self):
        r = self.script("postinst", "configure", stdin=self.terminal(), FAKE_EXIT="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("dpkg --configure aivid-health-monitor", r.stderr)

    def test_unattended_installation_never_guesses_a_login(self):
        for options in ({}, {"stdin": self.terminal(), "DEBIAN_FRONTEND": "noninteractive"}):
            r = self.script("postinst", "configure", **options)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("sudo aivid-health-setup", r.stdout)
            self.assertFalse(self.log.exists())

    def test_existing_monitor_is_updated_without_questions(self):
        self.installed()
        r = self.script("postinst", "configure", "1.1.0-test.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.log.read_text().split(), ["--prefix", str(self.root), "--no-systemd"])

    def test_failed_update_fails_the_package(self):
        self.installed()
        r = self.script("postinst", "configure", FAKE_EXIT="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("was not updated", r.stderr)

    def test_interrupted_setup_is_asked_again(self):
        self.put("etc/aivid-health/node.json")      # no data and no active release
        self.assertEqual(self.script("postinst", "configure", stdin=self.terminal()).returncode, 0)
        self.assertTrue(self.log.exists())

    def test_going_back_to_an_earlier_build_is_refused_before_unpacking(self):
        self.assertEqual(self.script("preinst", "install").returncode, 0)
        self.installed("1.1.0-test.2")
        self.assertEqual(self.script("preinst", "upgrade").returncode, 0)     # same build is active
        self.installed("1.1.0-test.3")
        r = self.script("preinst", "upgrade")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not supported", r.stderr)

    def test_remove_keeps_data_and_purge_deletes_it(self):
        self.installed()
        self.put("etc/systemd/system/aivid-health.service")
        self.put("opt/aivid-healthmonitor/someone-elses-file")
        bin_dir = self.root / "usr/local/bin"; bin_dir.mkdir(parents=True)
        (bin_dir / "aivid-monitor").symlink_to(self.root / "opt/aivid-health/current/venv/bin/aivid-monitor")
        (bin_dir / "aivid-healthctl").symlink_to("/somewhere/else")
        r = self.script("postrm", "remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.root / "opt/aivid-health").exists())
        self.assertFalse((self.root / "etc/systemd/system/aivid-health.service").exists())
        self.assertFalse((bin_dir / "aivid-monitor").is_symlink())
        self.assertTrue((bin_dir / "aivid-healthctl").is_symlink())           # not ours
        self.assertTrue((self.root / "opt/aivid-healthmonitor/data/monitor.sqlite3").exists())
        self.assertTrue((self.root / "etc/aivid-health/node.json").exists())
        self.assertEqual(self.script("postrm", "purge").returncode, 0)
        self.assertFalse((self.root / "etc/aivid-health").exists())
        self.assertFalse((self.root / "opt/aivid-healthmonitor/data").exists())
        self.assertTrue((self.root / "opt/aivid-healthmonitor/someone-elses-file").exists())

    def test_an_upgrade_does_not_delete_the_program(self):
        self.installed()
        self.assertEqual(self.script("prerm", "upgrade", "1.1.0-test.2").returncode, 0)
        self.assertEqual(self.script("postrm", "upgrade", "1.1.0-test.2").returncode, 0)
        self.assertTrue((self.root / "opt/aivid-health/current/release.json").exists())


if __name__ == "__main__":
    unittest.main()
