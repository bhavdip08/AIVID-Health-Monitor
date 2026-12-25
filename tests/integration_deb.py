#!/usr/bin/env python3
"""Install, set up, upgrade, remove, reinstall and purge two real packages with dpkg in a scratch root.

Needs no sudo and leaves the host alone: run it in its own user and network namespace.
  unshare -Urn python3 tests/integration_deb.py OLD.deb NEW.deb
systemd steps are not covered; they need a real installation.
"""
import io
import json
import os
from pathlib import Path
import pty
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

old, new = (Path(a).resolve() for a in sys.argv[1:3])
assert os.geteuid() == 0, "Run through unshare -Urn"
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
# One ordinary network address, so the setup can choose it by itself as on a real server.
LAN = "198.51.100.7"
for command in ("link add lan0 type veth peer name lan1", f"addr add {LAN}/24 dev lan0", "link set lan0 up", "link set lan1 up"):
    subprocess.run(["ip", *command.split()], check=True)
checks = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    checks.append(bool(ok))


with tempfile.TemporaryDirectory(prefix="aivid-deb-test-") as temp:
    root = Path(temp) / "root"
    db = root / "var/lib/dpkg"
    for name in ("info", "updates", "triggers"):
        (db / name).mkdir(parents=True)
    # Dependencies are the host's; the scratch database does not list them.
    (db / "status").touch(); (db / "available").touch()
    (root / "opt").mkdir(); (root / "etc").mkdir()

    def dpkg(*args):
        r = subprocess.run(["dpkg", f"--root={root}", "--force-script-chrootless,depends", "--log=/dev/null", *map(str, args)],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if r.returncode:
            print(r.stdout[-3000:], r.stderr[-3000:])
        return r

    def dpkg_in_terminal(answers, *args):
        """Run dpkg in a real terminal and answer its questions; returns (exit status, output)."""
        pid, terminal = pty.fork()
        if not pid:
            os.environ.pop("DEBIAN_FRONTEND", None)
            os.execvp("dpkg", ["dpkg", f"--root={root}", "--force-script-chrootless,depends", "--log=/dev/null", *map(str, args)])
        output, seen, answers = "", 0, list(answers)
        while True:
            try:
                data = os.read(terminal, 4096)
            except OSError:
                break
            if not data:
                break
            output += data.decode(errors="replace")
            if answers and answers[0][0] in output[seen:]:
                seen = len(output)
                time.sleep(0.3)      # getpass discards what was typed before it turned the echo off
                os.write(terminal, answers.pop(0)[1].encode())
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        return code, output

    def status():
        return subprocess.run(["dpkg-query", f"--admindir={db}", "-W", "-f", "${Status} ${Version}", "aivid-health-monitor"],
                              capture_output=True, text=True).stdout

    def build():
        file = root / "opt/aivid-health/current/release.json"
        return json.loads(file.read_text())["build_id"] if file.exists() else None

    def version(deb):
        return subprocess.check_output(["dpkg-deb", "-f", deb, "Version"], text=True).strip()

    def serve(host="127.0.0.1"):
        process = subprocess.Popen([root / "opt/aivid-health/current/venv/bin/aivid-monitor", "serve", "--config",
                                    root / "etc/aivid-health/node.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context = ssl._create_unverified_context()
        try:
            for _ in range(40):
                try:
                    return urllib.request.urlopen(f"https://{host}:8282/readyz", context=context, timeout=2).status == 200
                except OSError:
                    time.sleep(0.5)
            return False
        finally:
            process.terminate(); process.wait(20)

    r = dpkg("-i", old)
    check("package installs on a new server", r.returncode == 0 and "install ok installed" in status())
    check("without a terminal it activates nothing and names the setup command", "aivid-health-setup" in r.stdout and build() is None)
    login = Path(temp) / "login.json"
    login.write_text(json.dumps({"username": "admin", "password": os.urandom(12).hex() + "Aa1"})); login.chmod(0o600)
    r = subprocess.run([root / "usr/sbin/aivid-health-setup", "--prefix", root, "--no-systemd", "--address",
                        "https://127.0.0.1:8282", "--credentials-file", login], capture_output=True, text=True)
    if r.returncode: print(r.stdout[-3000:], r.stderr[-3000:])
    check("setup installs the signed release", r.returncode == 0 and build() == version(old))
    check("the monitor starts and answers", serve())
    config = json.loads((root / "etc/aivid-health/node.json").read_text())

    check("package upgrade succeeds", dpkg("-i", new).returncode == 0 and version(new) in status())
    check("the new build is active", build() == version(new))
    kept = json.loads((root / "etc/aivid-health/node.json").read_text())
    check("identity, keys and login are kept", all(kept[k] == config[k] for k in ("node_id", "cluster_id", "peer_secret", "admin_password_hash")))
    check("the upgraded monitor starts", serve())
    kept_run = root / "opt/aivid-health/current/AIVID-Health-Monitor.run"
    kept_run_bytes = kept_run.read_bytes()
    check("the installer is kept for adding servers", kept_run_bytes == (root / "usr/lib/aivid-health-monitor/AIVID-Health-Monitor.run").read_bytes())
    check("installing the same package again is harmless", dpkg("-i", new).returncode == 0 and build() == version(new))
    r = subprocess.run(["dpkg", f"--root={root}", "--force-script-chrootless,depends", "--log=/dev/null", "-i", old], capture_output=True, text=True)
    check("an earlier build is refused, the package stays installed", r.returncode != 0 and build() == version(new) and f"install ok installed {version(new)}" in status())

    check("remove succeeds", dpkg("-r", "aivid-health-monitor").returncode == 0)
    check("remove deletes the program and keeps the data", build() is None and (root / "opt/aivid-healthmonitor/data/monitor.sqlite3").exists())
    check("reinstalling restores the same server", dpkg("-i", new).returncode == 0 and build() == version(new)
          and json.loads((root / "etc/aivid-health/node.json").read_text())["node_id"] == config["node_id"])
    check("purge deletes everything", dpkg("-P", "aivid-health-monitor").returncode == 0 and not (root / "etc/aivid-health").exists()
          and not (root / "opt/aivid-healthmonitor").exists() and not (root / "opt/aivid-health").exists())

    # A new server in one command, in a real terminal.
    code, output = dpkg_in_terminal([("login ID", "\x03")], "-i", new)
    check("cancelling the setup leaves nothing active and says how to retry", code != 0 and build() is None)
    secret = os.urandom(12).hex() + "Aa1"
    code, output = dpkg_in_terminal([("login ID", "\n"), ("password (hidden", secret + "\n"), ("Repeat password", "different\n"),
                                     ("password (hidden", secret + "\n"), ("Repeat password", secret + "\n")],
                                    "--configure", "aivid-health-monitor")
    if code: print(output[-3000:])
    check("retrying asks again and finishes the setup", code == 0 and build() == version(new) and "install ok installed" in status())
    check("a mistyped password is asked again and never shown", "do not match" in output and secret not in output)
    check("no second command is needed", "aivid-health-setup" not in output)
    check("the new monitor starts on the server's address", serve(LAN))
    names = tarfile.open(fileobj=io.BytesIO(kept_run_bytes.partition(b"\n__AIVID_ARCHIVE_BELOW__\n")[2]), mode="r:gz").getnames()
    check("internal notes are not in the package", not any(n.endswith(("/CLAUDE.md", "/.github")) for n in names))

print(json.dumps({"checks": len(checks), "passed": sum(checks)}))
sys.exit(0 if all(checks) else 1)
