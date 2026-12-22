"""Add a server from the dashboard: install the monitor over SSH, then fetch its pairing code.

The SSH and sudo passwords are used for one connection and never stored or logged.
The new server gets this server's dashboard login (username and password hash).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import shlex
import socket
import ssl
import threading
import time
import urllib.request
from pathlib import Path

from .config import HTTPS_PORT, monitor_origin

INSTALL_ROOT = Path("/opt/aivid-health")
KEPT_INSTALLER = "AIVID-Health-Monitor.run"
REMOTE_CONFIG = "/etc/aivid-health/node.json"
PAIR_COMMAND = ("runuser -u aivid-health -- /opt/aivid-health/current/venv/bin/python -m aivid_health.cli "
                "pair-code --config " + REMOTE_CONFIG)
HOSTNAME_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
SSH_USER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
CHUNK = 256 * 1024


class RemoteError(Exception):
    """A step failed; the message is safe to show in the dashboard."""


def validate_target(body):
    host = str(body.get("host", "")).strip()
    try:
        host = str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        if not HOSTNAME_RE.fullmatch(host):
            raise ValueError("Enter the new server's IP address or host name") from None
        host = host.lower()
    port = body.get("ssh_port", 22)
    if port in ("", None):
        port = 22
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("SSH port must be 1 to 65535")
    user = str(body.get("username", "")).strip()
    if not SSH_USER_RE.fullmatch(user):
        raise ValueError("Enter the SSH username for the new server")
    password = body.get("password")
    if not isinstance(password, str) or not password or len(password) > 256:
        raise ValueError("Enter the SSH password for the new server")
    sudo_password = body.get("sudo_password") or password
    if not isinstance(sudo_password, str) or len(sudo_password) > 256:
        raise ValueError("Sudo password must be text of at most 256 characters")
    return {"host": host, "ssh_port": port, "username": user, "password": password, "sudo_password": sudo_password,
            "url": monitor_origin(f"https://{'[' + host + ']' if ':' in host else host}:{HTTPS_PORT}", explicit=True)}


def kept_installer(install_root=INSTALL_ROOT):
    """The signed .run of the running build, kept by the installer."""
    path = (Path(install_root) / "current").resolve() / KEPT_INSTALLER
    return path if path.is_file() else None


def key_fingerprint(key_bytes):
    """OpenSSH format, so it can be compared with `ssh-keygen -lf`."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")


class ParamikoSession:
    """One SSH connection with password login; the host key is checked against the confirmed fingerprint."""

    def __init__(self, host, port, username, password, expected=None, timeout=12):
        import paramiko  # Loaded only when a server is added from the dashboard.

        seen = {}

        class Record(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                seen["type"], seen["fingerprint"] = key.get_name(), key_fingerprint(key.asbytes())
                if expected and seen["fingerprint"] != expected:
                    raise RemoteError("The server's SSH host key has changed since you confirmed it. Nothing was installed.")

        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(Record())
        try:
            self.client.connect(host, port=port, username=username, password=password, timeout=timeout,
                                banner_timeout=timeout, auth_timeout=timeout, allow_agent=False, look_for_keys=False)
        except RemoteError:
            self.client.close()
            raise
        except paramiko.AuthenticationException:
            self.client.close()
            raise RemoteError("SSH login failed: check the username and password") from None
        except (paramiko.SSHException, OSError, socket.timeout) as exc:
            self.client.close()
            if isinstance(exc, (paramiko.ssh_exception.NoValidConnectionsError, ConnectionRefusedError)):
                reason = "the connection was refused. Check the IP address, SSH port and firewall"
            elif isinstance(exc, (socket.timeout, TimeoutError)):
                reason = "no answer. Check the IP address, SSH port and firewall"
            else:
                reason = str(exc) or type(exc).__name__
            raise RemoteError(f"Could not connect to {host} port {port} over SSH: {reason}") from None
        self.key_type, self.fingerprint = seen.get("type", ""), seen.get("fingerprint", "")

    def run(self, command, stdin=b"", timeout=60):
        chan = self.client.get_transport().open_session(timeout=15)
        chan.settimeout(timeout)
        try:
            chan.exec_command(command)
            if stdin:
                chan.sendall(stdin)
            chan.shutdown_write()
            out, err = bytearray(), bytearray()
            deadline = time.monotonic() + timeout
            while not chan.exit_status_ready() or chan.recv_ready() or chan.recv_stderr_ready():
                if time.monotonic() > deadline:
                    raise RemoteError("The new server stopped responding")
                if chan.recv_ready():
                    out += chan.recv(65536)
                elif chan.recv_stderr_ready():
                    err += chan.recv_stderr(65536)
                else:
                    time.sleep(0.1)
                del out[:-200_000], err[:-200_000]
            return chan.recv_exit_status(), out.decode(errors="replace"), err.decode(errors="replace")
        except socket.timeout:
            raise RemoteError("The new server stopped responding") from None
        finally:
            chan.close()

    def upload(self, local, remote, progress=None):
        chan = self.client.get_transport().open_session(timeout=15)
        chan.settimeout(120)
        try:
            chan.exec_command("umask 077 && cat > " + shlex.quote(remote))
            size, sent = Path(local).stat().st_size, 0
            with open(local, "rb") as handle:
                while block := handle.read(CHUNK):
                    chan.sendall(block)
                    sent += len(block)
                    if progress:
                        progress(sent, size)
            chan.shutdown_write()
            if chan.recv_exit_status() != 0:
                raise RemoteError("Copying the installer failed: is there enough free space in /tmp?")
        except socket.timeout:
            raise RemoteError("Copying the installer timed out") from None
        finally:
            chan.close()

    def close(self):
        self.client.close()


def as_admin(target, command):
    """Run as root: directly for root, else through sudo with the password on stdin."""
    if target["username"] == "root":
        return command, b""
    return "sudo -S -p '' -- sh -c " + shlex.quote(command), (target["sudo_password"] + "\n").encode()


def tail(text, lines=6):
    kept = [line for line in text.strip().splitlines() if line.strip()][-lines:]
    return "\n".join(kept)[-900:]


def inspect(session, target):
    """What the dashboard shows before you confirm: host key, OS, admin access, whether the monitor is there."""
    code, out, _ = session.run("cat /etc/os-release 2>/dev/null; echo; uname -m", timeout=20)
    values = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', out, re.M))
    arch = out.strip().splitlines()[-1].strip() if out.strip() else ""
    command, stdin = as_admin(target, f"test -e {REMOTE_CONFIG} && echo installed || echo fresh")
    code, out, err = session.run(command, stdin, timeout=30)
    if code != 0 or out.strip() not in ("installed", "fresh"):
        hint = "sudo refused the password or this user may not use sudo" if target["username"] != "root" else "the command failed"
        raise RemoteError(f"Administrator access failed: {hint}")
    return {"fingerprint": session.fingerprint, "key_type": session.key_type,
            "os": values.get("PRETTY_NAME", "Unknown Linux"), "arch": arch,
            "installed": out.strip() == "installed", "admin": "root" if target["username"] == "root" else "sudo"}


def wait_for_dashboard(url, seconds=90):
    """The new monitor is up when its HTTPS port answers /healthz (identity is checked later by pairing)."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/healthz", timeout=5, context=context) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(3)
    raise RemoteError(f"The monitor was installed but {url} did not answer from this server. Allow TCP 8282 between the servers.")


class RemoteJobs:
    """One remote installation at a time, with step-by-step progress for the dashboard."""

    STEPS = ("Connect over SSH", "Copy the installer", "Install the monitor", "Get the pairing code",
             "Wait for the new dashboard", "Add to this cluster")

    def __init__(self, session_factory=ParamikoSession, installer=kept_installer, wait=wait_for_dashboard):
        self.session_factory, self.installer, self.wait = session_factory, installer, wait
        self.job = None
        self.lock = threading.Lock()

    def check(self, target):
        session = self.session_factory(target["host"], target["ssh_port"], target["username"], target["password"])
        try:
            return {**inspect(session, target), "host": target["host"], "url": target["url"],
                    "installer_ready": self.installer() is not None}
        finally:
            session.close()

    def status(self):
        return dict(self.job, steps=[dict(s) for s in self.job["steps"]]) if self.job else None

    def busy(self):
        return bool(self.job and self.job["state"] == "running")

    def start(self, target, name):
        with self.lock:
            if self.busy():
                raise ValueError("Another server is being added; wait for it to finish")
            self.job = {"id": secrets.token_hex(6), "host": target["host"], "name": name, "state": "running",
                        "error": "", "started": time.time(), "steps": [{"label": s, "status": "pending", "detail": ""} for s in self.STEPS]}
            return self.job["id"]

    def step(self, index, status, detail=""):
        self.job["steps"][index].update(status=status, detail=detail)

    def fail(self, message):
        for s in self.job["steps"]:
            if s["status"] == "running":
                s["status"] = "failed"
        self.job.update(state="failed", error=str(message)[:600])

    def finish(self):
        self.job["state"] = "done"

    def install(self, target, fingerprint, login):
        """Blocking steps 1 to 5. Returns the new server's pairing code."""
        installer = self.installer()
        self.step(0, "running")
        session = self.session_factory(target["host"], target["ssh_port"], target["username"], target["password"], expected=fingerprint)
        try:
            facts = inspect(session, target)
            self.step(0, "done", f"{facts['os']}, {facts['fingerprint']}")
            if facts["installed"]:
                self.step(1, "skipped", "The monitor is already installed there")
                self.step(2, "skipped", "Using the existing installation")
            else:
                if installer is None:
                    raise RemoteError("This server has no copy of its installer. Upgrade it with a build that keeps one, then try again.")
                code, out, _ = session.run("mktemp -d /tmp/aivid-add.XXXXXXXX", timeout=20)
                folder = out.strip()
                if code != 0 or not folder.startswith("/tmp/aivid-add."):
                    raise RemoteError("Could not create a temporary folder on the new server")
                try:
                    self.step(1, "running")
                    run_file = f"{folder}/{KEPT_INSTALLER}"
                    session.upload(installer, run_file, lambda sent, size: self.step(1, "running", f"{sent * 100 // size}%"))
                    credentials = f"{folder}/login.json"
                    code, _, _ = session.run("umask 077 && cat > " + shlex.quote(credentials),
                                             json.dumps({"username": login["username"], "password_hash": login["password_hash"]}).encode(), timeout=20)
                    if code != 0:
                        raise RemoteError("Could not write the login file on the new server")
                    self.step(1, "done", f"{installer.stat().st_size // (1024 * 1024)} MB")
                    self.step(2, "running", "Checking the server")
                    command, stdin = as_admin(target, f"bash {shlex.quote(run_file)} --check")
                    code, out, err = session.run(command, stdin, timeout=600)
                    if code != 0:
                        raise RemoteError("The new server failed the installer check:\n" + tail(err or out))
                    self.step(2, "running", "Installing (a few minutes)")
                    command, stdin = as_admin(target, f"bash {shlex.quote(run_file)} --address {shlex.quote(target['url'])} "
                                                      f"--credentials-file {shlex.quote(credentials)}")
                    code, out, err = session.run(command, stdin, timeout=1200)
                    if code != 0:
                        raise RemoteError("Installation failed on the new server:\n" + tail(err or out))
                    self.step(2, "done", "Installed and started")
                finally:
                    session.run("rm -rf -- " + shlex.quote(folder), timeout=30)
            self.step(3, "running")
            command, stdin = as_admin(target, PAIR_COMMAND)
            code, out, err = session.run(command, stdin, timeout=60)
            pair = next((line.strip() for line in out.splitlines() if line.strip().startswith("AIVID2.")), "")
            if code != 0 or not pair:
                raise RemoteError("Could not get a pairing code from the new server:\n" + tail(err or out))
            self.step(3, "done")
        finally:
            session.close()
        self.step(4, "running")
        self.wait(target["url"])
        self.step(4, "done", target["url"])
        return pair
