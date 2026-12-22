from __future__ import annotations
import argparse
import grp
import os
import subprocess
from pathlib import Path

CONF_DIR = Path("/etc/aivid-health")


def metrics_token(disable=False, conf_dir=CONF_DIR, group="aivid-health"):
    """Create/rotate (or remove) the Prometheus scrape token. Only its SHA-256 is stored."""
    from aivid_health.prometheus import TOKEN_FILE, new_token
    target = conf_dir / TOKEN_FILE
    if disable:
        target.unlink(missing_ok=True)
        print("Prometheus metrics disabled; /metrics now returns 404.")
        return 0
    token, digest = new_token()
    temp = target.with_name(TOKEN_FILE + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as file:
        file.write(digest + "\n")
    try:
        os.chown(temp, 0, grp.getgrnam(group).gr_gid)
    except (KeyError, PermissionError):
        pass  # isolated/test installs: keep the caller's ownership
    os.chmod(temp, 0o640)
    os.replace(temp, target)
    print("Prometheus metrics enabled. Scrape token (shown once; store it in Prometheus):")
    print(token)
    print("Running this command again replaces the token; use --disable to turn metrics off.")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="aivid-healthctl")
    p.add_argument("command", choices=["status", "start", "stop", "restart", "logs", "verify", "metrics-token", "pair-code"])
    p.add_argument("--disable", action="store_true", help="With metrics-token: turn the /metrics endpoint off")
    args = p.parse_args(argv)
    if args.disable and args.command != "metrics-token":
        p.error("--disable is only used with metrics-token")
    if args.command == "metrics-token":
        if os.geteuid() != 0:
            p.error("metrics-token requires sudo")
        return metrics_token(args.disable)
    if args.command == "pair-code":
        # Only needed to resume an interrupted pairing; adding servers is done from the dashboard.
        if os.geteuid() != 0:
            p.error("pair-code requires sudo")
        return subprocess.call(["runuser", "-u", "aivid-health", "--", "/opt/aivid-health/current/venv/bin/python",
                                "-m", "aivid_health.cli", "pair-code", "--config", "/etc/aivid-health/node.json"])
    if args.command == "logs":
        return subprocess.call(["journalctl", "-u", "aivid-health", "-n", "100", "--no-pager"])
    if args.command == "verify":
        return subprocess.call(["/opt/aivid-health/current/venv/bin/aivid-monitor", "check"])
    return subprocess.call(["systemctl", args.command, "aivid-health.service"])


if __name__ == "__main__":
    raise SystemExit(main())
