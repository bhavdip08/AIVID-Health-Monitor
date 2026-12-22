from __future__ import annotations

import csv
import io
import shutil
import socket
import subprocess
import time

import psutil


def number(text):
    try:
        value = float(text.strip())
        return value if value == value and abs(value) != float("inf") else None
    except ValueError:
        return None


def gpu_sample():
    executable = shutil.which("nvidia-smi")
    if not executable:
        return {"status": "unavailable", "detail": "nvidia-smi is not installed", "devices": []}
    try:
        p = subprocess.run([executable, "--query-gpu=uuid,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw", "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=4, check=False)
        if p.returncode:
            return {"status": "error", "detail": "NVIDIA driver query failed; check nvidia-smi on this server", "devices": []}
        rows = []
        for r in csv.reader(io.StringIO(p.stdout)):
            if len(r) != 7:
                raise ValueError("Invalid GPU response")
            used, total = number(r[3]), number(r[4])
            rows.append({"id": r[0].strip(), "name": r[1].strip(), "gpu_percent": number(r[2]),
                         "memory_used_mib": used, "memory_total_mib": total,
                         "gpu_memory_percent": used / total * 100 if used is not None and total else None,
                         "gpu_temperature": number(r[5]), "power_watts": number(r[6])})
        return {"status": "ok" if rows else "unavailable", "detail": "" if rows else "No NVIDIA GPUs reported", "devices": rows}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"status": "error", "detail": "NVIDIA query timed out or returned invalid data", "devices": []}


SSH_PORT = 22
SSH_SECONDS = 60


def ssh_target(config):
    """The address this server is known by in the cluster, and the SSH port to check (0 = off)."""
    from urllib.parse import urlsplit
    return urlsplit(config.local["url"]).hostname, int(config.data.get("ssh_port", SSH_PORT))


def ssh_probe(host, port, timeout=2.0):
    """Connect, read the SSH banner and close. Never authenticates and holds no keys."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = b""
            while b"\n" not in data and len(data) < 1024:
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
                if any(line.startswith(b"SSH-") for line in data.split(b"\n")[:-1]):
                    break
            banner = next((line.strip() for line in data.split(b"\n") if line.startswith(b"SSH-")), None)
            if banner is None:
                return {"status": "error", "detail": f"Port {port} answered, but not with an SSH banner"}
            # Identify ourselves so sshd records an ordinary pre-authentication close.
            try:
                s.sendall(b"SSH-2.0-AIVIDHealthMonitor\r\n")
            except OSError:
                pass
            return {"status": "ok", "detail": banner.decode("ascii", "replace")[:80]}
    except socket.timeout:
        return {"status": "error", "detail": f"No SSH answer on port {port} within {timeout:g} seconds"}
    except ConnectionRefusedError:
        return {"status": "error", "detail": f"Connection to port {port} refused; is sshd running?"}
    except OSError as exc:
        return {"status": "error", "detail": f"SSH check on port {port} failed: {exc.strerror or exc}"}


def local_disks():
    """Mounted local filesystems only; avoid remote calls and container duplicates."""
    paths, devices = ['/'], set()
    remote = {'nfs', 'nfs4', 'cifs', 'smbfs', 'fuse.sshfs', 'autofs', '9p', 'ceph', 'glusterfs'}
    skip = ('/proc', '/sys', '/dev', '/run', '/snap', '/boot', '/var/lib/docker', '/var/lib/kubelet', '/var/lib/containers')
    try:
        parts = psutil.disk_partitions(all=False)
    except OSError:
        return paths
    for part in sorted(parts, key=lambda p: (p.mountpoint != '/', p.mountpoint)):
        if part.fstype in remote or part.fstype.startswith('fuse'):
            continue
        if any(part.mountpoint == x or part.mountpoint.startswith(x + '/') for x in skip):
            continue
        if part.device.startswith('/dev/loop') or part.device in devices:
            continue
        devices.add(part.device)
        if part.mountpoint not in paths:
            paths.append(part.mountpoint)
    return paths


class Collector:
    def __init__(self, config):
        self.config = config
        self.gpu_cache, self.gpu_at = None, 0
        self.disk_cache, self.disk_at = None, 0
        self.ssh_cache, self.ssh_at, self.ssh_failures = None, 0, 0
        psutil.cpu_percent(interval=None)

    def ssh(self):
        """Probe at most once a minute while healthy; after a failure, probe on every
        collection and report an error only when two probes in a row have failed."""
        host, port = ssh_target(self.config)
        if not port:
            return {"status": "disabled", "port": 0, "detail": "SSH check is turned off"}
        due = self.ssh_cache is None or self.ssh_failures or time.monotonic() - self.ssh_at >= SSH_SECONDS
        if due or self.ssh_cache.get("port") != port:
            result = ssh_probe(host, port)
            self.ssh_at = time.monotonic()
            self.ssh_failures = 0 if result["status"] == "ok" else self.ssh_failures + 1
            if result["status"] == "ok" or self.ssh_failures >= 2:
                self.ssh_cache = {**result, "port": port, "checked_at": time.time()}
            elif self.ssh_cache is None or self.ssh_cache.get("port") != port:
                self.ssh_cache = {"status": "checking", "port": port, "detail": "Confirming SSH check result",
                                  "checked_at": time.time()}
        return dict(self.ssh_cache)

    def collect(self):
        mem = psutil.virtual_memory()
        disks = []
        if self.config.data.get("disk_mode", "auto") == "auto":
            if self.disk_cache is None or time.monotonic() - self.disk_at >= 60:
                self.disk_cache, self.disk_at = local_disks(), time.monotonic()
            paths = self.disk_cache
        else:
            paths = self.config.disks
        for path in paths:
            try:
                d = psutil.disk_usage(path)
                disks.append({"path": path, "disk_percent": d.percent, "total_bytes": d.total, "free_bytes": d.free, "status": "ok"})
            except OSError:
                disks.append({"path": path, "disk_percent": None, "status": "error"})
        if self.gpu_cache is None or time.monotonic() - self.gpu_at >= 60:
            self.gpu_cache, self.gpu_at = gpu_sample(), time.monotonic()
        gpu = dict(self.gpu_cache)
        if self.config.data.get("gpu_required") and gpu["status"] == "unavailable":
            gpu["status"] = "error"
        return {"sampled_at": time.time(), "hostname": socket.gethostname(),
                "cpu_percent": psutil.cpu_percent(interval=None), "cpu_count": psutil.cpu_count(),
                "memory_percent": mem.percent, "memory_total_bytes": mem.total, "memory_available_bytes": mem.available,
                "swap_percent": psutil.swap_memory().percent, "uptime_seconds": max(0, time.time() - psutil.boot_time()),
                "disks": disks, "gpu": gpu, "ssh": self.ssh()}


def metrics(sample):
    """Return stable resource IDs. GPU UUIDs survive index changes."""
    result = {k: (k, sample.get(k)) for k in ("cpu_percent", "memory_percent")}
    for disk in sample.get("disks", []):
        result["disk:" + disk["path"]] = ("disk_percent", disk.get("disk_percent"))
        result["disk_read:" + disk["path"]] = ("sensor_error", disk.get("status") == "error")
    gpu = sample.get("gpu", {})
    result["gpu_driver"] = ("sensor_error", gpu.get("status") == "error")
    ssh = sample.get("ssh") or {}
    if ssh.get("status") in ("ok", "error"):
        result["ssh"] = ("ssh_service", ssh["status"] == "error")
    for device in gpu.get("devices", []):
        for k in ("gpu_percent", "gpu_memory_percent", "gpu_temperature"):
            result[k + ":" + device["id"]] = (k, device.get(k))
    return result
