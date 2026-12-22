"""Optional Prometheus text-format metrics for Grafana.

Disabled until an administrator creates a scrape token with
``sudo aivid-healthctl metrics-token``. The service stores only the token's
SHA-256 in ``metrics-token.sha256`` beside node.json, so the token itself is
never on disk. Each monitor exports its own readings plus its view of the
cluster; scrape every server.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from . import __version__
from .incidents import incident_rows, incident_summary

TOKEN_FILE = "metrics-token.sha256"
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def token_path(config):
    return config.path.parent / TOKEN_FILE


def new_token():
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def stored_digest(config):
    """Return the stored token digest, or None when metrics are disabled."""
    try:
        value = token_path(config).read_text().strip()
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        return None
    return value if len(value) == 64 and all(c in "0123456789abcdef" for c in value) else None


def authorized(digest, header):
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return False
    return hmac.compare_digest(hashlib.sha256(token.strip().encode()).hexdigest(), digest)


def _escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class _Writer:
    def __init__(self, base):
        self.base, self.lines, self.declared = base, [], set()

    def add(self, name, kind, help_text, value, **labels):
        if value is None:
            return
        if isinstance(value, bool):
            value = int(value)
        if name not in self.declared:
            self.declared.add(name)
            self.lines += [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"]
        merged = {**self.base, **labels}
        text = ",".join(f'{k}="{_escape(v)}"' for k, v in merged.items())
        number = str(value) if isinstance(value, int) else repr(float(value))
        self.lines.append(f"{name}{{{text}}} {number}")

    def text(self):
        return "\n".join(self.lines) + "\n"


def render(config, engine, record):
    """Prometheus exposition text for this monitor's own readings and cluster view."""
    w = _Writer({"node": config.node_id, "node_name": config.local.get("name") or config.node_id})
    w.add("aivid_build_info", "gauge", "Monitor build; value is always 1.", 1, version=__version__)
    w.add("aivid_is_alert_sender", "gauge", "1 when this monitor is the elected alert sender.", engine.is_leader)
    w.add("aivid_cluster_members", "gauge", "Registered monitors in the cluster.", len(config.nodes))
    w.add("aivid_cluster_majority", "gauge", "Monitors needed for a majority.", config.majority)
    w.add("aivid_last_tick_timestamp_seconds", "gauge", "Unix time of the monitor's last engine cycle.", engine.last_tick or None)

    sample = engine.sample or {}
    w.add("aivid_sample_timestamp_seconds", "gauge", "Unix time of the latest local reading.", sample.get("sampled_at"))
    w.add("aivid_cpu_percent", "gauge", "CPU utilization percent.", sample.get("cpu_percent"))
    w.add("aivid_cpu_count", "gauge", "Logical CPUs.", sample.get("cpu_count"))
    w.add("aivid_memory_percent", "gauge", "RAM used percent.", sample.get("memory_percent"))
    w.add("aivid_memory_total_bytes", "gauge", "Total RAM in bytes.", sample.get("memory_total_bytes"))
    w.add("aivid_memory_available_bytes", "gauge", "Available RAM in bytes.", sample.get("memory_available_bytes"))
    w.add("aivid_swap_percent", "gauge", "Swap used percent.", sample.get("swap_percent"))
    w.add("aivid_uptime_seconds", "gauge", "Host uptime in seconds.", sample.get("uptime_seconds"))
    for disk in sample.get("disks", []):
        path = disk.get("path", "")
        w.add("aivid_disk_percent", "gauge", "Disk used percent.", disk.get("disk_percent"), path=path)
        w.add("aivid_disk_total_bytes", "gauge", "Disk size in bytes.", disk.get("total_bytes"), path=path)
        w.add("aivid_disk_free_bytes", "gauge", "Disk free bytes.", disk.get("free_bytes"), path=path)
        w.add("aivid_disk_read_error", "gauge", "1 when the disk could not be read.", disk.get("status") == "error", path=path)

    gpu = sample.get("gpu") or {}
    if gpu:
        w.add("aivid_gpu_status", "gauge", "NVIDIA GPU collection status; 1 for the current status label.", 1, status=gpu.get("status", "unknown"))
        w.add("aivid_gpu_count", "gauge", "NVIDIA GPUs reported.", len(gpu.get("devices", [])))
    for device in gpu.get("devices", []):
        labels = {"gpu_uuid": device.get("id", ""), "gpu_name": device.get("name", "")}
        w.add("aivid_gpu_utilization_percent", "gauge", "GPU utilization percent.", device.get("gpu_percent"), **labels)
        w.add("aivid_gpu_memory_percent", "gauge", "GPU memory used percent.", device.get("gpu_memory_percent"), **labels)
        w.add("aivid_gpu_temperature_celsius", "gauge", "GPU temperature in Celsius.", device.get("gpu_temperature"), **labels)
        w.add("aivid_gpu_power_watts", "gauge", "GPU power draw in watts.", device.get("power_watts"), **labels)

    ssh = sample.get("ssh") or {}
    if ssh.get("status") in ("ok", "error"):
        w.add("aivid_ssh_up", "gauge", "1 when this server's SSH service answered its last confirmed check.",
              ssh["status"] == "ok", port=str(ssh.get("port", "")))

    for service in sample.get("services") or []:
        if service.get("status") in ("ok", "error"):
            w.add("aivid_service_up", "gauge", "1 when a monitored TCP service on this server answered its last confirmed check.",
                  service["status"] == "ok", service=service.get("name", ""), port=str(service.get("port", "")))

    for view in engine.node_views():
        labels = {"peer": view["id"], "peer_name": view.get("name") or view["id"]}
        w.add("aivid_peer_up", "gauge", "1 when this monitor sees the member online (itself included).",
              view.get("status") == "online", **labels)

    summary = incident_summary(incident_rows(record, config))
    for severity in ("critical", "warning"):
        w.add("aivid_open_incidents", "gauge", "Open incidents in the shared record by severity.", summary[severity], severity=severity)
    return w.text()
