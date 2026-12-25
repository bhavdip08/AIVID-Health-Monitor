from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from .collectors import SSH_PORT
from .presentation import DEFAULT_BRANDING, DEFAULT_EMAIL, normalize_settings, validate_presentation

HTTPS_PORT = 8282


def monitor_origin(value, *, migrate=False, explicit=False):
    """One public/listening port; migration preserves the hostname and TLS identity."""
    value = str(value).strip().rstrip('/')
    if '://' not in value:
        value = 'https://' + value
    u = urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.path or u.query or u.fragment or any(c.isspace() for c in value):
        raise ValueError('Enter an HTTPS server address, without a path or credentials')
    port = u.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError('Invalid HTTPS port')
    if not migrate and (port not in (None, HTTPS_PORT) or explicit and port != HTTPS_PORT):
        raise ValueError('Health Monitor uses HTTPS port 8282 only. Update the server and generate a new pairing code if needed.')
    host = u.hostname.lower()
    host = f'[{host}]' if ':' in host else host
    return f'https://{host}:{HTTPS_PORT}'


DEFAULT_SETTINGS = {
    "branding": DEFAULT_BRANDING, "email": DEFAULT_EMAIL,
    "thresholds": {
        "cpu_percent": {"warning": 85, "critical": 95},
        "memory_percent": {"warning": 85, "critical": 95},
        "disk_percent": {"warning": 85, "critical": 95},
        "gpu_percent": {"warning": 95, "critical": 99},
        "gpu_memory_percent": {"warning": 90, "critical": 98},
        "gpu_temperature": {"warning": 80, "critical": 90},
    },
    "sustain_samples": 3,
    "recovery_samples": 2,
    "hysteresis": 5,
    "smtp": {
        "enabled": False, "host": "", "port": 587, "security": "starttls",
        "auth": "password", "username": "", "password_encrypted": "",
        "oauth_tenant": "", "oauth_client_id": "", "oauth_secret_encrypted": "",
        "sender": "", "recipients": [],
    },
    # Optional per-server alert recipients, keyed by node ID. Alerts about a server with an
    # entry go To those addresses with smtp.recipients in Cc; otherwise To smtp.recipients.
    "server_recipients": {},
    # Optional per-server TCP services to check, keyed by node ID: [{"name": "MySQL", "port": 3306}].
    # Each server checks its own list; SSH has its own check (ssh_port in node.json).
    "server_services": {},
}

MAX_SERVICES = 20
SERVICE_NAME_RE = r"[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,39}"

EMAIL_RE = r"[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+"


def parse_recipients(value):
    """Accept a list or a comma, semicolon or newline separated string; return a clean list."""
    if value is None:
        return []
    if isinstance(value, str):
        value = re.split(r"[,;\n]", value)
    if not isinstance(value, list) or any(not isinstance(a, str) for a in value):
        raise ValueError("Recipients must be email addresses")
    result = []
    for address in (a.strip() for a in value):
        if address and address.lower() not in (r.lower() for r in result):
            result.append(address)
    if len(result) > 30:
        raise ValueError("At most 30 recipients are supported")
    if any(len(a) > 254 or not re.fullmatch(EMAIL_RE, a) for a in result):
        raise ValueError("Use complete email addresses without display names")
    return result


SMTP_AUTH = ("password", "oauth_m365", "none")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class Config:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.data = json.loads(self.path.read_text())
        self.fixed_port = self.data.get('fixed_https_port')
        if self.fixed_port not in (None, HTTPS_PORT):
            raise ValueError('Health Monitor uses HTTPS port 8282 only')
        self.apply({})

    def apply(self, changes):
        self.data.update(changes)
        c = self.data
        if self.fixed_port:
            # Old dashboard overrides can contain :443 or a custom port. Apply
            # policy without rewriting durable state so installer rollback is safe.
            c['port'] = c['fixed_https_port'] = HTTPS_PORT
            c['nodes'] = [{**n, 'url': monitor_origin(n['url'], migrate=True)} for n in c['nodes']]
        self.node_id = c["node_id"]
        self.nodes = c["nodes"]
        if not 1 <= len(self.nodes) <= 32 or len({n["id"] for n in self.nodes}) != len(self.nodes):
            raise ValueError("Use 1 to 32 distinct nodes")
        explicit = [n.get("priority") for n in self.nodes if n.get("priority") is not None]
        if len(set(explicit)) != len(explicit):
            raise ValueError("Node priorities must be unique")
        for n in self.nodes:
            u = urlsplit(n["url"])
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", n["id"]):
                raise ValueError("Invalid node ID")
            if u.scheme != "https" or not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
                raise ValueError("Every node URL must be an HTTPS origin")
            if n.get("priority") is not None and (type(n["priority"]) is not int or not 1 <= n["priority"] <= 100):
                raise ValueError("Priority must be blank or an integer from 1 to 100")
        if len({n["url"].rstrip("/") for n in self.nodes}) != len(self.nodes):
            raise ValueError("Node addresses must be unique")
        self.by_id = {n["id"]: n for n in self.nodes}
        self.local = self.by_id[self.node_id]
        if len(c["peer_secret"]) < 64:
            raise ValueError("Peer key is too short")
        self.fernet = Fernet(c["encryption_key"].encode())
        self.interval = float(c.get("interval_seconds", 10))
        self.timeout = float(c.get("peer_timeout_seconds", 2))
        self.lease_ttl = float(c.get("lease_seconds", 45))
        self.fail_samples = int(c.get("offline_samples", 3))
        if not (0.2 <= self.interval <= 60 and 0.1 <= self.timeout <= 5 and self.fail_samples >= 2):
            raise ValueError("Invalid collection timing")
        if self.lease_ttl < max(self.interval * 3, self.timeout * 6) or self.lease_ttl > 180:
            raise ValueError("Lease must cover three intervals and six peer timeouts; maximum 180 seconds")
        self.fingerprint = c.get("auth_fingerprint") or hashlib.sha256(canonical({k: c.get(k) for k in (
            "cluster_id", "nodes", "interval_seconds", "peer_timeout_seconds", "lease_seconds", "offline_samples"
        )})).hexdigest()
        self.state_dir = self.resolve(c.get("state_dir", "state"))
        self.ca = self.resolve(c["ca_file"])
        self.cert = self.resolve(c["cert_file"])
        self.key = self.resolve(c["key_file"])
        self.disks = c.get("disk_paths", ["/"])
        if not self.disks or any(not Path(x).is_absolute() for x in self.disks):
            raise ValueError("Disk paths must be absolute")

    def priority_key(self, node):
        """Explicit priorities first; automatic servers follow registration order."""
        index = next(i for i, n in enumerate(self.nodes) if n["id"] == node["id"])
        p = node.get("priority")
        return (p is None, p if p is not None else index, node["id"])

    @property
    def options(self):
        """Monitoring options each server keeps for itself."""
        return {"metrics_seconds": self.data.get("metrics_seconds", self.interval),
                "ssh_port": int(self.data.get("ssh_port", SSH_PORT)), "gpu_required": bool(self.data.get("gpu_required"))}

    @property
    def majority(self):
        return len(self.nodes) // 2 + 1

    def resolve(self, path):
        p = Path(path)
        return p if p.is_absolute() else self.path.parent / p

    def encrypt(self, text):
        return self.fernet.encrypt(text.encode()).decode() if text else ""

    def decrypt(self, text):
        return self.fernet.decrypt(text.encode()).decode() if text else ""


def validate_server_recipients(routes):
    """Node ID -> clean recipient list; servers with an empty list are dropped (they use the defaults)."""
    if not isinstance(routes, dict) or len(routes) > 64:
        raise ValueError("Invalid server recipients")
    result = {}
    for node_id, addresses in routes.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(node_id)):
            raise ValueError("Invalid server in server recipients")
        addresses = parse_recipients(addresses)
        if addresses:
            result[node_id] = addresses
    return result


def validate_options(value):
    """One server's monitoring options: metrics interval, SSH port to check and the GPU alert."""
    if not isinstance(value, dict) or set(value) != {"metrics_seconds", "ssh_port", "gpu_required"}:
        raise ValueError("Invalid monitoring options")
    seconds, port, gpu = value["metrics_seconds"], value["ssh_port"], value["gpu_required"]
    if type(seconds) not in (int, float) or not 10 <= seconds <= 300 or type(gpu) is not bool:
        raise ValueError("Metrics interval must be 10 to 300 seconds")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("SSH port must be 0 (off) or 1 to 65535")
    return {"metrics_seconds": seconds, "ssh_port": port, "gpu_required": gpu}


def validate_services(services):
    """A clean list of {"name", "port"}: names 1-40 safe characters, ports 1-65535, no repeats."""
    if services is None or services == "":
        return []
    if not isinstance(services, list) or len(services) > MAX_SERVICES:
        raise ValueError(f"Monitor at most {MAX_SERVICES} services per server")
    result, ports, names = [], set(), set()
    for item in services:
        if not isinstance(item, dict) or set(item) - {"name", "port"}:
            raise ValueError("Invalid service")
        name = str(item.get("name", "")).strip()
        port = item.get("port")
        if isinstance(port, str) and port.strip().isdigit():
            port = int(port)
        if not re.fullmatch(SERVICE_NAME_RE, name):
            raise ValueError("Service names use 1 to 40 letters, digits, spaces or . _ + ( ) -")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"{name}: the port must be a number from 1 to 65535")
        if port in ports:
            raise ValueError(f"Port {port} is listed twice")
        if name.lower() in names:
            raise ValueError(f"The service name {name} is listed twice")
        ports.add(port); names.add(name.lower())
        result.append({"name": name, "port": port})
    return result


def validate_server_services(value):
    """Node ID -> service list; servers with no services are dropped."""
    if not isinstance(value, dict) or len(value) > 64:
        raise ValueError("Invalid server services")
    result = {}
    for node_id, services in value.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(node_id)):
            raise ValueError("Invalid server in server services")
        services = validate_services(services)
        if services:
            result[node_id] = services
    return result


def validate_settings(value):
    value = normalize_settings(json.loads(json.dumps(value, allow_nan=False)))
    validate_presentation(value)
    if set(value) != set(DEFAULT_SETTINGS):
        raise ValueError("Unexpected settings fields")
    if set(value["thresholds"]) != set(DEFAULT_SETTINGS["thresholds"]):
        raise ValueError("All six metric thresholds are required")
    for t in value["thresholds"].values():
        if set(t) != {"warning", "critical"} or not 0 <= t["warning"] < t["critical"] <= 120:
            raise ValueError("Thresholds must satisfy 0 <= warning < critical <= 120")
    for name in ("sustain_samples", "recovery_samples"):
        if type(value[name]) is not int or not 1 <= value[name] <= 60:
            raise ValueError("Sample counts must be integers from 1 to 60")
    if not 0 <= value["hysteresis"] <= 20:
        raise ValueError("Hysteresis must be between 0 and 20")
    s = value["smtp"]
    if set(s) != set(DEFAULT_SETTINGS["smtp"]):
        raise ValueError("Unexpected SMTP fields")
    if s["security"] not in ("starttls", "tls", "plain") or type(s["port"]) is not int or not 1 <= s["port"] <= 65535:
        raise ValueError("Invalid SMTP transport")
    if len(s["recipients"]) > 30 or not isinstance(s["recipients"], list):
        raise ValueError("At most 30 recipients are supported")
    for field in ("host", "username", "sender"):
        if not isinstance(s[field], str) or len(s[field]) > 254 or any(x in s[field] for x in "\r\n\x00"):
            raise ValueError("Invalid SMTP field")
    addresses = [s["sender"], *s["recipients"]] if s["enabled"] else s["recipients"]
    if any(not re.fullmatch(r"[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+", a) for a in addresses):
        raise ValueError("Use complete email addresses without display names")
    if s["enabled"] and (not s["host"] or not s["recipients"]):
        raise ValueError("SMTP host, sender and recipients are required")
    value["server_recipients"] = validate_server_recipients(value["server_recipients"])
    value["server_services"] = validate_server_services(value["server_services"])
    if s["auth"] not in SMTP_AUTH:
        raise ValueError("Authentication must be username and password, Microsoft 365 (OAuth) or none")
    for field in ("oauth_tenant", "oauth_client_id", "oauth_secret_encrypted", "password_encrypted"):
        if not isinstance(s[field], str) or len(s[field]) > 4096:
            raise ValueError("Invalid SMTP field")
    if s["auth"] == "none":
        s["username"] = ""
    elif s["security"] == "plain":
        raise ValueError("SMTP authentication requires TLS or STARTTLS")
    if s["enabled"] and s["auth"] == "password" and not (s["username"] and s["password_encrypted"]):
        raise ValueError("Username and password are required for username and password authentication")
    if s["auth"] == "oauth_m365":
        if s["oauth_tenant"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}", s["oauth_tenant"]):
            raise ValueError("Tenant must be a directory (tenant) ID or a domain such as contoso.onmicrosoft.com")
        if s["oauth_client_id"] and not re.fullmatch(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}", s["oauth_client_id"]):
            raise ValueError("Application (client) ID must be a GUID")
        if s["enabled"]:
            if not (s["oauth_tenant"] and s["oauth_client_id"] and s["oauth_secret_encrypted"]):
                raise ValueError("Tenant, application (client) ID and client secret are required for Microsoft 365")
            if not re.fullmatch(r"[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+", s["username"]):
                raise ValueError("For Microsoft 365, the username must be the mailbox address that sends alerts")
    return value
