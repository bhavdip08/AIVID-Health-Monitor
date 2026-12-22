# Grafana and Prometheus

The monitor can publish its readings for Prometheus, so Grafana can chart them. This is
**off by default**. Nothing changes until you turn it on, and you can do that at any time
after installing; no reinstall or restart is needed.

Grafana doesn't collect data itself. It charts what Prometheus stores. So the chain is:

```
each AIVID monitor  --HTTPS 8282 /metrics-->  Prometheus  -->  Grafana
```

The monitor's own alerting and email do not depend on Prometheus or Grafana.

## 1. Turn on metrics on each server

```bash
sudo aivid-healthctl metrics-token
```

This prints a scrape token once. Copy it now; it is not stored anywhere in readable form
(the server keeps only its SHA-256, in `/etc/aivid-health/metrics-token.sha256`).

- Run the same command again to replace the token. The old token stops working at once.
- Turn metrics off with `sudo aivid-healthctl metrics-token --disable`.
- You can use a different token on each server, or set the same one by copying
  `metrics-token.sha256` between servers (owner `root`, group `aivid-health`, mode `640`).

Check it works from the Prometheus machine:

```bash
curl --cacert cluster-ca.crt -H "Authorization: Bearer <token>" https://<server-ip>:8282/metrics
```

`/metrics` returns 404 while metrics are off, and 401 without the right token.

## 2. Configure Prometheus

Prometheus must trust the monitor's private certificate authority. Copy
`/etc/aivid-health/cluster-ca.crt` from any server (it is the same on all members), or
download it from the dashboard's Setup page.

Save the token in a file only Prometheus can read, for example
`/etc/prometheus/aivid-token` (mode `600`). Then add a scrape job:

```yaml
scrape_configs:
  - job_name: aivid-health
    scheme: https
    scrape_interval: 60s
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/aivid-token
    tls_config:
      ca_file: /etc/prometheus/aivid-cluster-ca.crt
    static_configs:
      - targets:
          - 192.168.112.151:8282
          # - <server-2-ip>:8282
          # - <server-3-ip>:8282
```

- **List every server.** Each monitor publishes only its own readings, plus its view of
  which members are up.
- **Use the IP addresses the servers were installed with.** The certificates are issued
  for those addresses, so a different name or IP fails the TLS check.
- **A 60-second interval is enough.** The monitor reads CPU and memory every 30 seconds by
  default, and GPU and disk details every 60 seconds.
- If you use one token per server, make one job per server with its own `credentials_file`.

## 3. Import the dashboard into Grafana

1. In Grafana, add your Prometheus as a data source.
2. Go to **Dashboards → New → Import**, upload
   [grafana/aivid-health-dashboard.json](grafana/aivid-health-dashboard.json), and pick
   that Prometheus data source.

It shows servers up/down, open incidents, the current alert sender, CPU, memory, disk and
NVIDIA GPU charts, with a server filter at the top.

## Metrics reference

Every series has `node` (server ID) and `node_name` (the name shown in the dashboard).

| Metric | Extra labels | Meaning |
| --- | --- | --- |
| `aivid_build_info` | `version` | Always 1; shows the monitor version |
| `aivid_is_alert_sender` | | 1 on the elected alert sender |
| `aivid_cluster_members`, `aivid_cluster_majority` | | Registered monitors, and how many make a majority |
| `aivid_last_tick_timestamp_seconds` | | Last monitor cycle (Unix time) |
| `aivid_sample_timestamp_seconds` | | Time of the latest reading |
| `aivid_cpu_percent`, `aivid_cpu_count` | | CPU use and logical CPUs |
| `aivid_memory_percent`, `aivid_memory_total_bytes`, `aivid_memory_available_bytes` | | RAM |
| `aivid_swap_percent`, `aivid_uptime_seconds` | | Swap use and host uptime |
| `aivid_disk_percent`, `aivid_disk_total_bytes`, `aivid_disk_free_bytes` | `path` | Each local disk |
| `aivid_disk_read_error` | `path` | 1 if the disk could not be read |
| `aivid_gpu_status` | `status` | NVIDIA collection status: `ok`, `unavailable` or `error` |
| `aivid_gpu_count` | | NVIDIA GPUs found |
| `aivid_gpu_utilization_percent`, `aivid_gpu_memory_percent` | `gpu_uuid`, `gpu_name` | Per GPU |
| `aivid_gpu_temperature_celsius`, `aivid_gpu_power_watts` | `gpu_uuid`, `gpu_name` | Per GPU |
| `aivid_ssh_up` | `port` | 1 when SSH answered this server's last confirmed check, 0 when it failed; absent while the check is off or not yet confirmed |
| `aivid_peer_up` | `peer`, `peer_name` | 1 when this monitor sees that member online |
| `aivid_open_incidents` | `severity` | Open incidents by severity (shared across the cluster) |

Readings that are temporarily missing are left out rather than reported as 0.
