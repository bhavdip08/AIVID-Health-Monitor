# AIVID Health Monitor: working notes

Shared notes for people and Claude working on this repo. Keep them short and current.

## What this is

Server monitoring (availability, CPU, RAM, disk, NVIDIA GPU) and coordinated email alerts
for 1 to 32 Linux servers. Each server runs the monitor as a systemd service. Monitors talk
to each other over **one HTTPS port, 8282**, and elect one alert sender by majority vote.

- `backend/src/aivid_health/`: the service (FastAPI + uvicorn), dashboard in `static/`,
  Prometheus `/metrics` in `prometheus.py`
- `installer/src/aivid_installer/`: installer, setup wizard, `aivid-healthctl`, cluster key generation
- `tools/`: release build, signing, verification, `build_deb.py` (wraps the signed `.run` in a `.deb`;
  package scripts are in `packaging/deb/`), `host-check.sh`
- `deploy/deploy.sh`: install, upgrade or check many servers over SSH
- `packaging/`: bundled CPython 3.12, pinned offline wheels, systemd unit, public key
- `docs/`: DEPLOY.md, DEVELOPMENT.md, GRAFANA.md, release notes, .docx manuals

## Ground rules

- **We deploy from Ubuntu only.** The admin/build machine and all docs assume Ubuntu x86_64.
  Don't add Windows or WSL steps.
- **Supported hosts:** Ubuntu 18.04, 20.04, 22.04, 24.04, 26.04 and Debian 12, x86_64, systemd.
  The list lives in two places that must match: `SUPPORTED_HOSTS` in
  `installer/src/aivid_installer/cli.py` and the `case` in `tools/host-check.sh`
  (`tests/test_host_support.py` checks this).
- **Every bundled wheel must run on glibc 2.17** (manylinux2014). Never add a
  `manylinux_2_28`/`2_34`-only wheel; it breaks Ubuntu 18.04/20.04. The test above checks this too.
  Wheel changes also need `requirements.lock` and `packaging/cyclonedx.json` updated.
- **Never bypass signature or checksum verification.** A Git checkout cannot be installed;
  build a signed release first. Build only from a clean `git archive` export.
- **One HTTPS listener on 8282.** Don't add ports. New endpoints go on the same app.
- **Off-by-default for integrations.** `/metrics` returns 404 until
  `sudo aivid-healthctl metrics-token` creates a token; only its SHA-256 is stored.
- **Secrets never go in Git:** signing keys, `deploy/servers.conf`, `deploy/cluster/`,
  tokens, passwords. `.gitignore` covers these; keep it that way.
- **Nothing customer-specific in what ships:** versions use the neutral form `1.1.0-build.N`, never a
  customer's name. This file and `.github/` are left out of releases (`tools/build_release.py`); don't put
  server addresses or customer names in any other file.
- **Keep the service light:** it's capped at 20% CPU, 384 MiB RAM (`MemoryMax` plus
  `MemoryLimit` for cgroup v1) and 64 tasks. Don't add heavy dependencies.

## Common commands

Development setup and tests (on Ubuntu, from the repo root):

```bash
mkdir -p .build/python
tar -xzf packaging/runtime/cpython-*.tar.gz --strip-components=1 -C .build/python
.build/python/bin/python3 -m venv .venv
.venv/bin/python -m pip install --no-index --require-hashes --find-links packaging/wheelhouse -r requirements.lock
PYTHONPATH="$PWD/backend/src:$PWD/installer/src" .venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```

Tests need **TCP 8282 free**. On a server where the monitor is installed,
`test_easy_setup...test_failed_upgrade_restores_configuration_and_state` fails because of that,
not because of a code change.

Test the `.deb` with real packages, no sudo needed (install, upgrade, remove, purge in a scratch root):
`unshare -Urn .venv/bin/python tests/integration_deb.py OLD.deb NEW.deb`.

Build a signed `.deb` and `.run` on Ubuntu from the last commit: `bash tools/make-deb.sh [NAME]`
(asks if no name is given; a version like `1.2.0` sets the build ID, any other name only names the
`.deb` file; writes to `dist/<build ID>/`).

Build, deploy and operate: see `docs/DEPLOY.md` (GitHub Actions or local build, then
`deploy/deploy.sh install|upgrade|status`). On a server:
`sudo aivid-healthctl status|logs|restart|verify|metrics-token|pair-code`.

## How we work

- Work on a feature branch and open a PR to `main`; don't commit directly to `main`.
- Commit when asked; ask before pushing.
- Claude can't type passwords. Steps needing `sudo` (password-protected) or interactive logins
  are handed to a person as exact commands.
- Test on a real Ubuntu host before calling something done, and say what was not tested.
- Each release needs a new build ID; the installer refuses a build ID that's already installed.
- Upgrades go one server at a time: standbys first, the alert sender last.

## Environment notes

- **Test server:** `avaada@192.168.112.151`, Ubuntu 20.04 (glibc 2.31, cgroup v1). SSH key login
  works; `sudo` needs a password. It also runs Docker, Kubernetes and Elasticsearch: be careful.
  The monitor is installed there from the `.deb` as build `1.1.0-avaada.10` (commit `36d2a24`; same
  features as `.9`), listening on `192.168.112.151:8282` only. Upgrade it with
  `sudo apt install ./<newer>.deb`, not the `.run`, so `apt` shows the running build. `.1` to `.9` are
  kept as releases. Build tools are in `~/aivid-build`. The next build there is `1.1.0-build.13` or higher
  (it sorts above the older `-avaada.N` IDs, which were in use up to `.12`).
  It keeps its installer at `/opt/aivid-health/current/AIVID-Health-Monitor.run` for the dashboard's
  "Add a server automatically". It is paired with a second monitor at `192.168.111.93:8282`, still on
  build `.6` on 2026-12-22 (no service checks). Upgrade both for each release. Its SSH check probes port 22 once a minute, which leaves one
  `Connection closed ... [preauth]` line per probe in the SSH log.
- **Metrics on the test server are enabled.** `/metrics` answers 401 without the token. The
  token is held by the owner (not in Git or these notes); `sudo aivid-healthctl metrics-token`
  replaces it if lost. With two servers, no alerts can be sent while
  one is offline (no majority); a third server fixes that. SMTP was not set up when last checked.
- **Release signing key:** `~/.config/aivid-health-release/signing-key.pem` on that server
  (RSA-3072). Public key SHA-256: `86cd135dad967543165cefc251a3bef9d3d6e7b1025b2e7e3d4646784e9f88ea`.
  Every future upgrade must be signed with this key. Its backup is the owner's responsibility.
- Grafana and Prometheus are not installed yet; `docs/GRAFANA.md` covers connecting them later.
  A successful scrape with the real token has not been verified yet.
