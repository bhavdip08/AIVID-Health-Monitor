# AIVID Health Monitor

Server resource monitoring and coordinated email alerts for 1 to 32 Linux servers.
The dashboard, pairing and all peer communication share **HTTPS TCP 8282**.

Read docs/RELEASE_NOTES.txt for changes, upgrade steps and compatibility.

This repository contains the complete source, plus tests, manuals, release tools and the
offline dependency files needed to rebuild it.

## Features

- Host availability, CPU, RAM, local disk and NVIDIA GPU monitoring.
- SSH service check: each monitor checks once a minute that SSH answers on its own
  server, and raises an "SSH service" incident if it stays down.
- Open and Closed / recovered incidents, lifecycle timelines, filters and pagination.
- Separate notification delivery log with accurate counts across retained history.
- Dashboard setup, server pairing and optional alert-sender priorities.
- Optional service checks per server: pick common services (HTTP, MySQL, Redis and more) or
  add any name and TCP port; each server checks only its own list.
- Add a server from the dashboard: give its SSH login and the monitor is installed
  and paired automatically.
- One majority-elected SMTP sender with durable delivery records.
- SMTP sign-in by username and password, Microsoft 365 (OAuth) or none.
- Optional alert recipients per server (To), with the default recipients in Cc.
- Chosen dashboard login during installation and automatic network selection
  when only one eligible local address exists.
- Monitor data in `/opt/aivid-healthmonitor/data`.
- One HTTPS listener on 8282; SMTP connects outbound to the configured relay.
- Optional, token-protected Prometheus `/metrics` for Grafana, off until enabled with
  `sudo aivid-healthctl metrics-token`. See [docs/GRAFANA.md](docs/GRAFANA.md).

The monitor is a standalone systemd service. It does not manage Kubernetes
workloads, restart container runtimes or modify firewall rules.

## Repository contents

| Path | Contents |
| --- | --- |
| `backend/src/aivid_health/` | Monitoring, dashboard, HTTPS APIs, pairing, alert coordination and SMTP |
| `backend/src/aivid_health/static/` | Dashboard HTML, CSS and JavaScript |
| `installer/src/aivid_installer/` | Installer, setup and service-management commands |
| `tests/` | Unit and integration tests, fault-injection harnesses and benchmark |
| `tools/` | Offline build, signing, verification, and `.run` and `.deb` packaging |
| `packaging/` | Bundled Python, pinned wheels, public verification key, systemd unit and `.deb` package scripts |
| `deploy/` | `deploy.sh`: install, upgrade or check many servers over SSH |
| `docs/` | Deployment, Grafana and development guides, installation/user manuals, release notes |

The original proprietary `LICENSE` is retained. Never commit signing keys, tokens,
passwords, node databases or `deploy/servers.conf`. Password strings in tests are
synthetic test fixtures.

## Install on a server

Build the signed package once on an Ubuntu machine that has the release signing key:

```bash
bash tools/make-deb.sh       # asks for the package name; press Enter for the suggested one
```

Copy the `.deb` to the server, then install it:

```bash
sudo apt install ./aivid-health-monitor_BUILD_ID_amd64.deb
```

On a new server it asks for the dashboard login and finishes the setup. Later packages update
the monitor without questions. See
[Debian package](docs/DEPLOY.md#debian-package) for upgrades and removal.

Or use the signed `AIVID-Health-Monitor.run` from the same build, with its checksum:

```bash
sha256sum -c AIVID-Health-Monitor.run.sha256
sudo bash AIVID-Health-Monitor.run
```

**Several servers at once:** `deploy/deploy.sh install` sets up a pre-paired cluster in one
command. A release can also be built with GitHub Actions. See
[docs/DEPLOY.md](docs/DEPLOY.md) for both.

Open `https://SERVER_IP:8282`. Allow TCP 8282 between peers and from administrator
devices. Add more servers from this dashboard: Server setup > *Add a server automatically*. See [the installation manual](docs/AIVID_Health_Monitor_Installation_Manual.docx)
and [the user manual](docs/AIVID_Health_Monitor_User_Manual.docx).

**A Git checkout is a development tree, not a signed installation package.**
The build tool generates new release manifests, signatures and checksums. Run
`install.sh` only from the resulting extracted signed release. Adding Git metadata
or editing a signed installation tree makes its strict file verification fail;
do not bypass that verification.

### Can I run `install.sh` from a fresh clone?

No. `install.sh` starts `tools/bootstrap.sh`, whose first step verifies the release
signature. That step needs `SHA256SUMS`, `SHA256SUMS.sig`, `RELEASE_MANIFEST.json` and
`RELEASE_MANIFEST.sig`. Those files are created at build time and are deliberately not
in Git, so the script stops at step 1 before changing anything on the server. This
ensures servers only install code that was signed with your key and has not changed.

Build a signed release first (locally on Ubuntu, or on GitHub Actions; see
[docs/DEPLOY.md](docs/DEPLOY.md)), then choose one:

| You want | Do this |
| --- | --- |
| Install on several servers | `bash deploy/deploy.sh install <release-folder>` |
| Install on one server | Copy the `.deb` or `AIVID-Health-Monitor.run` to the server and follow the steps above |
| Use `install.sh` itself | Extract the built `aivid-health-*.tar.gz` and run `sudo bash install.sh` inside that extracted folder, not in the clone |

## Develop and test

See [the development guide](docs/DEVELOPMENT.md) for an offline setup, test
commands and signed-release builds. The shipped offline dependencies target
Linux x86_64 and CPython 3.12. The monitor's supported host installations are
Ubuntu 18.04, 20.04, 22.04, 24.04 and 26.04, and Debian 12, with systemd. The bundled
runtime and wheels need glibc 2.17 or newer. On Ubuntu 18.04/20.04 (cgroup v1) the
service's memory cap is applied through `MemoryLimit`.

[Release verification](docs/RELEASE_VERIFICATION.txt) records the checks made on the
October 2026 build, `1.1.0-20261009.incidents1`. It doesn't cover features added since.

## Alerting limits

Sending alerts requires a strict majority. One server cannot report its own
total failure; two servers cannot elect a sender with one offline. Directory
changes require all members online. SMTP cannot guarantee exactly-once inbox
delivery; uncertain submissions are held for review. Only NVIDIA GPU statistics
are collected in this build. See the manuals for operational details.

## SSH check

Each monitor connects to SSH on its own cluster address (the host in its node URL,
port 22 by default), reads the SSH greeting and disconnects. It never logs in and
holds no SSH keys or passwords. It checks once a minute while SSH is healthy; after a
failure it checks again on the next reading and reports a problem only if that check
fails too. The usual alert rules then apply: by default, three failed readings in a row open a
critical "SSH service" incident with one email, and recovery sends one more.

- **Change the port or turn the check off:** Server setup → *Edit server* →
  *SSH port to check*. Set `0` to turn it off on that server. The setting is per server.
- **What it catches:** sshd stopped or crashed, not listening on that address or
  port, or answering with something other than SSH.
- **What it doesn't catch:** a firewall that blocks SSH only from other machines, or
  logins that fail after the greeting (for example a broken account or key).
- **SSH log:** each check leaves one line such as
  `Connection closed by <server address> port … [preauth]` in the SSH log, about
  1,440 a day. If fail2ban runs in `aggressive` or `ddos` mode, add the server's own
  address to `ignoreip`, or it may block the monitor's checks.

## Monitored services

Each server can also check other services by TCP port. They are optional: a server checks
nothing beyond its resources and SSH unless you choose services for it, and each server has
its own list.

- **Where:** Server setup → *Add a server automatically* or *Edit server* → **Services to
  monitor**. Tick presets (HTTP 80, HTTPS 443, MySQL 3306, PostgreSQL 5432, Redis 6379,
  MongoDB 27017, Elasticsearch 9200, Kubernetes API 6443, RabbitMQ 5672, Prometheus 9090,
  Grafana 3000, FTP 21) or add any name and port. Up to 20 per server. Save on the alert sender.
- **How:** the server's own monitor opens a TCP connection to each port on its cluster address
  and on 127.0.0.1, then closes it without sending anything. Once a minute while all answer;
  after a failure, at every collection.
- **Alerts:** a service counts as down after two failed checks in a row. The usual alert rules
  then apply: by default, three such readings in a row open a critical "Service" incident with
  one email, and recovery sends one more. Removing a service closes its open incident.
- **Shown in:** the servers table (green, red or grey chips), the server cards on Overview, and
  `aivid_service_up` in `/metrics`.
- **What it doesn't catch:** a service that accepts connections but doesn't work. A port check
  confirms that something is listening, not that it answers correctly.

## Alert recipients by server

Each server can have its own alert email recipients. They're optional:

| Server has its own recipients? | To | Cc |
|---|---|---|
| Yes | That server's recipients | The default recipients (Email & thresholds) |
| No | The default recipients | — |

- **Set them** in Server setup: *Alert email recipients (optional)* when adding a server,
  or later in *Edit server*. Separate addresses with commas; leave blank to use the defaults.
  Changing only the recipients doesn't need every server online.
- **Who sends:** the elected alert sender sends every email, as before. The lists are stored
  in the shared settings, so a new sender after failover uses them too.
- **Test emails** always go to the default recipients.
- **Delivery records** keep the To and Cc lists used for each alert.

## Edit a server

Server setup → **Edit** beside a server opens everything about it in one form: name, address,
alert priority, alert email recipients, monitoring options (metrics interval, SSH port, missing-GPU
alert) and services.

- **From any dashboard:** if another server is the alert sender, the change is passed on to it.
- **Priority:** the lowest number becomes the alert sender, so a new priority can move that role to
  another server within a minute. Each number can be used once.
- **Name, address and priority** need every server online. While such a change is being saved, **no
  alert emails are sent**. If a server stops answering in that moment, the page names it and the
  change finishes when that server is back.
- **Monitoring options** need only that server online, with a build that has this form.

## Add a server automatically

Server setup → *Add a server automatically* installs the monitor on a new server and adds it,
from the alert sender's dashboard. No terminal is needed on the new server.

1. Enter the server name, its IP address or host name, SSH port, SSH username and password.
   A sudo password is needed only if it differs from the SSH password. Priority and alert
   email recipients are optional.
2. Click **Connect**. The dashboard shows the server's SSH host key, its OS, whether sudo
   works and whether the monitor is already there. Check the host key on the new server
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), tick the box and click
   **Install and add server**.
3. The alert sender copies its own signed installer over SSH, installs it with
   `--address https://<server>:8282`, gets the pairing code and adds the server. Progress is
   shown step by step; it takes a few minutes.

- **Login:** the new server gets the same dashboard login as the alert sender (its password
  hash is copied; there is no new password to remember). Logins are per server afterwards.
- **Passwords:** the SSH and sudo passwords are used for this connection only. They are never
  saved, logged or sent anywhere else. The audit log records who was added and from which host.
- **Host key:** the install connection only proceeds if the host key matches the one you confirmed.
- **Already installed:** a standalone server that already has the monitor is paired without
  reinstalling. Retrying after a failure is safe.
- **Only way in the dashboard:** the paste-a-pairing-code form was removed. If a pairing is
  interrupted (the code expired before the server joined), the dashboard shows *Resume pairing*:
  run `sudo aivid-healthctl pair-code` on the new server and paste the code it prints.
- **Key-only SSH:** the dashboard logs in with a password. A server that allows only SSH keys
  needs password login allowed for that user while it is being added.
- **Needs:** SSH (TCP 22 or your port) and TCP 8282 open from the alert sender to the new
  server; a supported Ubuntu or Debian host; a user that is root or may use sudo. The alert
  sender must run a build that kept its installer (December 2026 or later): each install now
  keeps a copy of its `.run` in `/opt/aivid-health/releases/<build>/`.
- SSH uses the bundled `paramiko` library; nothing is installed on the alert sender's system.

## SMTP sign-in

Under **Email & thresholds → SMTP connection**, choose how the monitor signs in to the
mail server:

| Authentication | Use it for | Fields |
|---|---|---|
| **Username and password** | Most SMTP servers and relays that need a login | Username, password; STARTTLS or TLS |
| **Microsoft 365 (OAuth)** | Exchange Online, where basic SMTP login is being retired | Mailbox, directory (tenant) ID, application (client) ID, client secret; STARTTLS |
| **None** | An internal relay that accepts mail from the servers' addresses | No login; any transport, including plain |

Passwords and client secrets are stored encrypted in the replicated settings, never
shown again in the dashboard, and kept if you leave the field blank when saving.

**Microsoft 365 setup (done once by a Microsoft 365 administrator):**

1. In Microsoft Entra ID, register an application and create a client secret. Note the
   directory (tenant) ID, the application (client) ID and the secret's *value*.
2. Under **API permissions**, add *Office 365 Exchange Online → Application permissions →
   SMTP.SendAsApp*, then grant admin consent.
3. In Exchange Online PowerShell, register the app and give it the sending mailbox:
   `New-ServicePrincipal -AppId <client ID> -ObjectId <enterprise application object ID>`, then
   `Add-MailboxPermission -Identity <mailbox> -User <client ID> -AccessRights FullAccess`.
4. Make sure SMTP AUTH is allowed for that mailbox:
   `Set-CASMailbox -Identity <mailbox> -SmtpClientAuthenticationDisabled $false`.
5. In the dashboard: host `smtp.office365.com`, port `587`, transport STARTTLS,
   authentication *Microsoft 365 (OAuth)*, the mailbox and the three app values. The
   sender email is normally the same mailbox. Save, then use **Send test email**.

The monitor uses the OAuth client-credentials flow: no person signs in and nothing
expires except the client secret, so renew the secret in Entra ID and the dashboard before
its end date. Every server that can become the alert sender needs outbound HTTPS to
`login.microsoftonline.com` and TCP 587 to `smtp.office365.com`. Upgrade every server
before switching to Microsoft 365: an older build ignores the new setting and tries a
password login.

## Dashboard and email customization

The dashboard and emails use the configured server names. Immutable server keys remain internal for safe pairing and alert coordination. Login passwords have no minimum length (empty values accepted; maximum 256 characters); existing password hashes and accounts are retained.

On the current alert sender dashboard:

- **Appearance** edits the AIVID identity on the left and customer identity on the right. Both names and logos replicate to the cluster. The supplied AIVID vector is the default dashboard logo; mail embeds a PNG copy.
- **Email design** edits offline, recovery, resource and test subjects, heading, body, footer and accent color. Safe `{placeholders}` insert server names and event details into a professional HTML layout. A plain-text alternative is always included. Preview does not send mail.
- **Server setup** controls optional unique alert priorities. Blank uses registration order. Only the elected sender sends; in a three-node cluster server 2 reports server 1's outage while server 3 stays on standby.

Upgrade every member before saving the new shared branding or email options. Older SMTP/threshold settings gain defaults without discarding their values. Logo uploads are resized in the browser to keep replicated records small. No external fonts, scripts or hosted image services are used. The product still has exactly one HTTPS listener on TCP 8282.
