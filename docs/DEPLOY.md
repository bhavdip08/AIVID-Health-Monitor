# Fast deployment

The process has two automated parts:

1. **GitHub Actions builds, tests and signs** `AIVID-Health-Monitor.run` when you push a tag.
2. **`deploy/deploy.sh` installs it on all servers in one command.** The servers come up
   already paired with each other, so you don't pair them in the dashboard.

The only manual step left is entering SMTP settings once in a dashboard.

## One-time setup (about 15 minutes)

**1. Create the release signing key** on your Ubuntu admin machine. Back the key up
privately; every future release must be signed with it.
```bash
install -d -m 700 ~/.config/aivid-health-release
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out ~/.config/aivid-health-release/signing-key.pem
chmod 600 ~/.config/aivid-health-release/signing-key.pem
```

**2. Store the key in GitHub** as the Actions secret `RELEASE_SIGNING_KEY`:
```bash
gh secret set RELEASE_SIGNING_KEY < ~/.config/aivid-health-release/signing-key.pem
```
Or use the repository's Settings → Secrets and variables → Actions → New repository
secret, and paste the full contents of `signing-key.pem`.

**3. Set up the admin machine.** Use an Ubuntu x86_64 machine. It needs `ssh`, `scp`,
`openssl`, `sha256sum` and `tar` (all present on a standard Ubuntu install), plus SSH
key access to every server. `sudo`
may prompt for a password; the script opens an interactive terminal for that.

**4. List your servers:**
```bash
cp deploy/servers.conf.example deploy/servers.conf   # then edit: id, ssh target, IP
```
The first line has alert-sender priority 1. Use at least 3 servers. Open TCP 8282 between
all servers and from admin machines.

## Every release (about 5 minutes)

```bash
git tag v1.1.0-2 && git push origin v1.1.0-2
```
GitHub Actions runs the unit tests, builds and signs the installer, and attaches these
files to a GitHub Release:
- `AIVID-Health-Monitor.run` and `.run.sha256`
- `aivid-health-monitor_*_amd64.deb` and its `.sha256` (see [Debian package](#debian-package))
- `aivid-health-*.tar.gz` and its `.sha256`

You can also start a build without a tag from the Actions tab (**Run workflow**).

Download the release files into a folder, for example `~/aivid-release/`:
```bash
gh release download v1.1.0-2 -D ~/aivid-release
```

## Alternative: build locally without GitHub

Use this to keep the signing key off GitHub, or to build without network access. Build on
the Ubuntu admin machine from the repository root. The release must still be signed,
because every server checks the signature before installing.

Commit your changes, then run one command. It needs `git`, `openssl` and `dpkg-deb`, but no
`sudo` or internet access:
```bash
bash tools/make-deb.sh
```
The script sets up the bundled Python the first time, exports the last commit, signs the release
and checks the result. It writes these to `dist/<build ID>/`:
- `aivid-health-monitor_<build ID>_amd64.deb` (see [Debian package](#debian-package))
- `AIVID-Health-Monitor.run`
- `aivid-health-<build ID>.tar.gz`
- a `.sha256` file for each

It prints the command to install the package.

- **Signing key:** `~/.config/aivid-health-release/signing-key.pem`. To use another path, set
  `AIVID_SIGNING_KEY=/path/to/key.pem`. The script never creates a key.
- **Package name:** the script asks for it. Press Enter to use the suggested version number, or type:
  - **any name,** such as `Aivid-Health-Monitor_Beta_V1R1.0.0` (letters, digits, `.`, `_` and `-`).
    The file becomes `<name>.deb`, and the version inside it is numbered automatically, because
    Debian versions must start with a digit and can't contain `_`. `apt` shows that version;
  - **a version,** such as `1.2.0`. It becomes the package version (the build ID).

  To skip the question, give the name: `bash tools/make-deb.sh 1.1.0-build.15`.
- **Version number (build ID):** the suggestion is newer than every build in `dist/` or installed on
  this machine, for example `1.1.0-build.11` after `1.1.0-build.10`. It always uses the neutral word
  `build`, because customers see this version. Don't put a customer's name in it. It can't see other servers: if
  they run something newer, type a higher version. Names and versions already used there are refused.
- **Uncommitted changes** are listed in a warning and left out of the build.

To install the build on several servers, use its folder as the release folder in the commands
below, for example `bash deploy/deploy.sh install dist/1.1.0-build.11`.

## First install

```bash
bash deploy/deploy.sh install ~/aivid-release
```
For each server, the script:
1. Generates the cluster keys once, in `deploy/cluster/`.
2. Copies the installer and that server's config to the server.
3. Runs the installer's `--check`, then installs.
4. Waits until the service is active and HTTPS 8282 answers before moving to the next server.

When it finishes:
- Log in at `https://<server-ip>:8282` with the `admin` password from
  `deploy/cluster/<id>/credentials.txt`, and change the password.
- Enter SMTP settings once. They replicate to the other servers. Send a test email.
- **Back up `deploy/cluster/` privately.** It contains the cluster CA key. It is in
  `.gitignore`; never commit it.

## Upgrades

```bash
bash deploy/deploy.sh upgrade ~/aivid-release
```
Servers are upgraded one at a time, in reverse priority order, so standbys go first and the
sender goes last. Each server must be healthy before the script moves on. Configuration,
logins, pairing and history are kept. If one server fails, the script stops and leaves
the remaining servers untouched.

## Debian package

`aivid-health-monitor_<build ID>_amd64.deb` wraps the signed `.run`, for servers you manage
with `apt`. One file covers every supported Ubuntu and Debian release, and it needs no internet
access. `deploy.sh` and *Add a server automatically* keep using the `.run`.

```bash
sudo apt install ./aivid-health-monitor_1.1.0-build.13_amd64.deb
```
- **First install:** the same command asks for the dashboard login, and for the address if the server
  has several, then finishes the setup. If it is interrupted, run
  `sudo dpkg --configure aivid-health-monitor` to continue.
- **Without a terminal** (automation, or `DEBIAN_FRONTEND=noninteractive`) nobody can choose a login, so
  the package only unpacks. Finish with `sudo aivid-health-setup`, which also takes installer options
  such as `--address https://SERVER-IP` and `--credentials-file FILE`.
- **Upgrade:** `sudo apt install ./<newer>.deb`. The monitor is updated without questions, and
  settings, login, pairing and history are kept. If the new build doesn't start, the previous one
  is restored and `apt` reports an error. Fix the cause and run
  `sudo dpkg --configure aivid-health-monitor`, or install a fixed package.
- **A server installed from the `.run`** moves to the package the same way, with one
  `apt install`. After that, keep using packages, so `apt` shows the build that is running.
- **Going back** to a build that was installed on the server before is refused.
- **Remove:** `sudo apt remove aivid-health-monitor` deletes the program and keeps settings and
  history, so installing again brings the same server back. `sudo apt purge aivid-health-monitor`
  deletes those too, including the server's keys.
- **Verification:** `apt` doesn't check signatures on a local file. The installer inside still
  checks the release signature and every checksum before anything is activated.
- **Build IDs** must be valid Debian versions: start with a digit, then letters, digits, `.` and `-`.

## Check all servers

```bash
bash deploy/deploy.sh status
```

## Notes
- **Try the first rollout on 3 test VMs first.** The pre-paired flow uses the bundled
  `prepare-cluster.sh`. You can also install one server and add the rest from its dashboard.
- **To add a server to an existing cluster,** use Server setup > *Add a server automatically* on
  the alert sender's dashboard (see the README).
  `deploy.sh install` refuses to reuse `deploy/cluster/` if a listed server has no config there.
- **The installer's signature check is never bypassed.** The CI builds from `git archive`,
  so local files cannot get into a release.
