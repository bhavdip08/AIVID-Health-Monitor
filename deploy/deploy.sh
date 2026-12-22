#!/usr/bin/env bash
# One-command rollout of a signed AIVID Health Monitor release to many servers.
#
#   deploy/deploy.sh install <release-dir>   first install, servers come up already paired
#   deploy/deploy.sh upgrade <release-dir>   rolling upgrade, one server at a time
#   deploy/deploy.sh status                  service state and HTTPS 8282 check on every server
#
# <release-dir> holds the files from the CI build (or tools/build_*.py):
#   AIVID-Health-Monitor.run, AIVID-Health-Monitor.run.sha256, aivid-health-*.tar.gz
#
# Servers are listed in deploy/servers.conf (copy servers.conf.example).
# Run from an Ubuntu (x86_64) admin machine with ssh/scp access to every server.
set -Eeuo pipefail
umask 077

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SERVERS_FILE="${SERVERS_FILE:-${HERE}/servers.conf}"
CLUSTER_DIR="${CLUSTER_DIR:-${HERE}/cluster}"
SSH_OPTS="${SSH_OPTS:--o ControlMaster=auto -o ControlPath=~/.ssh/aivid-%r@%h:%p -o ControlPersist=10m}"
PORT=8282

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo; echo "==> $*"; }

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

IDS=(); TARGETS=(); IPS=()
load_servers() {
  [[ -f "${SERVERS_FILE}" ]] || die "Missing ${SERVERS_FILE}. Copy deploy/servers.conf.example and edit it."
  while read -r id target ip _; do
    [[ -z "${id}" || "${id}" == \#* ]] && continue
    [[ "${id}" =~ ^[A-Za-z0-9_-]{1,40}$ ]] || die "Invalid server id: ${id}"
    [[ -n "${target}" && -n "${ip}" ]] || die "Each line needs: id ssh-target ip (line for ${id})"
    IDS+=("${id}"); TARGETS+=("${target}"); IPS+=("${ip}")
  done < "${SERVERS_FILE}"
  (( ${#IDS[@]} >= 1 && ${#IDS[@]} <= 32 )) || die "List 1 to 32 servers"
  (( ${#IDS[@]} >= 3 )) || echo "WARNING: fewer than 3 servers - offline alerts need a majority of independent observers."
}

check_release() {
  RELEASE_DIR="$(cd -- "$1" && pwd -P)" || die "Release directory not found: $1"
  RUN="${RELEASE_DIR}/AIVID-Health-Monitor.run"
  [[ -f "${RUN}" && -f "${RUN}.sha256" ]] || die "AIVID-Health-Monitor.run and its .sha256 must be in ${RELEASE_DIR}"
  (cd -- "${RELEASE_DIR}" && sha256sum -c --status AIVID-Health-Monitor.run.sha256) || die "Installer checksum mismatch"
}

remote() { local target="$1"; shift; ssh ${SSH_OPTS} -t "${target}" "$@"; }

wait_healthy() {
  local target="$1" id="$2"
  for _ in $(seq 1 30); do
    if ssh ${SSH_OPTS} "${target}" "systemctl is-active --quiet aivid-health.service && \
         code=\$(curl -ks -o /dev/null -w '%{http_code}' https://127.0.0.1:${PORT}/) && [ \"\$code\" != 000 ]" 2>/dev/null; then
      echo "    ${id}: service active and HTTPS ${PORT} answering"; return 0
    fi
    sleep 5
  done
  die "${id} did not become healthy. Check: ssh ${target} sudo aivid-healthctl logs"
}

# Copy the installer (and optionally a node config) to a private temp dir on the server.
push_files() {
  local target="$1" node_dir="${2:-}" tmp
  tmp="$(ssh ${SSH_OPTS} "${target}" 'umask 077; mktemp -d -t aivid-deploy.XXXXXXXX')"
  scp ${SSH_OPTS} -q "${RUN}" "${RUN}.sha256" "${target}:${tmp}/"
  if [[ -n "${node_dir}" ]]; then
    ssh ${SSH_OPTS} "${target}" "mkdir -m 700 '${tmp}/node'"
    # credentials.txt stays on the admin machine only.
    find "${node_dir}" -maxdepth 1 -type f ! -name credentials.txt -exec scp ${SSH_OPTS} -q {} "${target}:${tmp}/node/" \;
  fi
  echo "${tmp}"
}

prepare_cluster() {
  if [[ -d "${CLUSTER_DIR}" ]]; then
    for id in "${IDS[@]}"; do
      [[ -f "${CLUSTER_DIR}/${id}/node.json" ]] || die "${CLUSTER_DIR} exists but has no config for ${id}. Move it away to generate a new cluster."
    done
    echo "    Reusing existing cluster configuration in ${CLUSTER_DIR}"
    return
  fi
  local archive work root nodes=()
  archive="$(ls "${RELEASE_DIR}"/aivid-health-*.tar.gz 2>/dev/null | head -n1)"
  [[ -n "${archive}" ]] || die "aivid-health-*.tar.gz (signed release archive) is needed in ${RELEASE_DIR} to generate cluster keys"
  if [[ -f "${archive}.sha256" ]]; then
    (cd -- "${RELEASE_DIR}" && sha256sum -c --status "$(basename "${archive}").sha256") || die "Release archive checksum mismatch"
  fi
  work="$(mktemp -d -t aivid-prepare.XXXXXXXX)"
  tar -xzf "${archive}" -C "${work}" --no-same-owner
  root="$(find "${work}" -mindepth 1 -maxdepth 1 -type d | head -n1)"
  for i in "${!IDS[@]}"; do nodes+=(--node "${IDS[$i]}=https://${IPS[$i]}:${PORT}"); done
  # prepare-cluster.sh verifies the release signature, then writes one private config per server.
  if ! bash "${root}/prepare-cluster.sh" "${nodes[@]}" --output "${CLUSTER_DIR}"; then
    rm -rf -- "${work}"; die "Cluster configuration could not be generated"
  fi
  rm -rf -- "${work}"
}

cmd_install() {
  check_release "$1"; load_servers
  log "Generating paired cluster configuration (priority follows servers.conf order)"
  prepare_cluster
  for i in "${!IDS[@]}"; do
    local id="${IDS[$i]}" target="${TARGETS[$i]}" tmp
    log "Installing on ${id} (${target})"
    tmp="$(push_files "${target}" "${CLUSTER_DIR}/${id}")"
    remote "${target}" "set -e; cd '${tmp}'; sha256sum -c --quiet AIVID-Health-Monitor.run.sha256; \
      sudo bash ./AIVID-Health-Monitor.run --check; \
      sudo bash ./AIVID-Health-Monitor.run --config '${tmp}/node/node.json'; \
      rc=\$?; rm -rf -- '${tmp}'; exit \$rc" || { ssh ${SSH_OPTS} "${target}" "rm -rf -- '${tmp}'" || true; die "Install failed on ${id}"; }
    wait_healthy "${target}" "${id}"
  done
  log "Done. Dashboards: $(for ip in "${IPS[@]}"; do printf 'https://%s:%s ' "${ip}" "${PORT}"; done)"
  echo "    Initial logins are in ${CLUSTER_DIR}/<server>/credentials.txt (user: admin). Change them at first login."
  echo "    Remaining one-time step: enter SMTP settings once in any dashboard (they replicate) and send a test email."
  echo "    Back up ${CLUSTER_DIR} somewhere private; it holds the cluster CA key. Never commit it."
}

cmd_upgrade() {
  check_release "$1"; load_servers
  # Standbys first, priority-1 server (normally the alert sender) last.
  for (( i=${#IDS[@]}-1; i>=0; i-- )); do
    local id="${IDS[$i]}" target="${TARGETS[$i]}" tmp
    log "Upgrading ${id} (${target})"
    tmp="$(push_files "${target}")"
    remote "${target}" "set -e; cd '${tmp}'; sha256sum -c --quiet AIVID-Health-Monitor.run.sha256; \
      sudo bash ./AIVID-Health-Monitor.run --check; sudo bash ./AIVID-Health-Monitor.run; \
      rc=\$?; rm -rf -- '${tmp}'; exit \$rc" || { ssh ${SSH_OPTS} "${target}" "rm -rf -- '${tmp}'" || true; die "Upgrade failed on ${id}; remaining servers were not touched."; }
    wait_healthy "${target}" "${id}"
    sleep 15   # let it rejoin the cluster before taking the next member down
  done
  log "All servers upgraded. Refresh dashboards with Ctrl+Shift+R."
}

cmd_status() {
  load_servers
  for i in "${!IDS[@]}"; do
    local id="${IDS[$i]}" target="${TARGETS[$i]}"
    state="$(ssh ${SSH_OPTS} "${target}" "systemctl is-active aivid-health.service; curl -ks -o /dev/null -w '%{http_code}' https://127.0.0.1:${PORT}/" 2>/dev/null | tr '\n' ' ')" || state="unreachable"
    printf '%-20s %-30s %s\n' "${id}" "${target}" "${state}"
  done
}

case "${1:-}" in
  install) [[ $# -eq 2 ]] || usage; cmd_install "$2" ;;
  upgrade) [[ $# -eq 2 ]] || usage; cmd_upgrade "$2" ;;
  status)  cmd_status ;;
  *) usage ;;
esac
