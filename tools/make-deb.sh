#!/usr/bin/env bash
# Build the signed .deb (and .run) on this Ubuntu machine with one command, without GitHub or internet:
#   bash tools/make-deb.sh              asks for a package name; Enter uses the next version number
#   bash tools/make-deb.sh NAME         uses NAME without asking: any file name, or a version such as 1.2.0
# It builds the last commit and writes to dist/BUILD_ID/. No sudo needed; nothing is installed.
# The key is ~/.config/aivid-health-release/signing-key.pem unless AIVID_SIGNING_KEY names another file.
set -Eeuo pipefail
umask 022
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
case "${1:-}" in -h|--help) sed -n '2,6s/^# //p' "tools/$(basename -- "${BASH_SOURCE[0]}")"; exit 0;; esac
(( $# <= 1 )) || die "Give at most one package name"

[[ "$(uname -sm)" == "Linux x86_64" ]] || die "Run this on Ubuntu or Debian, x86_64"
for tool in git tar openssl sha256sum dpkg-deb; do
  command -v "$tool" >/dev/null || die "Required command missing: $tool"
done
git rev-parse --verify -q HEAD >/dev/null || die "Run this in a Git clone of the repository"
KEY="${AIVID_SIGNING_KEY:-$HOME/.config/aivid-health-release/signing-key.pem}"
[[ -r "$KEY" ]] || die "Signing key not found: $KEY
Copy your existing release key there; every release must be signed with the same key.
If you have never had one, see 'One-time setup' in docs/DEPLOY.md."

VERSION="$(git show HEAD:VERSION | tr -d '[:space:]')"

# Build IDs already used here: built packages, and releases installed on this machine.
known_ids() {
  local path
  for path in dist/*/ /opt/aivid-health/releases/*/; do
    [[ -d "$path" ]] && basename -- "$path"
  done
  return 0
}
VERSION_FORMAT='^[0-9][A-Za-z0-9.]*(-[A-Za-z0-9.]+)*$'
NAME_FORMAT='^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'
# The next version number, such as 1.1.0-build.13: always newer than every build already on this
# machine, and always with the neutral word "build", because customers see it.
next_id() {
  local id candidate newest="" last=0
  local -a candidates
  while read -r id; do
    [[ "$id" =~ $VERSION_FORMAT ]] || continue
    if [[ "$id" =~ ^(.*)-[A-Za-z][A-Za-z0-9]*\.([0-9]+)$ && "${BASH_REMATCH[1]}" == "$VERSION" ]] &&
       (( 10#${BASH_REMATCH[2]} > last )); then last=$((10#${BASH_REMATCH[2]})); fi
    if [[ -z "$newest" ]] || dpkg --compare-versions "$id" gt "$newest"; then newest="$id"; fi
  done < <(known_ids)
  candidates=("$VERSION-build.$((last + 1))")
  if [[ "$newest" =~ ^(.*)-([A-Za-z][A-Za-z0-9]*)\.([0-9]+)$ ]]; then
    candidates+=("${BASH_REMATCH[1]}-build.$((10#${BASH_REMATCH[3]} + 1))"
                 "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}.$((10#${BASH_REMATCH[3]} + 1))")
  fi
  candidates+=("$newest-build.1")
  for candidate in "${candidates[@]}"; do
    if [[ -z "$newest" ]] || dpkg --compare-versions "$candidate" gt "$newest"; then echo "$candidate"; return; fi
  done
}
# A version such as 1.2.0 becomes the package version. Any other name only names the .deb file, because
# Debian versions must start with a digit and can't contain '_'; the version is then numbered automatically.
# Sets BUILD_ID and DEB, or PROBLEM if the name can't be used.
use_name() {
  local name="${1%.deb}" used
  PROBLEM=""
  if [[ "$name" =~ $VERSION_FORMAT ]]; then
    BUILD_ID="$name"
    DEB="aivid-health-monitor_${BUILD_ID}_amd64.deb"
    if known_ids | grep -Fxq -- "$BUILD_ID"; then PROBLEM="Version '$name' was already used on this machine. Choose a new one."; fi
  elif [[ "$name" =~ $NAME_FORMAT ]]; then
    BUILD_ID="$SUGGESTED"
    DEB="$name.deb"
    for used in dist/*/"$DEB"; do
      if [[ -e "$used" ]]; then PROBLEM="'$DEB' already exists: $used. Choose a new name."; fi
    done
  else
    PROBLEM="'$name' can't be used: start with a letter or digit, then use letters, digits, '.', '_' and '-' (up to 100, no spaces)"
  fi
}
SUGGESTED="$(next_id)"
if [[ -n "${1:-}" || ! -t 0 ]]; then
  use_name "${1:-$SUGGESTED}"  # Without a terminal to ask on, use the next version number.
  [[ -z "$PROBLEM" ]] || die "$PROBLEM"
else
  while :; do
    read -r -p "Package name [$SUGGESTED]: " NAME || { echo; die "No package name given"; }
    use_name "${NAME:-$SUGGESTED}"
    [[ -n "$PROBLEM" ]] || break
    printf '%s\n' "$PROBLEM"
  done
fi
while read -r id; do
  if dpkg --compare-versions "$BUILD_ID" lt "$id" 2>/dev/null; then
    echo "WARNING: $BUILD_ID is older than $id, already on this machine. apt will treat it as a downgrade."
    break
  fi
done < <(known_ids | sort -rV)

CHANGES="$(git status --porcelain)"
echo "Building $DEB (version $BUILD_ID) from commit $(git log -1 --format='%h %s')"
if [[ -n "$CHANGES" ]]; then
  printf 'WARNING: these uncommitted changes are NOT in this build. Commit them first to include them:\n%s\n' "$CHANGES"
fi

mkdir -p .build dist
WORK="$(mktemp -d "$PWD/.build/make-deb.XXXXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

echo "[1/4] Preparing the bundled Python and offline dependencies"
if [[ ! -x .venv/bin/python ]]; then
  if [[ ! -x .build/python/bin/python3 ]]; then
    mkdir "$WORK/python"
    tar -xzf packaging/runtime/cpython-*.tar.gz --strip-components=1 -C "$WORK/python"
    rm -rf .build/python
    mv "$WORK/python" .build/python
  fi
  .build/python/bin/python3 -m venv .venv
fi
.venv/bin/python -m pip install -q --disable-pip-version-check --no-input --no-index --require-hashes \
  --find-links packaging/wheelhouse -r requirements.lock

echo "[2/4] Building and signing the release"
mkdir "$WORK/source" "$WORK/out"
git archive HEAD | tar -x -C "$WORK/source"
.venv/bin/python "$WORK/source/tools/build_release.py" --source "$WORK/source" \
  --runtime-dir "$WORK/source/packaging/runtime" --wheelhouse "$WORK/source/packaging/wheelhouse" \
  --signing-key "$KEY" --build-id "$BUILD_ID" --output "$WORK/out/aivid-health-$BUILD_ID.tar.gz" \
  >"$WORK/build.log" 2>&1 || { cat "$WORK/build.log" >&2; die "The release build failed"; }

echo "[3/4] Creating the installer and the .deb"
.venv/bin/python "$WORK/source/tools/build_easy_installer.py" "$WORK/out/aivid-health-$BUILD_ID.tar.gz" "$WORK/out/AIVID-Health-Monitor.run" >/dev/null
.venv/bin/python "$WORK/source/tools/build_deb.py" "$WORK/out/AIVID-Health-Monitor.run" "$WORK/out" >/dev/null
BUILT="aivid-health-monitor_${BUILD_ID}_amd64.deb"
if [[ "$DEB" != "$BUILT" ]]; then
  (cd "$WORK/out" && sha256sum --check --quiet -- "$BUILT.sha256" && mv -- "$BUILT" "$DEB" &&
    rm -- "$BUILT.sha256" && sha256sum -- "$DEB" >"$DEB.sha256")
fi

echo "[4/4] Checking the results"
(cd "$WORK/out" && sha256sum --check --quiet -- *.sha256)
[[ "$(dpkg-deb -f "$WORK/out/$DEB" Version)" == "$BUILD_ID" ]] || die "The package has the wrong version"
# Only a complete, checked build reaches dist/.
mv -- "$WORK/out" "dist/$BUILD_ID"

echo
echo "Done: dist/$BUILD_ID/$DEB"
echo "Version shown by apt: $BUILD_ID"
echo "Signed with public key SHA-256 $(openssl pkey -in "$KEY" -pubout | sha256sum | cut -d' ' -f1)"
echo
echo "Install or upgrade:  sudo apt install ./dist/$BUILD_ID/$DEB"
echo "A new server asks for the dashboard login during the installation."
if [[ -n "$CHANGES" ]]; then echo "Reminder: uncommitted changes are not in this build."; fi
