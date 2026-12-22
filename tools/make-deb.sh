#!/usr/bin/env bash
# Build the signed .deb (and .run) on this Ubuntu machine with one command, without GitHub or internet:
#   bash tools/make-deb.sh              next build ID after the newest one found on this machine
#   bash tools/make-deb.sh BUILD_ID     a build ID you choose, such as 1.1.0-avaada.11
# It builds the last commit and writes to dist/BUILD_ID/. No sudo needed; nothing is installed.
# The key is ~/.config/aivid-health-release/signing-key.pem unless AIVID_SIGNING_KEY names another file.
set -Eeuo pipefail
umask 022
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
case "${1:-}" in -h|--help) sed -n '2,6s/^# //p' "tools/$(basename -- "${BASH_SOURCE[0]}")"; exit 0;; esac
(( $# <= 1 )) || die "Give at most one build ID"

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
next_id() {
  local newest
  newest="$(known_ids | grep -E '^[0-9][0-9.]*-[A-Za-z][A-Za-z0-9]*\.[0-9]+$' | sort -V | tail -n 1 || true)"
  if [[ "$newest" =~ ^(.*)-([A-Za-z0-9]+)\.([0-9]+)$ ]]; then
    if [[ "${BASH_REMATCH[1]}" == "$VERSION" ]]; then
      echo "$VERSION-${BASH_REMATCH[2]}.$((10#${BASH_REMATCH[3]} + 1))"
    else
      echo "$VERSION-${BASH_REMATCH[2]}.1"
    fi
  else
    echo "$VERSION-local.1"
  fi
}
BUILD_ID="${1:-$(next_id)}"
[[ "$BUILD_ID" =~ ^[0-9][A-Za-z0-9.]*(-[A-Za-z0-9.]+)*$ ]] ||
  die "Build ID $BUILD_ID: start with a digit, then use letters, digits, '.' and '-'"
if known_ids | grep -Fxq -- "$BUILD_ID"; then
  die "Build ID $BUILD_ID was already used on this machine. Choose a new one."
fi

CHANGES="$(git status --porcelain)"
echo "Building $BUILD_ID from commit $(git log -1 --format='%h %s')"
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

echo "[4/4] Checking the results"
DEB="aivid-health-monitor_${BUILD_ID}_amd64.deb"
(cd "$WORK/out" && sha256sum --check --quiet -- *.sha256)
[[ "$(dpkg-deb -f "$WORK/out/$DEB" Version)" == "$BUILD_ID" ]] || die "The package has the wrong version"
# Only a complete, checked build reaches dist/.
mv -- "$WORK/out" "dist/$BUILD_ID"

echo
echo "Done: $PWD/dist/$BUILD_ID/$DEB"
echo "Signed with public key SHA-256 $(openssl pkey -in "$KEY" -pubout | sha256sum | cut -d' ' -f1)"
echo
echo "Install or upgrade:  sudo apt install $PWD/dist/$BUILD_ID/$DEB"
echo "New server only:     sudo aivid-health-setup"
if [[ -n "$CHANGES" ]]; then echo "Reminder: uncommitted changes are not in this build."; fi
