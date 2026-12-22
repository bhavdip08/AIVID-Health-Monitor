#!/usr/bin/env python3
"""Wrap the signed AIVID-Health-Monitor.run in a Debian package (needs dpkg-deb, so Ubuntu or Debian)."""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

PACKAGE = "aivid-health-monitor"
TEMPLATES = Path(__file__).resolve().parents[1] / "packaging/deb"
MARKER = b"\n__AIVID_ARCHIVE_BELOW__\n"


def read_installer(path):
    """Check the .run's own checksum and return (manifest, license text, build time)."""
    header, found, payload = path.read_bytes().partition(MARKER)
    digest = re.search(rb'^echo "([0-9a-f]{64})  \$\{TEMP_DIR\}/release\.tar\.gz"', header, re.M)
    if not found or not digest:
        raise ValueError(f"{path} is not an AIVID-Health-Monitor.run")
    if hashlib.sha256(payload).hexdigest() != digest.group(1).decode():
        raise ValueError(f"{path} is damaged: its checksum does not match")
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        member = next(m for m in archive if m.name.count("/") == 1 and m.name.endswith("/RELEASE_MANIFEST.json"))
        manifest = json.load(archive.extractfile(member))
        licence = archive.extractfile(member.name.split("/")[0] + "/LICENSE").read().decode()
    return manifest, licence, int(member.mtime)


def deb_version(build_id):
    """Build IDs such as 1.1.0-avaada.10 are valid Debian versions and sort correctly (.9 before .10)."""
    if not re.fullmatch(r"[0-9][A-Za-z0-9.]*(-[A-Za-z0-9.]+)*", build_id):
        raise ValueError(f"Build ID {build_id} is not a Debian version: start with a digit and use letters, digits, '.' and '-'")
    return build_id


def template(name, values):
    text = (TEMPLATES / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    for key, value in values.items():
        text = text.replace(f"@@{key}@@", str(value))
    if "@@" in text:
        raise ValueError(f"Unfilled value in packaging/deb/{name}")
    return text


def build(run_file, output_dir):
    manifest, licence, stamp = read_installer(run_file)
    version = deb_version(manifest["build_id"])
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / f"{PACKAGE}_{version}_amd64.deb"
    with tempfile.TemporaryDirectory(prefix="aivid-deb-") as temp:
        stage = Path(temp) / "stage"
        files = {
            f"usr/lib/{PACKAGE}/AIVID-Health-Monitor.run": (run_file.read_bytes(), 0o644),
            "usr/sbin/aivid-health-setup": (template("aivid-health-setup", {}).encode(), 0o755),
            f"usr/share/doc/{PACKAGE}/copyright": (licence.encode(), 0o644),
        }
        values = {"BUILD_ID": manifest["build_id"], "DEB_VERSION": version,
                  "INSTALLED_SIZE": sum(len(data) for data, _ in files.values()) // 1024 + 1}
        sums = "".join(f"{hashlib.md5(data).hexdigest()}  {name}\n" for name, (data, _) in sorted(files.items()))
        files["DEBIAN/control"] = (template("control.in", values).encode(), 0o644)
        files["DEBIAN/md5sums"] = (sums.encode(), 0o644)
        for name in ("preinst", "postinst", "prerm", "postrm"):
            files["DEBIAN/" + name] = (template(name, values).encode(), 0o755)
        for name, (data, mode) in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        for path in [stage, *stage.rglob("*")]:
            if path.is_dir():
                path.chmod(0o755)
            os.utime(path, (stamp, stamp))
        # gzip: readable by dpkg on every supported release. The payload is already compressed.
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zgzip", "-z1", "--build", str(stage), str(output)],
                       check=True, stdout=subprocess.DEVNULL, env={**os.environ, "SOURCE_DATE_EPOCH": str(stamp)})
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_name(output.name + ".sha256").write_text(f"{digest}  {output.name}\n")
    return output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("installer", type=Path, help="Signed AIVID-Health-Monitor.run")
    p.add_argument("output_dir", type=Path)
    a = p.parse_args()
    if not shutil.which("dpkg-deb"):
        p.error("dpkg-deb is required; build on Ubuntu or Debian")
    try:
        print("Created " + str(build(a.installer, a.output_dir)))
    except (OSError, ValueError, KeyError, StopIteration, tarfile.TarError) as exc:
        p.error(str(exc) or "The installer has no release manifest")


if __name__ == "__main__":
    main()
