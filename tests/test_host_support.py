import re
import unittest
from pathlib import Path

from aivid_installer.cli import SUPPORTED_HOSTS, host_supported

ROOT = Path(__file__).resolve().parents[1]


def os_release(os_id, version):
    return f'NAME="X"\nID={os_id}\nVERSION_ID="{version}"\nPRETTY_NAME="X {version}"\n'


class HostSupportTests(unittest.TestCase):
    def test_supported_ubuntu_and_debian_releases(self):
        for version in ("18.04", "20.04", "22.04", "24.04", "26.04"):
            self.assertTrue(host_supported(os_release("ubuntu", version)), version)
        self.assertTrue(host_supported(os_release("debian", "12")))

    def test_unsupported_releases(self):
        for os_id, version in (("ubuntu", "16.04"), ("ubuntu", "23.10"), ("debian", "11"), ("centos", "7"), ("", "")):
            self.assertFalse(host_supported(os_release(os_id, version)), (os_id, version))
        self.assertFalse(host_supported(""))

    def test_host_check_script_matches_installer(self):
        text = (ROOT / "tools/host-check.sh").read_text()
        case = re.search(r"^\s*((?:[a-z]+:[0-9.]+\|?)+)\)\s*;;", text, re.M)
        self.assertIsNotNone(case)
        script_hosts = {tuple(item.split(":")) for item in case.group(1).split("|")}
        self.assertEqual(script_hosts, set(SUPPORTED_HOSTS))

    def test_bundled_wheels_need_at_most_glibc_2_17(self):
        legacy = {"manylinux1": (2, 5), "manylinux2010": (2, 12), "manylinux2014": (2, 17)}
        for wheel in (ROOT / "packaging/wheelhouse").glob("*.whl"):
            needs = [(int(a), int(b)) for a, b in re.findall(r"manylinux_(\d+)_(\d+)", wheel.name)]
            needs += [v for k, v in legacy.items() if k + "_" in wheel.name]
            if needs:  # pure-Python wheels have no manylinux tag
                self.assertLessEqual(min(needs), (2, 17), wheel.name)


if __name__ == "__main__":
    unittest.main()
