"""Exercise CI input acquisition with fake commands and no registry or sudo."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
DIGEST = "sha256:" + "a" * 64
PIN = "kktech/firmware@" + DIGEST
MIRROR = "ghcr.io/bithighlander/firmware@" + DIGEST


class TestInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "env"
        self.commands = self.root / "commands"
        self.output.touch()
        self.commands.touch()
        self.env = dict(PATH=str(self.root) + os.pathsep + os.defpath, BASE_IMAGE=PIN,
                        GITHUB_ENV=str(self.output), GITHUB_REPOSITORY_OWNER="BitHighlander")
        for cmd in ("docker", "sleep", "sudo"):
            p = self.root / cmd
            p.write_text("""#!/bin/sh
if [ "${0##*/}" = sleep ]; then
    echo "sleep $*" >> commands
else
    echo "$*" >> commands
fi
case "$1" in
    pull) test "$(grep -c '^pull ' commands)" = "$SUCCEEDS_ON" ;;
    apt-get) test "$FAIL_APT" != "yes" ;;
    *) exit 0 ;;
esac
""")
            p.chmod(0o700)

    def run_script(self, script, *args, **env):
        return subprocess.run(["bash", HERE / "ci" / script, *args], cwd=self.root,
                              env=dict(self.env, **env), capture_output=True, text=True,
                              timeout=5).returncode

    def test_mixed_case_owner_uses_lowercase_repo_and_exact_digest(self):
        self.assertEqual(0, self.run_script("pull-base.sh", SUCCEEDS_ON="1"))
        self.assertEqual(["pull " + MIRROR], self.commands.read_text().splitlines())
        self.assertEqual("RESOLVED_BASE=" + MIRROR + "\n", self.output.read_text())

    def test_transient_hub_failure(self):
        self.assertEqual(0, self.run_script("pull-base.sh", SUCCEEDS_ON="3"))
        self.assertEqual(["pull " + MIRROR, "pull " + PIN, "sleep 5", "pull " + PIN],
                         self.commands.read_text().splitlines())
        self.assertEqual("RESOLVED_BASE=" + PIN + "\n", self.output.read_text())

    def test_persistent_failure_never_exports_a_reference(self):
        self.assertNotEqual(0, self.run_script("pull-base.sh"))
        self.assertEqual(3, self.commands.read_text().count("pull " + PIN))
        self.assertEqual("", self.output.read_text())

    def test_no_floating_tags_or_unrelated_source(self):
        for bad in ["kktech/firmware:latest", "other/firmware@" + DIGEST, PIN[:-1], PIN + "\n"]:
            self.assertNotEqual(0, self.run_script("pull-base.sh", BASE_IMAGE=bad, SUCCEEDS_ON="1"))
        self.assertEqual("", self.commands.read_text())
        self.assertEqual("", self.output.read_text())

    def test_release_cache_miss_uses_original_registry(self):
        self.assertEqual(0, self.run_script("pull-base.sh", "--hub-only", SUCCEEDS_ON="1"))
        self.assertEqual(["pull " + PIN], self.commands.read_text().splitlines())

    def test_apt_update_failure_stops_before_install(self):
        self.assertNotEqual(0, self.run_script("install-ubuntu-deps.sh", "check", FAIL_APT="yes"))
        self.assertNotIn("install", self.commands.read_text())
        self.assertIn("Acquire::Retries=3", self.commands.read_text())

    def test_package_version_and_flags_survive(self):
        self.assertEqual(0, self.run_script("install-ubuntu-deps.sh", "--no-install-recommends", "tool=1"))
        self.assertTrue(self.commands.read_text().endswith("install -y --no-install-recommends tool=1\n"))
