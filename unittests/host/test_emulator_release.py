"""Exercise rolling publication against an in-memory release service."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "publisher", ROOT / "scripts/release/publish-emulator-libs.py")
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)
TAG = "emulator-dylib-latest"
NAMES = ("libkkemu-macos-arm64.dylib", "libkkemu-win-x64.dll", "VERSION.txt")


class Killed(BaseException):
    """The runner stops the job: nothing after it runs, not even finally."""


class RollingRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.before = {name: b"old " + name.encode() for name in NAMES}
        self.after = {name: b"new " + name.encode() for name in NAMES}
        self.legacy = ("firmware_version=7.17.0\ncommit=" + "b" * 40 +
                       "\nbranch=develop\nbuilt_at=2026-12-01T01:00:00Z\n").encode()
        self.before["VERSION.txt"] = self.legacy + b"run_number=41\n"
        self.after["VERSION.txt"] = b"branch=alpha\nrun_number=42\n"
        for name, data in self.after.items():
            (self.directory / name).write_bytes(data)
        self.releases = {}
        self.data = {}
        self.verified = set()
        self.created = False
        self.legacy_runs = []
        self.fault = None
        self.ref = None
        self.killed = False
        self.env = dict(GITHUB_REPOSITORY="test/fw", GITHUB_SHA="a" * 40, GITHUB_RUN_ID="111",
                        GITHUB_RUN_ATTEMPT="2", GITHUB_REF_NAME="alpha", GITHUB_RUN_NUMBER="42")

    def add(self, index, tag, draft, files):
        assets = []
        for i, (name, data) in enumerate(files.items()):
            number = index * 10 + i
            assets.append(dict(id=number, name=name, state="uploaded", size=len(data)))
            self.data[number] = data
        self.releases[index] = dict(id=index, tag_name=tag, draft=draft, prerelease=True, assets=assets)

    def publish(self):
        with patch.dict(os.environ, self.env), patch.object(publisher, "gh", self.gh):
            publisher.publish(self.directory, "new notes")

    def gh(self, *args):
        if self.killed:
            raise Killed()
        if args[:2] == ("release", "create"):
            self.created = True
            self.assertIn("--draft", args)
            self.assertIn("--prerelease", args)
            self.assertNotEqual(TAG, args[2])
            paths = [Path(p) for p in args[3:6]]
            self.add(2, args[2], True, {p.name: p.read_bytes() for p in paths})
            if self.fault in ("upload", "missing"):
                self.releases[2]["assets"].pop()
            if self.fault == "upload":
                raise subprocess.CalledProcessError(1, args)
            return b""
        self.assertEqual("api", args[0])
        path = args[1]
        if path.startswith("repos/test/fw/actions/workflows/ci.yml/runs?"):
            for field in ("event=push", "status=success", "branch=develop", "head_sha=" + "b" * 40):
                self.assertIn(field, path)
            return json.dumps([{"workflow_runs": [{"run_number": n} for n in self.legacy_runs]}])
        if path == "repos/test/fw/releases?per_page=100":
            if self.fault == "lookup":
                raise subprocess.CalledProcessError(1, args)
            self.assertIn("--paginate", args)
            self.assertIn("--slurp", args)
            return json.dumps([[], list(self.releases.values())])
        if path == "repos/test/fw/git/refs/tags/" + TAG:
            self.assertEqual(["-X", "PATCH", "-f", "sha=" + "a" * 40, "-F", "force=true"], list(args[2:]))
            if self.fault == "tag":
                raise subprocess.CalledProcessError(1, args)
            self.ref = "a" * 40
            return json.dumps({"object": {"sha": self.ref}})
        index = int(path.rsplit("/", 1)[1])
        if "/assets/" in path:
            self.assertIn("Accept: application/octet-stream", args)
            if index >= 20:
                name = NAMES[index - 20]
                if self.fault == name:
                    return b"corrupt"
                self.verified.add(name)
            return self.data[index]
        release = self.releases[index]
        if "DELETE" in args:
            self.assertTrue(release["draft"])
            self.assertNotEqual(TAG, release["tag_name"])
            del self.releases[index]
            return b""
        if "PATCH" in args:
            tag = args[args.index("-f") + 1].split("=", 1)[1]
            draft = args[args.index("-F") + 1] == "draft=true"
            if draft or index == 2:
                self.assertEqual(set(NAMES), self.verified)
            if (self.fault == "publish" and index == 2) or (self.fault == "park" and draft):
                raise subprocess.CalledProcessError(1, args)
            self.assertFalse(any(r["tag_name"] == tag and r["id"] != index for r in self.releases.values()))
            release.update(tag_name=tag, draft=draft)
            if self.fault == "kill" and draft:
                self.killed = True
                raise Killed()
            if self.fault == "lost response" and index == 2:
                raise subprocess.CalledProcessError(1, args)
        return json.dumps(release)

    def assert_only(self, expected):
        self.assertEqual(1, len(self.releases))
        release, = self.releases.values()
        self.assertEqual(TAG, release["tag_name"])
        self.assertFalse(release["draft"])
        self.assertEqual(expected, {a["name"]: self.data[a["id"]] for a in release["assets"]})

    def test_workflow_uses_the_draft_publisher(self):
        step = (ROOT / ".github/workflows/ci.yml").read_text().split("- name: Publish to rolling prerelease")[1]
        self.assertIn('python3 scripts/release/publish-emulator-libs.py "$NOTES"', step)
        self.assertNotIn("--clobber", step)

    def test_first_publication_and_update_verify_all_three_assets(self):
        for previous, fault in ((False, None), (True, None), (True, "lost response")):
            with self.subTest(previous=previous, fault=fault):
                self.releases.clear()
                self.verified.clear()
                self.fault = fault
                if previous:
                    self.add(1, TAG, False, self.before)
                self.publish()
                self.assert_only(self.after)

    def test_failed_first_publication_exposes_nothing(self):
        for self.fault in ("upload", "missing", *NAMES, "publish"):
            with self.subTest(fault=self.fault):
                self.verified.clear()
                with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                    self.publish()
                self.assertFalse(self.releases)

    def test_failure_preserves_previous_complete_release(self):
        self.add(1, TAG, False, self.before)
        for self.fault in ("lookup", "upload", "missing", *NAMES, "park", "publish"):
            with self.subTest(fault=self.fault):
                self.verified.clear()
                with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                    self.publish()
                self.assert_only(self.before)

    def test_interrupted_handover_restores_previous_before_retry(self):
        self.add(1, TAG + "-previous-1", True, self.before)
        self.fault = "upload"
        with self.assertRaises(subprocess.CalledProcessError):
            self.publish()
        self.assert_only(self.before)

    def test_run_number_is_recorded_by_the_shared_workflow(self):
        job = (ROOT / ".github/workflows/ci.yml").read_text().split("  publish-emulator-libs:\n")[1]
        self.assertIn("concurrency: emulator-dylib-latest", job)
        self.assertIn('echo "run_number=${GITHUB_RUN_NUMBER}"', job.split("> release-dylib/VERSION.txt")[0])
        self.assertIn('commits/$GITHUB_REF_NAME', job)

    def test_other_branch_tip_and_rerun_cannot_roll_back_a_newer_set(self):
        for branch, prior in (("develop", "alpha"), ("alpha", "develop")):
            for number in (40, 41):
                with self.subTest(branch=branch, number=number):
                    self.releases.clear()
                    self.created = False
                    self.env.update(GITHUB_REF_NAME=branch, GITHUB_RUN_NUMBER=str(number))
                    self.before["VERSION.txt"] = f"branch={prior}\nrun_number=41\n".encode()
                    self.add(1, TAG, False, self.before)
                    (self.directory / "VERSION.txt").write_text(f"branch={branch}\nrun_number={number}\n")
                    self.publish()
                    self.assertFalse(self.created)
                    self.assert_only(self.before)

    def test_legacy_publication_uses_its_last_successful_push(self):
        self.before["VERSION.txt"] = self.legacy
        self.add(1, TAG, False, self.before)
        with self.assertRaisesRegex(RuntimeError, "no successful CI push"):
            self.publish()
        self.legacy_runs = [39, 43]
        self.publish()
        self.assertFalse(self.created)
        self.assert_only(self.before)
        self.legacy_runs = [39, 41]
        self.publish()
        self.assert_only(self.after)

    def test_malformed_or_inconsistent_sequences_fail_before_staging(self):
        for value in (b"", b"no", b"0", b"41\nrun_number=40"):
            with self.subTest(value=value):
                self.releases.clear()
                self.created = False
                self.before["VERSION.txt"] = self.legacy + b"run_number=" + value + b"\n"
                self.add(1, TAG, False, self.before)
                with self.assertRaises(RuntimeError):
                    self.publish()
                self.assertFalse(self.created)
                self.assert_only(self.before)
        self.releases.clear()
        (self.directory / "VERSION.txt").write_text("run_number=40\n")
        with self.assertRaisesRegex(RuntimeError, "identify this run"):
            self.publish()
        self.assertFalse(self.created)

    def test_publication_moves_the_rolling_tag_to_the_built_commit(self):
        for previous in (False, True):
            with self.subTest(previous=previous):
                self.releases.clear()
                self.verified.clear()
                self.ref = None
                if previous:
                    self.add(1, TAG, False, self.before)
                self.publish()
                self.assert_only(self.after)
                self.assertEqual("a" * 40, self.ref)
        # The binaries are live by then: a failed move warns, never rolls back.
        self.releases.clear()
        self.verified.clear()
        self.fault = "tag"
        self.publish()
        self.assert_only(self.after)

    def test_parked_backup_is_verified_before_it_is_published_again(self):
        only_version = {"VERSION.txt": self.before["VERSION.txt"].replace(b"41", b"43")}
        for case, files in (("version only", only_version),
                            ("empty version", dict(self.before, **{"VERSION.txt": b""})),
                            ("bad number", dict(self.before, **{"VERSION.txt": b"run_number=x\n"}))):
            with self.subTest(case=case):
                self.releases.clear()
                self.created = False
                self.add(1, TAG + "-previous-1", True, files)
                with self.assertRaises(RuntimeError):
                    self.publish()
                self.assertFalse(self.created)
                self.assertEqual(1, len(self.releases))
                self.assertTrue(self.releases[1]["draft"])

    def test_stale_backup_is_removed_before_the_next_handover(self):
        # A failed cleanup left an old backup next to the live release. A
        # handover then killed after parking must still leave one backup.
        self.add(0, TAG + "-previous-0", True, self.before)
        self.add(1, TAG, False, self.before)
        self.fault = "kill"
        with self.assertRaises(Killed):
            self.publish()
        self.assertEqual([TAG + "-previous-1"],
                         [r["tag_name"] for r in self.releases.values()
                          if r["tag_name"].startswith(TAG + "-previous-")])
        del self.releases[2]  # the killed run's staging draft
        self.killed = False
        self.fault = None
        self.verified.clear()
        self.env.update(GITHUB_RUN_ATTEMPT="3")
        self.publish()
        self.assert_only(self.after)

    def test_staged_version_uses_the_published_parser(self):
        (self.directory / "VERSION.txt").write_text("branch=alpha\nbranch=develop\nrun_number=42\n")
        with self.assertRaisesRegex(RuntimeError, "malformed rolling VERSION.txt"):
            self.publish()
        self.assertFalse(self.created)
