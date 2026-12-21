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


class RollingRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.before = {name: b"old " + name.encode() for name in NAMES}
        self.after = {name: b"new " + name.encode() for name in NAMES}
        for name, data in self.after.items():
            (self.directory / name).write_bytes(data)
        self.releases = {}
        self.data = {}
        self.verified = set()
        self.fault = None
        self.env = dict(GITHUB_REPOSITORY="test/fw", GITHUB_SHA="a" * 40, GITHUB_RUN_ID="111",
                        GITHUB_RUN_ATTEMPT="2", GITHUB_REF_NAME="alpha", GITHUB_RUN_NUMBER="42")

    def add(self, index, tag, draft, files):
        assets = []
        for i, (name, data) in enumerate(files.items()):
            number = index * 10 + i
            assets.append(dict(id=number, name=name, state="uploaded"))
            self.data[number] = data
        self.releases[index] = dict(id=index, tag_name=tag, draft=draft, prerelease=True, assets=assets)

    def publish(self):
        with patch.dict(os.environ, self.env), patch.object(publisher, "gh", self.gh):
            publisher.publish(self.directory, "new notes")

    def gh(self, *args):
        if args[:2] == ("release", "create"):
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
        if path == "repos/test/fw/releases?per_page=100":
            if self.fault == "lookup":
                raise subprocess.CalledProcessError(1, args)
            self.assertIn("--paginate", args)
            self.assertIn("--slurp", args)
            return json.dumps([[], list(self.releases.values())])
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
