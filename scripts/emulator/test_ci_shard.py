"""Offline checks for pytest selection and the broad-suite evidence merge."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

if __package__:
    from . import ci_shard
else:
    import ci_shard


class Shards(unittest.TestCase):
    def test_only_rehearsals_may_omit_screenshots(self):
        for flag, missing in [("0", "screenshots"), ("1", "stack06-contracts")]:
            result = subprocess.run(
                ["sh", Path(__file__).with_name("validate-integration.sh"), self.parts],
                env=dict(os.environ, FW_VERSION="7.17.0", KK_FIRMWARE_VARIANT="full",
                         KK_CI_REHEARSAL=flag), capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Missing integration evidence for " + missing, result.stderr)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parts = Path(tmp.name)
        self.output = self.parts / "combined.xml"
        self.nodes = ["tests/a.py::Test::first", "tests/b.py::other[x::y/z]",
                      "tests/a.py::Test::last"]
        self.worker(0, '<testcase classname="tests.a.Test" name="first"/>'
                       '<testcase classname="tests.a.Test" name="last"><system-out>log</system-out></testcase>')
        self.worker(1, '<testcase classname="tests.b" name="other[x::y/z]">'
                       '<skipped message="unsupported"/></testcase>')
        self.manifest = self.parts / "broad-1/manifest.json"
        self.xml = self.parts / "broad-1/python-keepkey/junit.xml"

    def worker(self, index, cases):
        worker = self.parts / ("broad-%d" % index)
        (worker / "python-keepkey").mkdir(parents=True)
        (worker / "python-keepkey/status").write_text("0\n")
        items = [SimpleNamespace(nodeid=n) for n in self.nodes]
        session = SimpleNamespace(config=Mock())
        with patch.dict(os.environ, KK_SHARD_INDEX=str(index), KK_SHARD_COUNT="2",
                        KK_SHARD_MANIFEST=str(worker / "manifest.json")):
            ci_shard.pytest_collection_modifyitems(session, items)
            ci_shard.pytest_sessionfinish(session, 0)
        self.assertEqual([i.nodeid for i in items], self.nodes[index::2])
        (worker / "python-keepkey/junit.xml").write_text(
            '<testsuites><testsuite errors="0" failures="0" tests="%d" skipped="%d" time="1.5">'
            '%s</testsuite></testsuites>' % (len(items), index, cases))

    def test_preserves_order_skips_and_output(self):
        (self.parts / "contracts").mkdir()
        ci_shard.merge(self.parts, 2, self.output)
        suite = ET.parse(self.output).find("testsuite")
        self.assertEqual(suite.attrib, dict(name="pytest", tests="3", skipped="1",
                                            errors="0", failures="0", time="3.000"))
        self.assertEqual([c.get("name") for c in suite], ["first", "other[x::y/z]", "last"])
        self.assertEqual(suite[1].find("skipped").get("message"), "unsupported")
        self.assertEqual(suite[2].findtext("system-out"), "log")

    def reject(self):
        with self.assertRaises(ValueError):
            ci_shard.merge(self.parts, 2, self.output)
        self.assertFalse(self.output.exists())

    def test_normalizes_nonexecuted_cases_before_counting_skips(self):
        source = self.xml.read_text()
        for attr, value in (("status", "notrun"), ("result", "suppressed"), ("disabled", "true")):
            with self.subTest(attr=attr):
                suite = ET.fromstring(source).find("testsuite")
                case = suite.find("testcase")
                case.remove(case.find("skipped"))
                case.set(attr, value)
                suite.set("skipped", "0")
                ET.ElementTree(suite).write(self.xml)
                self.reject()
                suite.set("skipped", "1")
                ET.ElementTree(suite).write(self.xml)
                ci_shard.merge(self.parts, 2, self.output)
                merged = ET.parse(self.output).find("testsuite")
                self.assertEqual("1", merged.get("skipped"))
                self.assertIsNotNone(merged[1].find("skipped"))
                self.output.unlink()

    def test_unexpected_worker(self):
        shutil.copytree(self.parts / "broad-1", self.parts / "broad-2")
        self.reject()

    def test_missing_worker(self):
        shutil.rmtree(self.parts / "broad-1")
        self.reject()

    def test_overflowing_total_duration(self):
        for index in (0, 1):
            path = self.parts / ("broad-%d/python-keepkey/junit.xml" % index)
            path.write_text(path.read_text().replace('time="1.5"', 'time="1e308"'))
        self.reject()

    def test_nonzero_worker_status(self):
        self.xml.with_name("status").write_text("1\n")
        self.reject()

    def test_missing_worker_status(self):
        self.xml.with_name("status").unlink()
        self.reject()

    def test_subtests_must_match_observed_count_without_padding_the_merge(self):
        path = self.parts / "broad-0/python-keepkey/junit.xml"
        metadata = self.parts / "broad-0/manifest.json"
        original = json.loads(metadata.read_text())
        path.write_text(path.read_text().replace('tests="2"', 'tests="3"'))
        for bad in (True, 1.0, -1, 0, 2, "1"):
            metadata.write_text(json.dumps(dict(original, passed_subtests=bad)))
            self.reject()
        metadata.write_text(json.dumps(dict(original, passed_subtests=1)))
        ci_shard.merge(self.parts, 2, self.output)
        self.assertEqual("3", ET.parse(self.output).find("testsuite").get("tests"))

    def test_duplicate_collection(self):
        path = self.parts / "broad-0/manifest.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), collected=self.nodes * 2)))
        with self.assertRaisesRegex(ValueError, "duplicate pytest identity"):
            ci_shard.merge(self.parts, 2, self.output)

    def test_bad_manifests(self):
        good = json.loads(self.manifest.read_text())
        for change in (dict(index=0), dict(count=1), dict(exitstatus=1), dict(assigned=[]),
                       dict(assigned=self.nodes[:1]), dict(collected=self.nodes[::-1]),
                       dict(index=True), dict(count=2.0), dict(exitstatus=False)):
            with self.subTest(change=change):
                self.manifest.write_text(json.dumps(dict(good, **change)))
                self.reject()

    def test_bad_evidence(self):
        good = self.xml.read_text()
        for before, after in [('skipped="1"', 'skipped="0"'), ('other', 'wrong'),
                              ('</testcase>', '<failure/></testcase>'),
                              ('</testsuite>', '<testcase/></testsuite>')]:
            with self.subTest(after=after):
                self.xml.write_text(good.replace(before, after))
                self.reject()
        self.xml.write_text(good)
        self.xml.with_name("extra.xml").write_text(good)
        self.reject()
