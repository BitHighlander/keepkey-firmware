"""Offline checks for the Monero fixture generators."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


class WalletVectors(unittest.TestCase):
    def test_malformed_fields_leave_previous_header_intact(self):
        fields = ("key_seed", "spend_secret", "view_secret", "tx_public",
                  "output_public", "output_secret", "key_image")
        valid = dict.fromkeys(fields, "ab" * 32)
        valid.update(label="fixture-1", address="4" * 95, major=0, minor=1,
                     output_index=0xffffffff)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp, "cases.json")
            header = Path(tmp, "vectors.h")

            def generate(case):
                source.write_text(json.dumps({"case_count": 1, "cases": [case]}))
                return subprocess.run(
                    [sys.executable, HERE / "monero_vectors_gen.py",
                     "--input", source, "--output", header],
                    capture_output=True, text=True)

            result = generate(valid)
            self.assertEqual(0, result.returncode, result.stderr)
            previous = header.read_bytes()
            self.assertIn(b'"fixture-1"', previous)
            invalid = [(field, "a" * 63) for field in fields]
            invalid += [("key_seed", "a" * 66), ("key_image", "g" * 64),
                        ("label", 'bad"label'), ("address", "4" * 94 + "\\"),
                        ("major", -1), ("minor", 1.5), ("output_index", 2**32)]
            for field, value in invalid:
                with self.subTest(field=field, value=value):
                    result = generate(dict(valid, **{field: value}))
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn(field, result.stderr)
                    self.assertEqual(previous, header.read_bytes())
            source.write_text(json.dumps({"case_count": 2, "cases": [valid, dict(valid)]}))
            result = subprocess.run(
                [sys.executable, HERE / "monero_vectors_gen.py",
                 "--input", source, "--output", header],
                capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("duplicate Monero fixture field: label", result.stderr)
            self.assertEqual(previous, header.read_bytes())


class TransactionVectors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self.script = Path("src/monero_tx_vectors_gen.sh")
        shutil.copyfile(HERE / self.script.name, self.root / self.script)
        self.header = self.src / "monero_tx_vectors.h"
        self.header.write_text("previous")
        self.out = self.root / "out"
        self.out.mkdir()
        # A Core checkout at the pinned tag and a build tree configured from it.
        self.core = self.root / "core"
        self.core.mkdir()
        config = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgSign=false",
                  "-c", "tag.gpgSign=false"]
        for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "core"],
                     ["tag", "v0.18.5.4"]):
            subprocess.run(["git", "-C", str(self.core)] + config + args, check=True)
        self.build = self.root / "build"
        self.build.mkdir()
        (self.build / "CMakeCache.txt").write_text(
            "CMAKE_HOME_DIRECTORY:INTERNAL=%s\n" % self.core)
        # Model a compiler and a verifier that can fail after writing output.
        for name, body in {
            "unit": 'echo record > "$KK_XMR_TX_RECORDS"',
            "c++": 'while [ "$1" != -o ]; do shift; done\ncp "$PWD/check" "$2"\nchmod +x "$2"',
            "check": ('test "$1" = --generate\ntest "$(cat "$2")" = record\n'
                      'echo verified > "$3"\nexit "$VERIFY_STATUS"'),
        }.items():
            path = self.root / name
            path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            path.chmod(0o700)

    def generate(self, status, cdpath=""):
        return subprocess.run(
            ["sh", self.script, "./unit", self.out], cwd=self.root,
            env=dict(os.environ, CDPATH=cdpath, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                     MONERO_CORE_SRC=str(self.core), MONERO_CORE_BUILD=str(self.build),
                     VERIFY_STATUS=str(status)),
            capture_output=True, text=True)

    def test_refuses_source_directory_alias(self):
        self.out.rmdir()
        self.out.symlink_to(self.src, target_is_directory=True)
        result = self.generate(0)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("OUTDIR must differ", result.stderr)
        self.assertEqual("previous", self.header.read_text())

    def test_failed_verifier_cannot_follow_output_link(self):
        (self.out / self.header.name).symlink_to(self.header)
        result = self.generate(1)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("header NOT updated", result.stderr)
        self.assertEqual("previous", self.header.read_text())
        self.assertEqual([self.out / self.header.name], list(self.out.iterdir()))

    def test_refuses_unpinned_core(self):
        for case in ("other tag", "modified", "foreign build"):
            with self.subTest(case=case):
                self.setUp()
                if case == "other tag":
                    subprocess.run(["git", "-C", str(self.core), "tag", "-d", "v0.18.5.4"],
                                   check=True, capture_output=True)
                elif case == "modified":
                    (self.core / "f").write_text("x")
                    subprocess.run(["git", "-C", str(self.core), "add", "f"], check=True)
                else:
                    (self.build / "CMakeCache.txt").write_text(
                        "CMAKE_HOME_DIRECTORY:INTERNAL=%s\n" % self.root)
                result = self.generate(0)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("MONERO_CORE_", result.stderr)
                self.assertEqual("previous", self.header.read_text())

    def test_cdpath_cannot_change_header_destination(self):
        result = self.generate(0, str(self.root))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("verified\n", self.header.read_text())
        self.assertEqual(self.header.read_bytes(), (self.out / self.header.name).read_bytes())
        self.assertFalse(list(self.out.glob(".monero-tx-vectors.*")))
