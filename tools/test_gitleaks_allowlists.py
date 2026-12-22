"""Public fixture exceptions must not hide credentials in the same files."""

import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest


def monero_reference():
    root = Path(__file__).resolve().parents[1]
    return json.loads((root / "tools/monero-feasibility/evidence/"
                       "2026-11-04-interoperability/host.json").read_text())["reference"]


class MoneroReference(unittest.TestCase):
    def test_monero_reference_is_derived_from_published_disposable_roots(self):
        root = Path(__file__).resolve().parents[1]
        generator = runpy.run_path(str(root / "tools/monero-feasibility/reference.py"))
        reference = monero_reference()
        self.assertEqual(reference["fixture_mnemonics_public"], generator["FIXTURES"])
        self.assertEqual(reference["bip39_passphrase"], "")
        expected = {
            f"{name}-account{account}-sub{major}-{minor}-output{index}":
            (name, account, major, minor, index)
            for name in generator["FIXTURES"] for account in (0, 1)
            for major, minor in ((0, 0), (0, 1), (1, 0), (100, 100))
            for index in (0, 1, 127, 128, 65537, 0xFFFFFFFF)
        }
        self.assertEqual(reference["case_count"], len(expected))
        self.assertCountEqual([case["label"] for case in reference["cases"]], expected)
        keys = {(name, account): generator["slip10"](mnemonic, account).hex()
                for name, mnemonic in generator["FIXTURES"].items() for account in (0, 1)}
        for case in reference["cases"]:
            name, account, major, minor, index = expected[case["label"]]
            self.assertEqual((case["major"], case["minor"], case["output_index"]),
                             (major, minor, index))
            self.assertEqual(case["key_seed"], keys[name, account])
            self.assertEqual(int.from_bytes(bytes.fromhex(case["spend_secret"]), "little"),
                             int.from_bytes(bytes.fromhex(case["key_seed"]), "little") % generator["L"])


@unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is required")
class GitleaksAllowlists(unittest.TestCase):
    def test_aes_vectors_are_limited_to_published_keys_and_paths(self):
        vector = ("2b7e151628aed2a6abf7158809cf4f3c"
                  "762e7160f38b4da56a784d9045190cfe")
        published = "".join("// key     = " + vector[:n] + "\n" for n in (32, 48, 64))
        unrelated = "// key     = " + hashlib.sha256(b"unrelated test value").hexdigest() + "\n"
        paths = ("deps/crypto/trezor-crypto/aes/aestst.c",
                 "deps/crypto/trezor-firmware/crypto/aes/aestst.c")
        fixtures = {path: published + unrelated for path in paths}
        fixtures["outside.c"] = published
        self.assertEqual(self.scan(fixtures),
                         [(path, 4, "generic-api-key") for path in paths] +
                         [("outside.c", n, "generic-api-key") for n in (1, 2, 3)])

    def test_cow_and_base_values_are_limited_to_their_own_fixtures(self):
        root = Path(__file__).resolve().parents[1]
        orders = "scripts/emulator/typed_data_coverage/fixtures/real-data.json"
        routers = "scripts/emulator/gen_evm_routers_fixture.py"
        token = next(line for line in (root / orders).read_text().splitlines() if '"sellToken"' in line)
        router = next(line for line in (root / routers).read_text().splitlines() if line.startswith("NAMED = "))
        other = 'api_key = "synthetic_' + '39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"'
        actual = self.scan({orders: "\n".join([token, router, other]),
                            routers: "\n".join([router, token, other]),
                            "outside.txt": "\n".join([token, router])})
        self.assertEqual(actual, sorted(
            [(path, n, "generic-api-key") for path in (orders, routers) for n in (2, 3)] +
            [("outside.txt", n, "generic-api-key") for n in (1, 2)]))

    def test_monero_generator_paths_have_no_vector_exemption(self):
        paths = ["unittests/firmware/monero_vectors_gen." + ext for ext in ("c", "py", "sh")]
        line = json.dumps({"key_seed": monero_reference()["cases"][0]["key_seed"]})
        self.assertEqual(self.scan(dict.fromkeys(paths, line)),
                         [(path, 1, "generic-api-key") for path in paths])

    def test_monero_public_vectors_do_not_exempt_a_credential_on_the_same_line(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        reference = monero_reference()
        reference["cases"][0]["api_key"] = credential
        path = "tools/monero-feasibility/evidence/2026-11-04-interoperability/host.json"
        actual = self.scan({path: json.dumps(reference, separators=(",", ":")),
                            "outside.json": json.dumps({"key_seed": reference["cases"][0]["key_seed"]})})
        self.assertEqual(actual, [("outside.json", 1, "generic-api-key"),
                                  (path, 1, "generic-api-key")])

    def scan(self, fixtures):
        config = Path(__file__).resolve().parents[1] / ".gitleaks.toml"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            for name, contents in fixtures.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(contents)
            shutil.copy(config.with_name(".gitleaksignore"), source)
            report = root / "report.json"
            result = subprocess.run([
                "gitleaks", "detect", "--no-git", "--source", ".",
                "--config", str(config), "--redact", "--report-format=json",
                "--report-path", str(report)], cwd=source, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            findings = json.loads(report.read_text())
            return sorted((f["File"],
                           f["StartLine"], f["RuleID"]) for f in findings)

    def test_ed25519_declaration_does_not_exempt_credentials(self):
        header = "deps/crypto/trezor-firmware/crypto/ed25519-donna/ed25519.h"
        line = 'char *ed25519_secret_key = "synthetic_' + '39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"; // signature'
        # Split so the secret scan does not read this file's copy as a credential.
        valid = ("void ed25519_sign(const unsigned char *m, size_t mlen, const ed25519_secret_key sk, ed25519_"
                 "signature RS);")
        self.assertEqual([(header, 2, "generic-api-key")], self.scan({header: valid + "\n" + line}))

    def test_documented_commit_does_not_exempt_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        commit = "4ce2a07cbce95882f84b3a1aa6e88976af1f6c8b"
        actual = self.scan({
            "docs/release/probe.md": 'python-keepkey: "' + commit +
                                     '"\napi_key: "' + credential + '"\n',
            "outside.md": 'python-keepkey: "' + commit + '"\n',
        })
        self.assertEqual(actual, [
            ("docs/release/probe.md", 2, "generic-api-key"),
            ("outside.md", 1, "generic-api-key"),
        ])

    def test_token_address_does_not_exempt_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
        actual = self.scan({
            "unittests/firmware/eip712_corpus.json": json.dumps(
                {"token": address, "api_key": credential}, indent=2),
            "outside.json": json.dumps({"token": address}, indent=2),
        })
        self.assertEqual(actual, [
            ("outside.json", 2, "generic-api-key"),
            ("unittests/firmware/eip712_corpus.json", 3, "generic-api-key"),
        ])

    def test_erc7730_vector_token_does_not_exempt_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        token = "8292bb45bf1ee4d1" + "40127049757c2e0ff06317ed"
        script = ('TOKEN = "0x' + token + '"   # the transfer\'s token\n'
                  'API_KEY = "' + credential + '"\n')
        header = ('  {"token_transfer", "' + token + '",\n'
                  '  {"api_key", "' + credential + '",\n')
        actual = self.scan({
            "scripts/erc7730/gen_embedded_vectors.py": "\n" * 30 + script,
            "unittests/firmware/erc7730_embedded_vectors.h": header,
            "outside.py": script,
        })
        self.assertEqual(actual, [
            ("outside.py", 1, "generic-api-key"),
            ("outside.py", 2, "generic-api-key"),
            ("scripts/erc7730/gen_embedded_vectors.py", 32, "generic-api-key"),
            ("unittests/firmware/erc7730_embedded_vectors.h", 2, "generic-api-key"),
        ])

    def test_monero_fixture_view_key_does_not_exempt_same_line_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        root = Path(__file__).resolve().parents[1]
        path = "tools/monero-feasibility/evidence/2026-11-04-host/fixtures/base-request.json"
        fixture = json.loads((root / path).read_text())
        self.assertIn(fixture["view_key"], {case["view_secret"] for case in monero_reference()["cases"]})
        fixture["api_key"] = credential
        actual = self.scan({path: json.dumps(fixture, separators=(",", ":")),
                            "outside.json": json.dumps({"view_key": fixture["view_key"]})})
        self.assertEqual(actual, [("outside.json", 1, "generic-api-key"),
                                  (path, 1, "generic-api-key")])

    def test_monero_public_checksums_do_not_exempt_unknown_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        root = Path(__file__).resolve().parents[1]
        summary_path = "tools/monero-feasibility/evidence/2026-11-04-alpha/summary.json"
        summary = json.loads((root / summary_path).read_text())
        field = "tools/monero-feasibility/commands/key-image.h"
        checksum = summary["source_sha256"][field]
        key_checksum = hashlib.sha256((root / "tools/monero-feasibility/host-binaryfate.asc").read_bytes()).hexdigest()
        actual = self.scan({summary_path: json.dumps({field: checksum, "api_key": credential}, indent=2),
                            "tools/monero-feasibility/prepare_host.py": 'KEY_SHA256 = "' + key_checksum +
                            '"\napi_key = "' + credential + '"\n',
                            "outside.py": 'KEY_SHA256 = "' + key_checksum + '"\n'})
        self.assertEqual(actual, [("outside.py", 1, "generic-api-key"),
                                  (summary_path, 3, "generic-api-key"),
                                  ("tools/monero-feasibility/prepare_host.py", 2, "generic-api-key")])


if __name__ == "__main__":
    unittest.main()
