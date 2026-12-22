"""Public fixture exceptions must not hide credentials in the same files."""

import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unicodedata
import unittest

REFERENCE = "unittests/firmware/monero_reference.json"
L = 2**252 + 27742317777372353535851937790883648493
FIXTURES = {
    "abandon": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "trezor": "alcohol woman abuse must during monitor noble actual mixed trade anger aisle",
}


def slip10(mnemonic, account):
    """BIP39 empty passphrase, then SLIP-0010 Ed25519 hardened path."""
    sentence = unicodedata.normalize("NFKD", mnemonic).encode()
    seed = hashlib.pbkdf2_hmac("sha512", sentence, b"mnemonic", 2048)
    digest = hmac.new(b"ed25519 seed", seed, "sha512").digest()
    key, chain = digest[:32], digest[32:]
    for index in [44, 128, account]:
        digest = hmac.new(chain, b"\0" + key + (index | 0x80000000).to_bytes(4, "big"), "sha512").digest()
        key, chain = digest[:32], digest[32:]
    return key


def monero_reference():
    root = Path(__file__).resolve().parents[1]
    return json.loads((root / REFERENCE).read_text())["reference"]


class MoneroReference(unittest.TestCase):
    def test_monero_reference_is_derived_from_published_disposable_roots(self):
        reference = monero_reference()
        self.assertEqual(reference["fixture_mnemonics_public"], FIXTURES)
        self.assertEqual(reference["bip39_passphrase"], "")
        expected = {
            f"{name}-account{account}-sub{major}-{minor}-output{index}":
            (name, account, major, minor, index)
            for name in FIXTURES for account in (0, 1)
            for major, minor in ((0, 0), (0, 1), (1, 0), (100, 100))
            for index in (0, 1, 127, 128, 65537, 0xFFFFFFFF)
        }
        self.assertEqual(reference["case_count"], len(expected))
        self.assertCountEqual([case["label"] for case in reference["cases"]], expected)
        keys = {(name, account): slip10(mnemonic, account).hex()
                for name, mnemonic in FIXTURES.items() for account in (0, 1)}
        for case in reference["cases"]:
            name, account, major, minor, index = expected[case["label"]]
            self.assertEqual((case["major"], case["minor"], case["output_index"]),
                             (major, minor, index))
            self.assertEqual(case["key_seed"], keys[name, account])
            self.assertEqual(int.from_bytes(bytes.fromhex(case["spend_secret"]), "little"),
                             int.from_bytes(bytes.fromhex(case["key_seed"]), "little") % L)


@unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is required")
class GitleaksAllowlists(unittest.TestCase):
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
        # Both files are gone from the tree but remain in scanned history:
        # their flagged lines, as committed.
        orders = "scripts/emulator/typed_data_coverage/fixtures/real-data.json"
        routers = "scripts/emulator/gen_evm_routers_fixture.py"
        token = '    "sellToken": "' + '0xdac17f958d2ee523a2206206994597c13d831ec7",'
        router = 'NAMED = {"ur-aerodrome-8453": BASE_TOKENS, "ur-uni' + 'swap-v212-8453": BASE_TOKENS}'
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
        path = REFERENCE
        actual = self.scan({path: json.dumps(reference, separators=(",", ":")),
                            "outside.json": json.dumps({"key_seed": reference["cases"][0]["key_seed"]})})
        self.assertEqual(actual, [("outside.json", 1, "generic-api-key"),
                                  (path, 1, "generic-api-key")])

    def test_monero_fixture_view_key_does_not_exempt_same_line_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        path = REFERENCE
        fixture = {"view_key": monero_reference()["cases"][0]["view_secret"]}
        fixture["api_key"] = credential
        actual = self.scan({path: json.dumps(fixture, separators=(",", ":")),
                            "outside.json": json.dumps({"view_key": fixture["view_key"]})})
        self.assertEqual(actual, [("outside.json", 1, "generic-api-key"),
                                  (path, 1, "generic-api-key")])

    def test_monero_public_checksums_do_not_exempt_unknown_credentials(self):
        credential = "synthetic_" + "39oG97AmQf6SvR8kT2uZhP0cE5jW4xBn"
        checksum = hashlib.sha256((Path(__file__).resolve().parents[1] / REFERENCE).read_bytes()).hexdigest()
        script = 'KEY_SHA256 = "' + checksum + '"\napi_key = "' + credential + '"\n'
        actual = self.scan({REFERENCE: json.dumps({"key_checksum": checksum, "api_key": credential}, indent=2),
                            "unittests/firmware/monero_vectors_gen.py": script,
                            "outside.py": script.splitlines()[0]})
        self.assertEqual(actual, [("outside.py", 1, "generic-api-key"),
                                  (REFERENCE, 2, "generic-api-key"),
                                  (REFERENCE, 3, "generic-api-key"),
                                  ("unittests/firmware/monero_vectors_gen.py", 1, "generic-api-key"),
                                  ("unittests/firmware/monero_vectors_gen.py", 2, "generic-api-key")])


if __name__ == "__main__":
    unittest.main()
