"""Build interfaces preserve native declarations and caller argument boundaries."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from tools import check_bitcoin_only_identity as identity


ROOT = Path(__file__).resolve().parents[1]


def image(data):
    return (b"KPKY" + len(data).to_bytes(4, "little")).ljust(256, b"\0") + data


class BuildEntrypoints(unittest.TestCase):
    def test_app_and_elf_must_match(self):
        for variant, body in (("bitcoin-only", b"KeepKeyBTC\0"), ("full", b"KeepKey\0")):
            handlers = set(identity.REQUIRED_BITCOIN_SYMBOLS)
            if variant == "full":
                handlers.update(identity.REQUIRED_FULL_SYMBOLS)
            linked = image(body)
            signed = linked[:8] + b"\x01\x02\x03" + linked[11:64] + bytes(range(192)) + body
            with patch.object(identity, "functions", return_value=handlers), \
                 patch.object(identity, "linked_image", return_value=linked), \
                 patch("sys.argv", ["check", "--artifact", "a", "--elf", "e", "--variant", variant]):
                with patch.object(Path, "read_bytes", return_value=signed):
                    identity.main()
                for bad in (b"", image(b""), linked[:-1], linked + b"x", image(body + b"x"),
                            image(b"x" + body[1:])):
                    with self.subTest(product=variant, size=len(bad)), \
                         patch.object(Path, "read_bytes", return_value=bad), \
                         self.assertRaisesRegex(SystemExit, "artifact"):
                        identity.main()

    def test_product_identity_needs_hardware_marker_and_handlers(self):
        core = set(identity.REQUIRED_BITCOIN_SYMBOLS)
        full = core.union(identity.REQUIRED_FULL_SYMBOLS)

        def check(variant, payload, handlers):
            if not payload.startswith(b"KPKY"):
                payload = image(payload)
            with patch.object(identity, "linked_image", return_value=payload), \
                 patch.object(identity, "functions", return_value=handlers), \
                 patch.object(Path, "read_bytes", return_value=payload), \
                 patch("sys.argv", ["check", "--artifact", "a", "--elf", "e", "--variant", variant]):
                identity.main()

        marker = b"KeepKeyBTC\0"
        check("full", b"KeepKey\0", full)
        check("bitcoin-only", marker, core)
        for payload in (b"EmulatorBTC\0", marker + b"EmulatorBTC\0", b"KeepKeyBTCX"):
            with self.subTest(payload=payload), self.assertRaisesRegex(SystemExit, "artifact"):
                check("bitcoin-only", payload, core)
        for variant, payload, required in (("full", b"KeepKey\0", full),
                                           ("bitcoin-only", marker, core)):
            # An otherwise valid handler set must not mask an emulator image.
            for prefix in (b"", b"extra prefix"):
                for emulator in (b"Emulator\0", b"EmulatorBTC\0"):
                    with self.subTest(product=variant, emulator=emulator, extra=bool(prefix)):
                        with self.assertRaisesRegex(SystemExit, "emulator marker"):
                            check(variant, prefix + payload + emulator, required)
            check(variant, image(payload)[:64] + b"Emulator" + image(payload)[72:], required)
            for name in required:
                with self.subTest(variant=variant, name=name), self.assertRaisesRegex(SystemExit, name.decode()):
                    check(variant, payload, required - {name})

    def test_release_body_warns_before_variants(self):
        import textwrap
        script = (ROOT / ".github/workflows/release.yml").read_text()
        body = script.split("      - name: Generate release body\n        run: |\n")[1]
        snippet = textwrap.dedent(body.split("          ### Variants")[0] + "          ### Variants\n          EOF\n")
        snippet = snippet.replace("${{ needs.validate.outputs.fw_version }}", "7.17.0")
        snippet = snippet.replace("${{ needs.validate.outputs.tag_name }}", "v7.17.0")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["bash", "-ec", snippet.replace("release-body.md", '"$1"'),
                            "generate", str(Path(d, "body"))], cwd=ROOT, check=True)
            warning = Path(d, "body").read_text().split("### Variants")[0]
            self.assertIn("EOS", warning)
            self.assertIn("Groestlcoin", warning)
            self.assertIn("Before upgrading", warning)

    def test_monero_handler_rejected(self):
        handlers = {*identity.REQUIRED_BITCOIN_SYMBOLS, b"fsm_msgMoneroTxInit"}
        with patch.object(identity, "functions", return_value=handlers), \
             patch.object(Path, "read_bytes", return_value=image(b"KeepKeyBTC\0")), \
             patch("sys.argv", "check --artifact a --elf e --variant bitcoin-only".split()):
            with self.assertRaisesRegex(SystemExit, "fsm_msgMonero"):
                identity.main()

    def test_vault_payload_markers(self):
        for data, variant in [(b"KPKYKeepKeyBTC\0".ljust(256), "bitcoin-only"),
                              (image(b"KeepKeyBTCX"), "full"), (image(b"EmulatorBTC"), "full")]:
            with patch.object(Path, "read_bytes", return_value=data), \
                 patch.object(identity, "functions", return_value=identity.REQUIRED_BITCOIN_SYMBOLS), \
                 patch("sys.argv", ["check", "--artifact", "a", "--elf", "e", "--variant", variant]), \
                 self.assertRaisesRegex(SystemExit, "artifact"):
                identity.main()

    def test_pallas_forward_branch(self):
        from tools.check_pallas_ct_disassembly import verify_full
        loop = "".join(f"{i}:\t00\tbl\t<{fn}>\n" for i, fn in enumerate(
            ("ct_point_double", "ct_point_add_internal", "ct_point_select"))) + "4:\t00\tbne\t0\n"
        code = "".join(f"0 <pallas_ct_point_mult{suffix}>:\n{loop}" for suffix in ("", "_progress"))
        linked = code.replace("_progress>", "_progress.constprop.0>")
        for name in ("double", "add_internal", "select"):
            linked = linked.replace("ct_point_" + name + ">", "ct_point_" + name + ".lto_priv.0>")
        verify_full(linked)
        from tools.check_pallas_ct_disassembly import verify_bitcoin_only
        for suffix in ("isra.1", "part.2", "isra.3.part.4"):
            verify_full(linked.replace("constprop.0", suffix))
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                verify_full(code + f"400 <pallas_ct_point_mult.{suffix}>:\n")
        for name in ("pallas_group_hash", "pallas_sinsemilla_commit_ivk"):
            with self.assertRaisesRegex(ValueError, "privacy symbols"):
                verify_bitcoin_only(f"0 <{name}>:\n0:\t00\tbne\t0\n")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            verify_full(linked + "400 <pallas_ct_point_mult_progress>:\n")
        with self.assertRaisesRegex(ValueError, "missing fixed-round"):
            verify_full(linked.replace("ct_point_select.lto_priv.0>", "ct_point_select.lto_priv.0+0x4>"))
        for branch in ("bhs.n", "blo", "beq"):
            with self.assertRaisesRegex(ValueError, "non-loop"):
                verify_full(code + f"400 <ct_point_select>:\n400:\t00\t{branch}\t404\n402:\t00\tbl\t<__stack_chk_fail>")

    def test_pallas_xunit(self):
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("add_dependencies(xunit pallas-ct-unit)", cmake)
        self.assertIn("COMMAND ${CMAKE_BINARY_DIR}/bin/pallas-ct-unit", cmake)
        self.assertIn("unittests/pallas-ct.xml", cmake)

    def test_zcash_crypto_xunit(self):
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("add_dependencies(xunit zcash-crypto-unit)", cmake)
        self.assertIn("COMMAND ${CMAKE_BINARY_DIR}/bin/zcash-crypto-unit", cmake)
        self.assertIn("unittests/zcash-crypto.xml", cmake)

    def test_cbor_fuzzer_compiles(self):
        subprocess.run(["c++", "-std=c++11", "-fsyntax-only", "-Iinclude",
                        "fuzzer/firmware/ctap2_cbor.cpp"], cwd=ROOT, check=True)

    def test_dylib_links_in_defining_directory(self):
        tools = (ROOT / "tools/emulator/CMakeLists.txt").read_text()
        lib = (ROOT / "lib/emulator/CMakeLists.txt").read_text()
        self.assertNotIn("target_link_libraries(kkemulator_dylib", tools)
        self.assertNotIn("target_link_options(kkemulator_dylib", tools + lib)
        self.assertIn("target_link_libraries(kkemulator_dylib ${FIRMWARE_LIBS})", lib)

    def test_repro_checks_out_tag_even_when_branch_shadows_it(self):
        script = (ROOT / "scripts/build/verify-repro.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=tmp, text=True).strip()
            git("init", "-q")
            git("checkout", "-qb", "release")
            for name in ("tag", "branch"):
                git("-c", "user.name=test", "-c", "user.email=test@example.org",
                    "commit", "--no-gpg-sign", "--allow-empty", "-qm", name)
                if name == "tag":
                    git("update-ref", "refs/tags/release", "HEAD")
            result = subprocess.check_output(
                ["bash", "-c", script.split("git submodule update")[0] +
                 'git log -1 --format=%s && git rev-parse --abbrev-ref HEAD', "verify", "release"],
                env=dict(os.environ, KEEPKEY_REPO=tmp, TMPDIR=tmp), text=True)
            self.assertEqual(["tag", "HEAD"], result.splitlines()[-2:])

    def test_string_prototypes_match_supported_libcs(self):
        header = ROOT / "include/keepkey/board/bsd_compat.h"
        source = ("#include <string.h>\n"
                  "size_t probe(char* d, const char* s, size_t n) {\n"
                  "  return strlcpy(d, s, n) + strlcat(d, s, n);\n}\n")
        # Model both native signatures and both missing-prototype cases, then
        # compile against the runner's actual headers as well. This catches
        # conflicts in either include order, without needing four machines.
        for libc in ["glibc-new", "glibc-old", "musl", "mingw", "native"]:
            with tempfile.TemporaryDirectory() as tmp:
                include = []
                if libc != "native":
                    contents = "#pragma once\n#undef __GLIBC__\n"
                    if libc.startswith("glibc"):
                        contents += "#define __GLIBC__ 2\n"
                    if libc in ["glibc-new", "musl"]:
                        exception = "noexcept" if libc == "glibc-new" else ""
                        contents += ('#ifdef __cplusplus\nextern "C" {\n'
                                     '#define TEST_EXCEPT ' + exception + '\n'
                                     '#else\n#define TEST_EXCEPT\n#endif\n'
                                     'size_t strlcpy(char*, const char*, size_t) TEST_EXCEPT;\n'
                                     'size_t strlcat(char*, const char*, size_t) TEST_EXCEPT;\n'
                                     '#ifdef __cplusplus\n}\n#endif\n')
                    (Path(tmp) / "string.h").write_text(contents)
                    include = ["-I", tmp]
                for compiler, language, standard in [
                    ("cc", "c", "c99"), ("c++", "c++", "c++11")
                ]:
                    with self.subTest(libc=libc, language=language):
                        result = subprocess.run([compiler, "-x", language, "-std=" + standard,
                                        "-Werror", "-fsyntax-only", *include,
                                        "-include", str(header), "-"], input=source,
                                       text=True, capture_output=True)
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_release_script_preserves_cmake_arguments(self):
        with tempfile.TemporaryDirectory(prefix="keepkey-build-") as tmp:
            root = Path(tmp)
            script = root / "source with spaces/scripts/build/docker/device/release.sh"
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/build/docker/device/release.sh", script)
            bindir = root / "test-bin"
            bindir.mkdir()
            # Execute the actual container shell command with harmless stand-ins
            # for build tools. CMake records the argv it actually receives.
            docker = bindir / "docker"
            docker.write_text(
                "#!/usr/bin/env python3\nimport os, subprocess, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']: sys.exit(0)\n"
                "i = sys.argv.index('/bin/sh')\n"
                "sys.exit(subprocess.call(sys.argv[i:]))\n")
            docker.chmod(0o755)
            for name in ["mkdir", "make", "cp", "chown"]:
                p = bindir / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o755)
            (bindir / "stat").write_text("#!/bin/sh\nprintf '1:1'\n")
            (bindir / "stat").chmod(0o755)
            # The shell's cd needs an existing directory; rewrite only the
            # container build directory to a temporary local directory.
            build = root / "build"
            build.mkdir()
            script.write_text(script.read_text().replace("/root/build", str(build)))
            cmake = bindir / "cmake"
            cmake.write_text("#!/usr/bin/env python3\nimport json, os, sys\n"
                             "open(os.environ['KEEPKEY_ARGV_RECORD'], 'w').write("
                             "json.dumps(sys.argv[1:]))\n")
            cmake.chmod(0o755)
            record = root / "argv.json"
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                       KEEPKEY_ARGV_RECORD=str(record), KEEPKEY_TEST_LITERAL="not-expanded")
            extra = ["-DCMAKE_C_FLAGS=-DFOO=1 -DBAR=1",
                     "-DVALUE=literal;$KEEPKEY_TEST_LITERAL", "-DEMPTY="]
            result = subprocess.run(["bash", str(script), *extra], env=env,
                           capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(extra, json.loads(record.read_text())[-len(extra):])


if __name__ == "__main__":
    unittest.main()
