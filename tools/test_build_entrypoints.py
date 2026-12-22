"""Build interfaces preserve native declarations and caller argument boundaries."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch
from tools import check_bitcoin_only_identity as identity


ROOT = Path(__file__).resolve().parents[1]


def image(data):
    return (b"KPKY" + len(data).to_bytes(4, "little")).ljust(256, b"\0") + data


def workflow_python(script, step):
    body = script.split("- name: " + step, 1)[1].split("python3 - <<'PY'\n", 1)[1]
    return textwrap.dedent(body.split("\n          PY", 1)[0])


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
        script = (ROOT / ".github/workflows/release.yml").read_text()
        body = script.split("      - name: Generate release body\n        run: |\n")[1]
        snippet = textwrap.dedent(body.split("          ### Variants")[0] + "          ### Variants\n          EOF\n")
        snippet = snippet.replace("${{ needs.validate.outputs.fw_version }}", "7.17.0")
        snippet = snippet.replace("${{ needs.validate.outputs.tag_name }}", "v7.17.0")
        snippet = snippet.replace("${{ needs.validate.outputs.is_prerelease }}", "false")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["bash", "-ec", snippet.replace("release-body.md", '"$1"'),
                            "generate", str(Path(d, "body"))], cwd=ROOT, check=True)
            warning = Path(d, "body").read_text().split("### Variants")[0]
            self.assertIn("EOS", warning)
            self.assertIn("Groestlcoin", warning)
            self.assertIn("Before upgrading", warning)

    def test_release_body_warning_matches_the_release_kind(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        step = script.split("      - name: Generate release body\n        run: |\n")[1]
        step = textwrap.dedent(step.split("\n\n      - name:")[0])
        for prerelease, tag, present, absent in (
                ("true", "v7.17.0-rc1", "**DRAFT TEST CANDIDATE**", "**DRAFT RELEASE**"),
                ("false", "v7.17.0", "**DRAFT RELEASE**", "CANDIDATE")):
            values = dict(fw_version="7.17.0", tag_name=tag, ci_run_id="123",
                          is_prerelease=prerelease)
            snippet = re.sub(r"\$\{\{ needs\.validate\.outputs\.(\w+) \}\}",
                             lambda m: values[m.group(1)], step)
            with self.subTest(prerelease=prerelease), tempfile.TemporaryDirectory() as d:
                subprocess.run(["bash", "-ec", snippet.replace("release-body.md", '"$1"'),
                                "generate", str(Path(d, "body"))], cwd=ROOT, check=True)
                body = Path(d, "body").read_text()
                self.assertIn(present, body)
                self.assertNotIn(absent, body)
                self.assertIn("unsigned", body.split("### Signing Checklist")[0])
                self.assertIn("signed by 3/5 key holders", body)

    def test_release_tag_parser(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        step = script.split("      - name: Extract and verify version\n        id: version\n        run: |\n")[1]
        step = textwrap.dedent(step.split("\n\n      - name:")[0])
        # The version comes from CMakeLists.txt with GNU grep -P; pin it here
        # so the parser runs on any host.
        read = step.splitlines()[1]
        self.assertTrue(read.startswith("FW_VERSION=$(sed "), read)
        version = "7.17.0"
        step = step.replace(read, "FW_VERSION=" + version)
        for tag, prerelease in (("v" + version, "false"), ("v%s-rc1" % version, "true"),
                                ("v%s-rc12" % version, "true"), ("v%s-rc" % version, None),
                                ("v%s-rcX" % version, None), ("v%s-rc1x" % version, None),
                                ("v%s-beta1" % version, None), ("v0.0.1", None), ("v0.0.1-rc1", None),
                                ("v17", None)):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as d:
                output = Path(d, "output")
                result = subprocess.run(["bash", "-ec", step], cwd=ROOT, capture_output=True, text=True,
                                        env=dict(os.environ, GITHUB_REF_NAME=tag, GITHUB_OUTPUT=str(output)))
                if prerelease is None:
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn("::error::", result.stdout)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                    self.assertEqual(["fw_version=" + version, "tag_name=" + tag,
                                      "is_prerelease=" + prerelease], output.read_text().splitlines())

    def test_token_rows(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d, "a"), Path(d, "b")
            row = 'X(1, "' + r'\xaa' * 20 + '", " A", 6)'
            a.write_text(row)
            for other in (' ' + row.replace('6)', '18)'), row + ' junk'):
                b.write_text(other)
                self.assertNotEqual(0, subprocess.call(["python3", ROOT / "scripts/dedupe-token-def.py", a, b]))

    def test_ci_grep_errors(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        gates = [s.split("\n\n")[0] for s in ci.split("Enforce RNG source invariants\n        run: |")[1:]]
        self.assertEqual(2, len(gates))
        for gate in gates:
            for pattern in ("=0", "random"):
                stub = f'grep() {{ case "$*" in *{pattern}*) return 2;; esac; command grep "$@"; }}'
                with self.subTest(pattern=pattern):
                    self.assertNotEqual(0, subprocess.call(["bash", "-ec", stub + gate], cwd=ROOT))
        counters = ci.split("# Count issues by severity")[1].split("\n\n")[0]
        with tempfile.TemporaryDirectory() as d:
            # A clean report counts zero of each; each counter's own error fails.
            Path(d, "cppcheck_report.txt").write_text("")
            self.assertEqual(0, subprocess.call(["bash", "-ec", counters], cwd=d))
            for severity in ("error", "warning", "style", "performance", "portability"):
                stub = ("grep() { case \"$*\" in *'\\b%s:'*) return 2;; esac; "
                        "command grep \"$@\"; }\n" % severity)
                with self.subTest(severity=severity):
                    self.assertNotEqual(0, subprocess.call(["bash", "-ec", stub + counters], cwd=d))

    def test_windows_import_gate(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        gate = ci.split("> win-objdump.txt")[1].split("\n\n")[0]
        shell = ["bash", "-e"] + (["-o", "pipefail"] if "defaults:\n  run:\n    shell: bash" in ci else [])
        valid = "DLL Name: KERNEL32.dll\nDLL Name: bcrypt.dll\n"

        def run(imports, stub=""):
            Path(d, "win-objdump.txt").write_text(imports)
            return subprocess.run(shell + ["-c", "GITHUB_ENV=env; " + stub + gate], cwd=d,
                                  capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(0, run(valid).returncode)
            for imports, diagnostic in (
                    ("", "could not read libkkemu.dll imports"),
                    ("DLL Name: bcrypt.dll\n", "could not read libkkemu.dll imports"),
                    (valid + "DLL Name: libgcc_s_seh-1.dll\n", "outside the allowed system set"),
                    ("DLL Name: KERNEL32.dll\nDLL Name: bcrypt.dll extra\n", "outside the allowed system set")):
                with self.subTest(imports=imports):
                    result = run(imports)
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn(diagnostic, result.stdout)
            for stub in ("awk(){ echo kernel32.dll; return 7; }",
                         'grep(){ if [ "$1" = -v ]; then return 2; fi; command grep "$@"; }'):
                with self.subTest(stub=stub):
                    self.assertNotEqual(0, run(valid, stub).returncode)

    def test_sram_gates_install_the_pinned_dependency(self):
        for workflow in ("ci.yml", "release.yml"):
            with self.subTest(workflow=workflow):
                source = (ROOT / ".github/workflows" / workflow).read_text()
                gate = source.split("- name: SRAM budget gate (", 1)[1].split("\n\n", 1)[0]
                commands = gate.split("run: |", 1)[1].strip().splitlines()
                self.assertEqual("pip install --quiet --require-hashes -r tools/requirements-sram.txt",
                                 commands[0])
                self.assertIn("python3 tools/check_sram_budget.py", commands[1])

    def test_presign_validation_requires_both_sram_inputs(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        verify = workflow_python(script, "Verify audited source and binary hashes")

        def git_value(name):
            return subprocess.check_output(["git", "rev-parse", name], cwd=ROOT, text=True).strip()

        def digest(data):
            return hashlib.sha256(data).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp, "audited-report")
            report.mkdir()
            variants = ("full", "bitcoin-only")
            env = dict(os.environ, GIT_DIR=git_value("--absolute-git-dir"),
                       GITHUB_SHA=git_value("HEAD"), CI_RUN_ID="123", GITHUB_OUTPUT=str(Path(tmp, "outputs")))
            complete = {v: [] for v in variants}
            info = dict(firmware_sha=env["GITHUB_SHA"], python_sha=git_value("HEAD:deps/python-keepkey"),
                        run_url="runs/123", release_capability_gaps=complete, required_controls=complete)
            for kind, name in (("pdf", "test-report.pdf"), ("html", "test-evidence.html")):
                (report / name).write_bytes(name.encode())
                info[kind] = dict(path=name, sha256=digest(name.encode()))

            def validate(omit=None, drop=None):
                evidence, hashes = {}, {}
                for variant in variants:
                    arm = Path(tmp, "audited-arm", variant)
                    arm.mkdir(parents=True, exist_ok=True)
                    files = []
                    for name in ("build-firmware.keepkey.bin", "build-firmware.keepkey.elf",
                                 "variant.keepkey.bin", "firmware.keepkey.map", "stack-usage.tgz"):
                        if (variant, name) == drop:
                            # Absent from the manifest and the directory alike.
                            (arm / name).unlink(missing_ok=True)
                            continue
                        (arm / name).write_bytes(name.encode())
                        if (variant, name) != omit:
                            files.append(dict(name=name, sha256=digest(name.encode())))
                    data = json.dumps(dict(variant=variant, files=files)).encode()
                    (arm / "arm-build-manifest.json").write_bytes(data)
                    hashes[variant] = digest(data)
                    evidence[variant] = dict(files=files, manifest_sha256=hashes[variant])
                info["arm"] = dict(variants=evidence, manifest_set_sha256=digest(json.dumps(
                    hashes, sort_keys=True).encode()))
                (report / "test-report-manifest.json").write_text(json.dumps(info))
                return subprocess.run(["python3", "-c", verify], cwd=tmp, env=env, capture_output=True, text=True)

            result = validate()
            self.assertEqual(0, result.returncode, result.stderr)
            for variant in variants:
                for name in ("firmware.keepkey.map", "stack-usage.tgz"):
                    with self.subTest(variant=variant, omitted=name):
                        refused = validate((variant, name))
                        self.assertNotEqual(0, refused.returncode)
                        self.assertIn(variant + " incomplete", refused.stderr)
                for name in ("build-firmware.keepkey.bin", "build-firmware.keepkey.elf"):
                    with self.subTest(variant=variant, dropped=name):
                        refused = validate(drop=(variant, name))
                        self.assertNotEqual(0, refused.returncode)
                        self.assertIn(variant + " incomplete", refused.stderr)

    def test_arm_manifest_records_builder_inputs(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        job = ci.split("  build-arm-firmware:\n", 1)[1].split("  unit-tests:\n", 1)[0]
        bind = workflow_python(job, "Bind ARM outputs to source commits")
        git_dir = subprocess.check_output(["git", "rev-parse", "--absolute-git-dir"], cwd=ROOT, text=True).strip()
        for product, extra in (("full", ""), ("bitcoin-only", "-DKK_BITCOIN_ONLY=ON")):
            with self.subTest(product=product), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp, "bin")
                output.mkdir()
                images = ("v-firmware.keepkey.bin", "v-firmware.keepkey.elf")
                for name in images + ("v-variant.keepkey.bin", "firmware.keepkey.map", "stack-usage.tgz"):
                    (output / name).write_text(name)
                flags = ("-DCMAKE_BUILD_TYPE=MinSizeRel " + extra).strip()
                env = dict(os.environ, GIT_DIR=git_dir, ARM_VARIANT=product, ImageOS="ubuntu24",
                           ImageVersion="20261201.1", RESOLVED_BASE="mirror/image@sha256:" + "a" * 64,
                           ARM_CMAKE_FLAGS=flags)
                for image in images:
                    for change in ("remove", "duplicate"):
                        with self.subTest(product=product, image=image, change=change):
                            extra_image = output / ("w" + image[1:])
                            if change == "remove":
                                (output / image).rename(extra_image.with_name("kept"))
                            else:
                                extra_image.write_text(image)
                            refused = subprocess.run(["python3", "-c", bind], cwd=tmp, env=env,
                                                     capture_output=True, text=True)
                            if change == "remove":
                                extra_image.with_name("kept").rename(output / image)
                            else:
                                extra_image.unlink()
                            self.assertNotEqual(0, refused.returncode)
                            self.assertIn("expected one ARM output ending " + image[1:], refused.stderr)
                subprocess.run(["python3", "-c", bind], cwd=tmp, env=env, check=True)
                build = json.loads((output / "arm-build-manifest.json").read_bytes())
                self.assertEqual("ubuntu24:20261201.1", build.get("runner_image"))
                self.assertEqual(env["RESOLVED_BASE"], build.get("builder_image"))
                self.assertEqual(flags, build.get("cmake_flags"))
        self.assertIn("cmake ${ARM_CMAKE_FLAGS} /root/keepkey-firmware", job)
        self.assertRegex(job, r"ARM_CMAKE_FLAGS: .*\$\{\{ matrix.cmake_flags \}\}")

    def test_release_stages_only_verified_evidence(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        prepare = script.split("- name: Prepare the audited binaries")[1]
        stage = workflow_python(script, "Prepare the audited binaries")
        record_step = script.split("- name: Record build provenance")[1].split("run: |")[1].split("\n\n")[0]
        self.assertIn("EXPECTED_REPORT: ${{ needs.validate.outputs.report_sha256 }}", prepare)
        self.assertIn("report_sha256: ${{ steps.presign.outputs.report_sha256 }}", script)
        for product in ("full", "bitcoin-only"):
            with self.subTest(product=product), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                report, arm = root / "audited-report", root / "audited-arm"
                report.mkdir()
                arm.mkdir()

                def record(path):
                    path.write_bytes(path.name.encode())
                    return hashlib.sha256(path.read_bytes()).hexdigest()

                sources = [arm / name for name in ("build-firmware.keepkey.bin", "build-firmware.keepkey.elf",
                                                    "firmware.keepkey.map", "stack-usage.tgz")]
                files = [{"name": path.name, "sha256": record(path)} for path in sources]
                builder = dict(runner_image="ubuntu24:20261201.1", builder_image="mirror/image@sha256:" + "a" * 64,
                               cmake_flags="-DCMAKE_BUILD_TYPE=MinSizeRel" +
                               (" -DKK_BITCOIN_ONLY=ON" if product == "bitcoin-only" else ""))
                build = arm / "arm-build-manifest.json"
                build.write_text(json.dumps(dict(variant=product, files=files, **builder)))
                evidence = dict(files=files, manifest_sha256=hashlib.sha256(build.read_bytes()).hexdigest())
                info = {"arm": {"variants": {product: evidence}}}
                html = report / "test-evidence.html"
                pdf = report / "test-report.pdf"
                for key, path in (("pdf", pdf), ("html", html)):
                    info[key] = {"path": path.name, "sha256": record(path)}
                manifest = report / "test-report-manifest.json"
                manifest.write_text(json.dumps(info))
                env = dict(os.environ, PRODUCT=product, ImageOS="packager", BASE_IMAGE="package-image",
                           EXPECTED_REPORT=hashlib.sha256(manifest.read_bytes()).hexdigest())

                def run():
                    shutil.rmtree(root / "release", ignore_errors=True)
                    return subprocess.run(["python3", "-c", stage], cwd=root, env=env,
                                          capture_output=True)

                for path in (manifest, *sources, pdf, html, build):
                    with self.subTest(changed=path.name):
                        data = path.read_bytes()
                        path.write_bytes(data + b" ")
                        changed = run()
                        path.write_bytes(data)
                        self.assertNotEqual(changed.returncode, 0, path)
                html.unlink()
                self.assertNotEqual(run().returncode, 0)
                record(html)
                result = run()
                self.assertEqual(result.returncode, 0, result.stderr)
                staged = root / "release"
                for source in sources[:2]:
                    self.assertEqual(source.read_bytes(), (staged / source.name.removeprefix("build-")).read_bytes())
                self.assertEqual((staged / html.name).read_bytes(), html.read_bytes())
                self.assertEqual((staged / "presign-test-report.pdf").read_bytes(), pdf.read_bytes())
                self.assertEqual((staged / "presign-evidence-manifest.json").read_bytes(),
                                 manifest.read_bytes())
                suffix = "" if product == "full" else "-bitcoin-only"
                step = record_step.replace("${{ matrix.variant }}", product).replace("${{ matrix.suffix }}", suffix)
                step = step.replace("${{ needs.validate.outputs.ci_run_id }}", "123")
                step = step.replace("${{ needs.validate.outputs[matrix.arm_output] }}", "artifact-" + product)
                step = step.replace("${{ matrix.cmake_flags }}", "-DPACKAGING=1")
                subprocess.run(["bash", "-ec", step], cwd=staged, env=env, check=True, capture_output=True)
                provenance = (staged / ("PROVENANCE" + suffix + ".txt")).read_text().splitlines()
                for key, value in builder.items():
                    with self.subTest(product=product, field=key):
                        recorded = [line for line in provenance if line.startswith(key + "=")]
                        self.assertEqual([key + "=" + value], recorded)
                    for invalid in (None, "two\nlines"):
                        with self.subTest(product=product, field=key, invalid=invalid):
                            malformed = dict(variant=product, files=files, **builder)
                            if invalid is None:
                                del malformed[key]
                            else:
                                malformed[key] = invalid
                            build.write_text(json.dumps(malformed))
                            evidence["manifest_sha256"] = hashlib.sha256(build.read_bytes()).hexdigest()
                            manifest.write_text(json.dumps(info))
                            env["EXPECTED_REPORT"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
                            refused = run()
                            self.assertNotEqual(0, refused.returncode)
                            self.assertIn(("invalid ARM build provenance: " + key).encode(), refused.stderr)

    def test_release_assets_require_both_products(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        assets = script.split("- name: Prepare release assets")[1].split("run: |")[1]
        copy = assets.split("ls -lh release-assets/")[0].replace(
            "${{ needs.validate.outputs.fw_version }}", "7.17.0")
        required = ["presign-test-report.pdf", "test-evidence.html", "presign-evidence-manifest.json"]
        for suffix in ("", "-bitcoin-only"):
            required.extend([f"firmware.keepkey.v7.17.0{suffix}.bin", f"firmware.keepkey.v7.17.0{suffix}.elf",
                             f"HASHES{suffix}.txt", f"PROVENANCE{suffix}.txt"])
        with tempfile.TemporaryDirectory() as tmp:
            artifacts, published = Path(tmp, "artifacts"), Path(tmp, "release-assets")
            artifacts.mkdir()
            for name in required + ["unrelated.html", "firmware.keepkey.v7.16.0.bin", "HASHES-old.txt"]:
                (artifacts / name).write_text(name)

            def run():
                shutil.rmtree(published, ignore_errors=True)
                return subprocess.run(["bash", "-ec", copy], cwd=tmp, capture_output=True, text=True)

            for name in required:
                with self.subTest(name=name):
                    path = artifacts / name
                    path.unlink()
                    missing = run()
                    path.touch()
                    empty = run()
                    path.write_text(name)
                    self.assertNotEqual(0, missing.returncode)
                    self.assertNotEqual(0, empty.returncode)
                    self.assertIn(name, missing.stdout)
                    self.assertIn(name, empty.stdout)
            link = artifacts / "HASHES.txt"
            link.unlink()
            link.symlink_to("HASHES-old.txt")
            self.assertNotEqual(0, run().returncode)
            link.unlink()
            link.write_text(link.name)
            result = run()
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertCountEqual(required, [p.name for p in published.iterdir()])
            for name in required:
                self.assertEqual(name, (published / name).read_text())

    def test_emulator_root_policy_at_all_three_gates(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        release = (ROOT / ".github/workflows/release.yml").read_text()
        production = bytes.fromhex("027c1fde75db6c36393e095e0dc5ab9a5bcf1ae9eb92b5d36e212a2bf7f8a6e321")
        alpha = bytes.fromhex("02de9231b2094433235532fb1932e324a2c7304195e12e610c675cccbbd606dae7")
        for script, step, end, directory in (
                (ci, "Assert ClearSign root in emulator libraries", "- name: Upload emulator libraries", "emulator-libs"),
                (ci, "Stage release assets", "# Traceability", "release-dylib"),
                (release, "Attach emulator libraries", "cp emulator-libs/", "emulator-libs")):
            section = script.split("- name: " + step, 1)[1].split(end, 1)[0]
            gate = textwrap.dedent(section[section.index("          python3 "):])
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
                libs = Path(tmp, directory)
                libs.mkdir()
                paths = [libs / name for name in ("libkkemu-macos-arm64.dylib", "libkkemu-win-x64.dll")]

                def run():
                    return subprocess.run(["bash", "-ec", gate], cwd=tmp, capture_output=True, text=True)

                for path in paths:
                    path.write_bytes(production)
                valid = run()
                self.assertEqual(0, valid.returncode, valid.stderr)
                for path in paths:
                    for invalid in (b"", b"unrelated", alpha, production + alpha, None):
                        with self.subTest(step=step, library=path.name, invalid=invalid):
                            if invalid is None:
                                path.unlink()
                            else:
                                path.write_bytes(invalid)
                            result = run()
                            path.write_bytes(production)
                            self.assertNotEqual(0, result.returncode)
                            self.assertIn(path.name, result.stderr)

    def test_bootloader_inspection(self):
        script = (ROOT / ".github/workflows/release.yml").read_text()
        gate = script.split("stop rather than publish it.")[1].split("\n\n")[0]
        for stub in ("ls(){ return 7; }", "ls(){ echo bootloader; }; grep(){ return 7; }"):
            self.assertNotEqual(0, subprocess.call(["bash", "-ec", stub + gate], cwd=ROOT))
        with tempfile.TemporaryDirectory() as d:
            assets = Path(d, "release-assets")
            assets.mkdir()
            for name in ("firmware.keepkey.v7.17.0.bin", "HASHES.txt"):
                (assets / name).write_text(name)
            clean = subprocess.run(["bash", "-ec", gate], cwd=d, capture_output=True, text=True)
            self.assertEqual(0, clean.returncode, clean.stdout)
            (assets / "BootLoader.v2.1.5.bin").write_text("bootloader")
            found = subprocess.run(["bash", "-ec", gate], cwd=d, capture_output=True, text=True)
            self.assertNotEqual(0, found.returncode)
            self.assertIn("A bootloader artifact reached the release assets", found.stdout)

    def test_manifest_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "firmware.keepkey.v1.0.0.bin").write_bytes(b"KPKY\1".ljust(257, b"\0"))
            with tempfile.TemporaryDirectory() as cwd:
                self.assertNotEqual(0, subprocess.call(
                    ["sh", ROOT / "scripts/release/hash-manifest.sh", Path(d).name, "1.0.0", "full"],
                    cwd=cwd, env=dict(os.environ, CDPATH=str(Path(d).parent))))
            for args in (["--self-test", "--require-signed"], [d, "1.0.0", "full", "", "--require-signed"]):
                with self.subTest(args=args):
                    self.assertNotEqual(0, subprocess.call(["sh", ROOT / "scripts/release/hash-manifest.sh", *args],
                                                          stdout=subprocess.DEVNULL))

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

    def test_lint_without_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertNotEqual(0, subprocess.call(
                ["make", "-f", ROOT / "Makefile", "lint", "CLANG_FORMAT=true"], cwd=tmp))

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

    def test_integration_evidence(self):
        scripts = ROOT / "scripts/emulator"
        self.assertIn("test_cosmos_memos.py", (scripts / "python-keepkey-tests.sh").read_text())
        self.assertIn("cosmos-memos", (scripts / "validate-integration.sh").read_text())

        import runpy
        report = runpy.run_path(str(ROOT / "scripts/generate-test-report.py"))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "junit-cosmos-memos.xml")
            names = re.findall(r"def (test_\w+)", (scripts / "test_cosmos_memos.py").read_text())
            self.assertEqual(7, len(names))

            def write(cases):
                path.write_text("<testsuite>" + "".join(
                    f'<testcase classname="test_cosmos_memos.TestCosmosMemos" name="{n}">{body}</testcase>'
                    for n, body in cases) + "</testsuite>")

            write((n, "") for n in names)
            self.assertEqual(path, report["require_cosmos"](path))
            for name in names:
                for change in ("removed", "skipped", "failed"):
                    with self.subTest(case=name, change=change):
                        if change == "removed":
                            write((n, "") for n in names if n != name)
                        else:
                            body = "<skipped/>" if change == "skipped" else "<failure/>"
                            write((n, body if n == name else "") for n in names)
                        with self.assertRaisesRegex(RuntimeError, "Cosmos memo case " + name[len("test_"):] + "$"):
                            report["require_cosmos"](path)

            case = report["ET"].fromstring('<testcase status="notrun" result="suppressed"/>')
            self.assertEqual("skip", report["case_status"](case))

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
        self.assertRegex((ROOT / ".github/workflows/ci.yml").read_text(),
                         r"full .*suites\+=\([^)]*\bzcash-crypto\b")

    def test_cbor_fuzzer_compiles(self):
        subprocess.run(["c++", "-std=c++11", "-fsyntax-only", "-Iinclude",
                        "fuzzer/firmware/ctap2_cbor.cpp"], cwd=ROOT, check=True)

    def test_dylib_links_in_defining_directory(self):
        tools = (ROOT / "tools/emulator/CMakeLists.txt").read_text()
        lib = (ROOT / "lib/emulator/CMakeLists.txt").read_text()
        self.assertNotIn("target_link_libraries(kkemulator_dylib", tools)
        self.assertNotIn("target_link_options(kkemulator_dylib", tools + lib)
        self.assertIn("target_link_libraries(kkemulator_dylib ${FIRMWARE_LIBS})", lib)

    def test_payload_extraction_failure(self):
        script = (ROOT / "scripts/build/verify-repro.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["bash", "-c", 'tail(){ return 17; }; sha256(){ :; }; ' +
                script[script.index("payload_hash()"):script.index("BUILT_FULL=")] +
                'hash=$(payload_hash file)'], env=dict(os.environ, WORK=tmp))
            self.assertEqual(result.returncode, 17)
            Path(tmp, "image").write_bytes(b"KPKY\1".ljust(257, b"\0"))
            check = script[script.index("check_image()"):script.index("WORK=")] + "check_image image"
            for tool in ("head", "od"):
                stub = f'{tool}() {{ command {tool} "$@"; return 7; }}\n'
                self.assertNotEqual(0, subprocess.call(["bash", "-ec", stub + check], cwd=tmp))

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
                 ': > "$WORK/build.log"; git log -1 --format=%s && git rev-parse --abbrev-ref HEAD', "verify", "release"],
                env=dict(os.environ, KEEPKEY_REPO=tmp, TMPDIR='.'), cwd=tmp, text=True)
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
