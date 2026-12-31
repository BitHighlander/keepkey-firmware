"""Exercise the release-evidence gate with complete and corrupted inputs."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import unittest.mock
import xml.etree.ElementTree as ET


SPEC = importlib.util.spec_from_file_location(
    "report", Path(__file__).with_name("generate-test-report.py"))
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)


def write_contracts(directory, variant, prefix=""):
    paths = []
    for filename, variants in report.contracts(variant):
        path = directory / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        suite = ET.Element("testsuite")
        for name, status in variants[variant].items():
            classname, method = name.rsplit(".", 1)
            case = ET.SubElement(suite, "testcase", {
                "classname": prefix + classname, "name": method})
            if status == "skip":
                ET.SubElement(case, "skipped", {"message": report.CONTRACT_SKIP_REASONS[name]})
        ET.ElementTree(suite).write(path)
        paths.append(path)
    return paths


class ReleaseCapabilities(unittest.TestCase):
    """A release must not ship with a required capability's controls skipped,
    in either product; a staged block may lack later capabilities."""

    def integration_inputs(self, variant):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        p = root / "python-keepkey"
        write_contracts(p, variant, prefix="tests.")
        (p / "junit.xml").write_text('<testsuite><testcase name="junit"/></testsuite>')
        native = root / "firmware-unit"
        native.mkdir()
        for name in ("board", "crypto", "firmware", "pallas-ct", "zcash-crypto", "zcash-display"):
            (native / (name + ".xml")).write_text(f'<testsuite><testcase name="{name}"/></testsuite>')
        if variant == "full":
            cosmos = ET.Element("testsuite")
            for method in ("btc_maya_only_memo_is_titled_mayachain", "btc_shared_chain_memo_keeps_thorchain_title",
                           "cosmos_send_swap_memo_is_parsed", "cosmos_send_maya_only_memo_is_titled_mayachain",
                           "cosmos_send_plain_memo_stays_raw", "cosmos_send_unparseable_swap_memo_stays_raw",
                           "cosmos_send_refused_swap_memo_signs_nothing"):
                ET.SubElement(cosmos, "testcase", classname="test_cosmos_memos.TestCosmosMemos", name="test_" + method)
            ET.ElementTree(cosmos).write(p / "junit-cosmos-memos.xml")

        scripts = Path(__file__).resolve().parent
        merge = (scripts / "emulator/validate-integration.sh").read_text().split("<<'PY'\n")[1].split("\nPY")[0]

        def run():
            return subprocess.run(["python3", "-c", merge], cwd=scripts.parent / "deps/python-keepkey/tests",
                                  env=dict(os.environ, REPORT_ROOT=str(root), KK_FIRMWARE_VARIANT=variant),
                                  capture_output=True, text=True)
        return p, root / "junit-merged.xml", run

    def test_bitcoin_merge(self):
        p, merged, run = self.integration_inputs("bitcoin-only")
        for name in ("safe-incident", "native-contacts", "cosmos-memos"):
            (p / ("junit-" + name + ".xml")).write_text("<testsuite/>")
        result = run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual({".junit", ".board", ".crypto", ".firmware"},
                         set(report.read_junit_cases(merged)))

    def test_integration_checks_all_six_stack_reports_per_product(self):
        for variant in ("full", "bitcoin-only"):
            p, _, run = self.integration_inputs(variant)
            for filename in report.CONTRACT_JUNIT:
                with self.subTest(variant=variant, filename=filename):
                    path = p / filename
                    original = path.read_bytes()
                    tree = ET.parse(path)
                    ET.SubElement(tree.getroot()[0], "failure")
                    tree.write(path)
                    result = run()
                    path.write_bytes(original)
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn(filename + " has failing case", result.stderr)

    def test_nested_suite_is_serialized_once(self):
        p, merged, run = self.integration_inputs("bitcoin-only")
        for wrapper in ("testsuite", "testsuites"):
            with self.subTest(wrapper=wrapper):
                (p / "junit.xml").write_text(
                    f'<{wrapper}><testsuite><testsuite><testcase name="nested"/>'
                    f'</testsuite></testsuite></{wrapper}>')
                result = run()
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(1, len(ET.parse(merged).findall(".//testcase[@name='nested']")))

    def test_isolated_pass_does_not_overwrite_broad_skip(self):
        p, merged, run = self.integration_inputs("full")
        isolated = ET.parse(p / "junit-isolated-reviews.xml").find("testcase")
        key = isolated.get("classname") + "." + isolated.get("name")
        root = ET.Element("testsuite")
        case = ET.SubElement(root, "testcase", isolated.attrib)
        ET.SubElement(case, "skipped")
        ET.ElementTree(root).write(p / "junit.xml")
        ok = run()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(report.read_junit_cases(merged)[key][0], "skip")
        rfq = p / "junit-jupiter-rfq.xml"
        original = rfq.read_bytes()
        changed = ET.fromstring(original)
        changed[0].set("classname", "tests.test_compact.TestCompactSwap")
        ET.ElementTree(changed).write(rfq)
        moved = run()
        self.assertNotEqual(0, moved.returncode)
        self.assertIn("junit-jupiter-rfq.xml contract cases wrong", moved.stderr)
        rfq.write_bytes(original)
        (p / "junit-safe-incident.xml").write_text("<testsuite/>")
        refused = run()
        self.assertNotEqual(0, refused.returncode)
        self.assertIn("contract JUnit contains no test cases", refused.stderr)
        self.assertIn("junit-safe-incident.xml", refused.stderr)

    def test_lists_are_known_and_bitcoin_only_is_a_subset(self):
        for lists in report.RELEASE_CAPABILITIES.values():
            self.assertLessEqual(lists["full"], report.KNOWN_CAPABILITIES)
            self.assertLessEqual(lists["bitcoin-only"], lists["full"])

    def test_a_skipped_required_capability_is_a_gap_in_either_product(self):
        for product in ("full", "bitcoin-only"):
            self.assertEqual(
                ["safe-reset-ceremony"],
                report.release_capability_gaps(
                    "7.15.0", product, {"safe-reset-ceremony"}))

    def test_later_release_capabilities_and_full_only_ones_are_not_gaps(self):
        self.assertEqual([], report.release_capability_gaps(
            "7.15.0", "full", {"permit2-review"}))
        self.assertEqual([], report.release_capability_gaps(
            "7.15.0", "bitcoin-only", {"hive-release-review"}))

    def test_a_version_without_a_list_has_no_verdict(self):
        self.assertIsNone(report.release_capability_gaps("9.9.9", "full", set()))


def passed(name):
    classname, method = name.rsplit(".", 1)
    return {"classname": classname, "name": method, "status": "pass",
            "skip_reason": ""}


def census(product):
    return [passed("tests." + report.CENSUS_TEST + c.replace("-", "_"))
            for c in sorted(report.RELEASE_CAPABILITIES["7.15.0"][product])]


class ReleaseControlGaps(unittest.TestCase):
    """A required capability counts only if its census test passed and none of
    its tests skipped on a device flag, which carries no capability prefix."""

    def test_complete_census_has_no_gaps(self):
        for product in ("full", "bitcoin-only"):
            self.assertEqual([], report.release_control_gaps(
                "7.15.0", product, census(product)))

    def test_flag_skip_of_a_required_capability_is_a_gap(self):
        lut = {"classname": "tests.test_msg_solana_lut_attestation.T",
               "name": "test_x", "status": "skip", "skip_reason":
               "Firmware does not report supports_solana_lut_attestation"}
        self.assertEqual(
            ["tests.test_msg_solana_lut_attestation.T.test_x skipped: "
             "supports_solana_lut_attestation"],
            report.release_control_gaps("7.15.0", "full", census("full") + [lut]))
        # Not required of bitcoin-only, so not a gap there.
        self.assertEqual([], report.release_control_gaps(
            "7.15.0", "bitcoin-only", census("bitcoin-only") + [lut]))
        unmapped = dict(lut, skip_reason="Firmware does not report supports_x")
        self.assertEqual(1, len(report.release_control_gaps(
            "7.15.0", "bitcoin-only", census("bitcoin-only") + [unmapped])))

    def test_a_missing_or_duplicated_census_is_a_gap(self):
        cases = census("bitcoin-only")
        self.assertEqual(1, len(report.release_control_gaps(
            "7.15.0", "bitcoin-only", cases[1:])))
        self.assertEqual(1, len(report.release_control_gaps(
            "7.15.0", "bitcoin-only", cases + cases[:1])))

    def test_717_requires_monero_on_full_only(self):
        missing = {"monero-signing"}
        self.assertEqual(["monero-signing"], report.release_capability_gaps(
            "7.17.0", "full", missing))
        self.assertEqual([], report.release_capability_gaps(
            "7.17.0", "bitcoin-only", missing))

    def test_717_requires_advertised_controls(self):
        header = (report.ROOT / "lib/firmware/fsm_msg_common.h").read_text()
        full = {name.lower().replace("_", "-") for name in
                re.findall(r"Features_Capability_CAPABILITY_(\w+)", header)}
        self.assertEqual(full, report.RELEASE_CAPABILITIES["7.17.0"]["full"])
        for cap in full - report.RELEASE_CAPABILITIES["7.17.0"]["bitcoin-only"]:
            with self.subTest(cap=cap):
                case = dict(passed("T.test_x"), status="skip",
                            skip_reason=report.CAPABILITY_SKIP_PREFIX + cap)
                gaps = report.release_control_gaps("7.17.0", "full", [case])
                self.assertIn("census %s: missing" % cap, gaps)
                self.assertIn(cap, gaps)
                self.assertEqual([], report.release_capability_gaps(
                    "7.17.0", "bitcoin-only", {cap}))

    def test_flag_mapping_names_known_capabilities(self):
        self.assertLessEqual(set(report.SUPPORTS_FLAG_CAPABILITY.values()),
                             report.KNOWN_CAPABILITIES)


class RenderedReports(unittest.TestCase):
    def test_current_pdf_and_html_are_both_required(self):
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(
                report.subprocess, "run") as run:
            pdf = Path(tmp, "test-report.pdf")
            html = Path(tmp, "test-evidence.html")
            run.side_effect = lambda *a, **kw: (pdf.write_bytes(b"PDF"), html.write_bytes(b"HTML"))
            artifacts = report.render_reports(pdf, [])
            for path, kind in ((pdf, "pdf"), (html, "html")):
                digest = report.sha256_file(path)
                self.assertEqual({"path": path.name, "sha256": digest}, artifacts[kind])
                self.assertEqual(digest + "  " + path.name + "\n",
                                 Path(str(path) + ".sha256").read_text())
            run.side_effect = lambda *a, **kw: pdf.write_bytes(b"new PDF")
            with self.assertRaisesRegex(RuntimeError, html.name):
                report.render_reports(pdf, [])
            self.assertFalse(html.exists() or Path(str(html) + ".sha256").exists())
            run.side_effect = lambda *a, **kw: (pdf.write_bytes(b"PDF"), html.touch())
            with self.assertRaisesRegex(RuntimeError, html.name):
                report.render_reports(pdf, [])
            run.side_effect = None
            with self.assertRaisesRegex(RuntimeError, pdf.name):
                report.render_reports(pdf, [])


class DeviceControls(unittest.TestCase):
    VERSION = "7.17.0"

    def test_1click_requires_native_and_wire_proofs_on_the_right_product(self):
        full = report.device_controls("full", self.VERSION)
        bitcoin = report.device_controls("bitcoin-only", self.VERSION)
        native = {case for case in full if case.startswith("NearSwap.")}
        wire = report.python_cases("test_msg_near_swap")
        self.assertGreaterEqual(len(native), 3)
        self.assertGreaterEqual(len(wire), 3)
        self.assertLessEqual(native | wire, full - bitcoin)
        self.assertIn("test_msg_bitcoin_only_variant.TestBitcoinOnlyVariant."
                      "test_near_swap_has_no_capability_or_handler", bitcoin - full)

    def test_compatibility_branches_cannot_skip_717_reviews(self):
        full = report.device_controls("full", self.VERSION)
        bitcoin = report.device_controls("bitcoin-only", self.VERSION)
        safe = report.python_cases("test_msg_ethereum_erc7730_safe_batch")
        self.assertGreaterEqual(len(safe), 9)
        self.assertLessEqual(safe, full - bitcoin)
        for module, method in (
                ("test_msg_solana_lut_attestation",
                 "test_attested_accounts_are_shown_and_blind_sign_still_follows"),
                ("test_msg_solana_signtx", "test_solana_sign_x402_zero_lut_usdc_payment")):
            cases = {case for case in report.python_cases(module) if case.endswith("." + method)}
            self.assertEqual(1, len(cases))
            self.assertLessEqual(cases, full - bitcoin)
        self.assertIn("test_storage_version_gate.TestStorageVersionGateSource."
                      "test_last_shipped_never_moves_backwards", full & bitcoin)

    def test_each_near_order_control_is_required_only_for_full(self):
        native = report.ROOT / "unittests" / "firmware"
        declared = {
            f"{suite}.{method}"
            for source in ("fsm.cpp", "review_handlers.cpp")
            for suite, method in re.findall(
                r"^TEST(?:_F)?\(\s*(\w+),\s*(\w+)\s*\)",
                (native / source).read_text(), re.M)
        }
        orders = {key for key in declared if key.startswith((
            "NearSwap.", "ContactBookSigning.NearSwap", "ReviewHandlers.ZcashNear"))}
        self.assertGreaterEqual(sum(k.startswith("ContactBookSigning.") for k in orders), 24)
        self.assertIn("NearSwap.AuthenticatedCorpus", orders)
        for key in ("NearSwap.VerifyClearsAReusedOutput",
                    "ContactBookSigning.NearSwapLostSuccessClearsTheOrder",
                    "ContactBookSigning.NearSwapCheckedTransferWithOwnerHint"):
            self.assertIn(key, orders)
        self.assertIn("ReviewHandlers.ZcashNearDepositReplacesTheOutputPage", orders)
        # Its signed-TEX case refuses a payment that is not the 1Click order.
        tex = "ReviewHandlers.ZcashTexStep1PaysTheOwnOneTimeAddress"
        self.assertIn(tex, declared)
        orders.add(tex)
        orders.add("test_msg_solana_two_step.TestSolanaTwoStep."
                   "test_near_sol_order_refuses_certified_review")
        orders.update(report.python_cases("test_msg_near_swap"))
        self.assertFalse(orders & report.device_controls("bitcoin-only", self.VERSION))

        # Supply the expected controls independently of what the gate collects.
        names = sorted(orders | report.device_controls("full", self.VERSION))
        rows = [passed("tests." + key) for key in names]
        rows += [passed(report.CENSUS_TEST + cap.replace("-", "_"))
                 for cap in report.RELEASE_CAPABILITIES[self.VERSION]["full"]]
        self.assertEqual([], report.release_control_gaps(self.VERSION, "full", rows))
        for i, key in enumerate(names):
            if key in orders:
                with self.subTest(key=key):
                    gaps = report.release_control_gaps(
                        self.VERSION, "full", rows[:i] + rows[i + 1:])
                    self.assertEqual([key + ": missing"], gaps)

    def test_each_digidollar_control_is_required_only_for_full(self):
        source = (report.ROOT / "unittests" / "firmware" / "digidollar.cpp").read_text()
        native = {f"{suite}.{method}" for suite, method in re.findall(
            r"^TEST(?:_F)?\(\s*(\w+),\s*(\w+)\s*\)", source, re.M)}
        self.assertGreaterEqual(len(native), 22)
        wire = (report.python_cases("test_msg_getaddress_digidollar") |
                report.python_cases("test_msg_signtx_digidollar"))
        controls = native | wire
        full = report.device_controls("full", self.VERSION)
        self.assertLessEqual(controls, full)
        self.assertFalse(controls & report.device_controls("bitcoin-only", self.VERSION))

        # Omitting any one of them, native or Python, is a gap.
        names = sorted(full)
        rows = [passed("tests." + key) for key in names]
        rows += [passed(report.CENSUS_TEST + cap.replace("-", "_"))
                 for cap in report.RELEASE_CAPABILITIES[self.VERSION]["full"]]
        self.assertEqual([], report.release_control_gaps(self.VERSION, "full", rows))
        for i, key in enumerate(names):
            if key in controls:
                with self.subTest(key=key):
                    gaps = report.release_control_gaps(
                        self.VERSION, "full", rows[:i] + rows[i + 1:])
                    self.assertEqual([key + ": missing"], gaps)

    def test_each_product_requires_its_controls_exactly_once(self):
        for product in ("full", "bitcoin-only"):
            required = report.device_controls(product, self.VERSION)
            rows = [passed("tests." + key) for key in sorted(required)]
            self.assertEqual([], report.required_case_gaps(rows, required))
            for i, key in enumerate(sorted(required)):
                with self.subTest(product=product, key=key):
                    others = rows[:i] + rows[i + 1:]
                    self.assertTrue(report.required_case_gaps(others, required))
                    duplicate = passed(key)
                    self.assertTrue(report.required_case_gaps(rows + [duplicate], required))
                    duplicate.update(status="skip", skip_reason=report.CAPABILITY_SKIP_PREFIX +
                                     "storage-v19-kdf")
                    self.assertTrue(report.required_case_gaps(others + [duplicate], required))
                    self.assertTrue(report.required_case_gaps(rows + [duplicate], required))

    def test_pin_and_product_skips_cannot_hide_behind_a_complete_census(self):
        for product, variant, other in (
                ("full", "ton_signtx", "bitcoin_only_variant"),
                ("bitcoin-only", "bitcoin_only_variant", "ton_signtx")):
            names = report.device_controls(product, self.VERSION)
            rows = [passed("tests." + key) for key in sorted(names)]
            rows += [passed(report.CENSUS_TEST + cap.replace("-", "_")) for cap in
                     report.RELEASE_CAPABILITIES[self.VERSION][product]]
            rows += [dict(passed(key), status="skip", skip_reason="other product")
                     for key in report.python_cases("test_msg_" + other)]
            self.assertEqual([], report.release_control_gaps(self.VERSION, product, rows))
            for module in ("features_pin_failures", "setpinfailurelimit",
                           "wipecode_setup", "changepin", variant):
                with self.subTest(product=product, module=module):
                    affected = report.python_cases("test_msg_" + module)
                    self.assertLessEqual(affected, names)
                    altered = [dict(row, status="skip", skip_reason="synthetic skip")
                               if row["classname"].startswith("tests.test_msg_" + module + ".")
                               else row for row in rows]
                    gaps = report.release_control_gaps(self.VERSION, product, altered)
                    self.assertEqual(affected, {gap.split(":")[0] for gap in gaps})

    @unittest.mock.patch.dict(os.environ, {"FW_VERSION": VERSION})
    def test_direct_validators_require_the_right_storage_migration(self):
        full = report.device_controls("full", self.VERSION)
        btc = report.device_controls("bitcoin-only", self.VERSION)
        self.assertIn("Storage.BitcoinOnlyBandRefused", full - btc)
        self.assertIn("U2FWait.TypedDataSignsTheSameAfterU2FIsAnsweredBusy", full - btc)
        self.assertIn("U2FWait.SolanaRefreshKeepsTheDisplayUntilFinish", full - btc)
        self.assertIn("Storage.BitcoinOnlyBandMigrates", btc - full)
        self.assertEqual(12, sum(k.startswith("AutoLockProgress.") for k in full - btc))
        rows = [passed(key) for key in full | report.BASE_REQUIRED_CASES |
                report.HIVE_REQUIRED_CASES | report.EVM_REQUIRED_CASES |
                report.RIPPLE_REQUIRED_CASES | report.OSMOSIS_REQUIRED_CASES]
        report.validate_cases(rows)
        with self.assertRaisesRegex(RuntimeError, "BitcoinOnlyBandRefused"):
            report.validate_cases([r for r in rows if r["name"] != "BitcoinOnlyBandRefused"])
        rows = [passed(key) for key in btc | report.BITCOIN_ONLY_REQUIRED_CASES]
        self.assertEqual([], report.bitcoin_only_control_gaps(rows))
        gaps = report.bitcoin_only_control_gaps(
            [r for r in rows if r["name"] != "BitcoinOnlyBandMigrates"])
        self.assertEqual(["Storage.BitcoinOnlyBandMigrates: missing"], gaps)

    def test_nonexecuted_native_controls_remain_visible(self):
        for attr in ({"disabled": "true"}, {"status": "notrun"}, {"result": "suppressed"}):
            rows = []
            for key in ("PinFailureLimit.RemovalDisclosesBothEraseSettingsAndNeedsApprovalAndPin",
                        "Storage.WritesV21AndRefusesBurnedVersions",
                        "U2FWait.CancelledResetPreservesPasskeysAndAnswersBothHosts",
                        "AutoLockProgress.HostDrivenLayoutChangesDoNotRenewTheDeadline"):
                case = passed(key)
                case["status"] = report.case_status(ET.Element("testcase", attr))
                rows.append(case)
                for product in ("full", "bitcoin-only"):
                    self.assertIn(key, report.device_controls(product, self.VERSION))
            summary = report.junit_summary(rows + [passed("Other.OK")])
            self.assertEqual(rows, summary["skips"])
            self.assertEqual({"total": 5, "pass": 1, "skip": 4, "fail": 0, "error": 0},
                             summary["counts"])


@unittest.mock.patch.dict(os.environ, {"FW_VERSION": "7.15.0"})
class BitcoinOnlyControls(unittest.TestCase):
    """Bitcoin-only must pass the base controls that exist in that product."""

    def test_derivation_drops_only_named_base_cases(self):
        self.assertLessEqual(set(report.BITCOIN_ONLY_EXCLUDED_BASE_CASES),
                             report.BASE_REQUIRED_CASES)
        self.assertEqual(report.BASE_REQUIRED_CASES,
                         report.BITCOIN_ONLY_REQUIRED_CASES |
                         set(report.BITCOIN_ONLY_EXCLUDED_BASE_CASES))
        self.assertIn("DiceCeremonyPrivacy.AbortClearsCanvasBeforeDiagnosticsResume",
                      report.BITCOIN_ONLY_REQUIRED_CASES)

    def test_each_required_case_skipped_missing_or_failed_is_a_gap(self):
        cases = [passed("tests." + n)
                 for n in sorted(report.BITCOIN_ONLY_REQUIRED_CASES)]
        self.assertEqual([], report.bitcoin_only_control_gaps(cases))
        for index in range(len(cases)):
            for status in ("skip", "fail", "remove"):
                altered = [dict(case) for case in cases]
                if status == "remove":
                    del altered[index]
                else:
                    altered[index]["status"] = status
                with self.subTest(case=index, status=status):
                    self.assertTrue(report.bitcoin_only_control_gaps(altered))

    def test_bitcoin_only_merge_keeps_the_full_merged_junit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            full, btc = root / "full.xml", root / "btc.xml"
            for path in (full, btc):
                suite = ET.Element("testsuite")
                ET.SubElement(suite, "testcase",
                              {"classname": path.stem, "name": "t"})
                ET.ElementTree(suite).write(path)
            with unittest.mock.patch.multiple(
                    report, ROOT=root, MERGED_JUNIT=root / "merged.xml",
                    BTC_MERGED_JUNIT=root / "merged-btc.xml"):
                report.merge_junit([full])
                report.merge_junit([btc], report.BTC_MERGED_JUNIT)
            self.assertIn('classname="full"',
                          (root / "merged.xml").read_text())
            self.assertIn('classname="btc"',
                          (root / "merged-btc.xml").read_text())


class JunitInputs(unittest.TestCase):
    def test_require_separate_passing_dylib_cases(self):
        expected = set(report.DYLIB_REQUIRED)
        self.assertGreaterEqual(len(expected), 6)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dylib-junit.xml"
            def fixture():
                suite = ET.Element("testsuite", errors="0", failures="0", skipped="0",
                                   tests=str(len(expected)))
                for name in sorted(expected):
                    cls, method = name.rsplit(".", 1)
                    prefix = ("ffi.scripts.emulator.dylib." if cls.startswith("test_dylib_confirm_flow.")
                              else "ffi.deps.python-keepkey.tests.")
                    ET.SubElement(suite, "testcase", classname=prefix + cls, name=method)
                return suite
            def check(suite):
                ET.ElementTree(suite).write(path)
                with unittest.mock.patch.object(report, "python_cases", return_value=frozenset()):
                    return report.require_dylib(path)
            self.assertEqual(check(fixture()), path)
            for fault in ("nested", "missing", "disabled", "skipped", "failure", "duplicate", "count", "udp"):
                suite = fixture()
                if fault == "nested":
                    ET.SubElement(suite, "testsuite").append(suite[0])
                    suite.remove(suite[0])
                elif fault == "missing":
                    del suite[0]
                    suite.set("tests", str(len(suite)))
                elif fault == "disabled":
                    suite[0].set("status", "notrun")
                elif fault == "duplicate":
                    suite[0].attrib.update(suite[1].attrib)
                elif fault == "count":
                    suite.set("tests", "0")
                elif fault == "udp":
                    suite[0].set("classname", suite[0].get("classname")[4:])
                else:
                    ET.SubElement(suite[0], fault)
                with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                    check(suite)

    def test_a_case_outside_the_serialized_suites_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "junit.xml"
            path.write_text(
                '<testsuites><testsuite><testcase name="direct"/></testsuite>'
                '<testsuites><testsuite><testcase name="wrapped"/></testsuite>'
                '</testsuites></testsuites>')
            with self.assertRaisesRegex(RuntimeError, "outside a top-level suite"):
                report.merge_junit([path], root / "merged.xml", input_root=root)

    def test_only_a_gtest_disabled_prefix_marks_a_case_disabled(self):
        for attrs, status in (
                ({"classname": "tests.test_x.TestX", "name": "test_ok[DISABLED_FOO]"}, "pass"),
                ({"classname": "tests.test_DISABLED_x", "name": "test_ok"}, "pass"),
                ({"classname": "Suite", "name": "DISABLED_Case"}, "skip"),
                ({"classname": "DISABLED_Suite", "name": "Case"}, "skip"),
                ({"classname": "Values/DISABLED_Suite", "name": "Case/0"}, "skip")):
            with self.subTest(**attrs):
                self.assertEqual(status, report.case_status(ET.Element("testcase", attrs)))

    def test_each_native_suite_needs_a_pass_and_no_failure_or_error(self):
        for variant, names in (
                ("full", ("firmware", "board", "crypto", "zcash-display",
                          "pallas-ct", "zcash-crypto")),
                ("bitcoin-only", ("firmware", "board", "crypto"))):
            with tempfile.TemporaryDirectory() as directory:
                product = Path("test-reports") / variant
                native = Path(directory) / product / "firmware-unit"
                native.mkdir(parents=True)
                good = '<testsuite><testcase classname="%s" name="ok"/>%s</testsuite>'
                for name in names:
                    (native / (name + ".xml")).write_text(good % (name, ""))
                self.assertEqual(len(names), len(report.require_native_junit(
                    directory, product, variant)))
                for name in names:
                    for kind, body in (
                            ("all skipped", '<testsuite><testcase classname="%s" name="s">'
                                            '<skipped/></testcase></testsuite>' % name),
                            ("failure", good % (name, '<testcase classname="%s" name="f">'
                                                      '<failure/></testcase>' % name)),
                            ("error", good % (name, '<testcase classname="%s" name="e">'
                                                    '<error/></testcase>' % name))):
                        with self.subTest(variant=variant, suite=name, kind=kind):
                            (native / (name + ".xml")).write_text(body)
                            with self.assertRaisesRegex(SystemExit, "invalid native JUnit results: " + name):
                                report.require_native_junit(directory, product, variant)
                            (native / (name + ".xml")).write_text(good % (name, ""))


class ContractEvidence(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.paths = []
        for variant, directory in report.CONTRACT_JUNIT_DIRS.items():
            self.paths.extend(write_contracts(self.root / directory, variant))

    def test_complete_variant_contracts_pass(self):
        source = Path(__file__).with_name("emulator") / "test_stack10_regressions.py"
        self.assertCountEqual([case.split(".")[-1] for case in report._STACK10_EVM],
                              re.findall(r"^    def (test_\w+)\(", source.read_text(), re.M))
        evidence = report.validate_contract_junit(self.root)
        self.assertTrue({"junit-safe-incident.xml", "junit-native-contacts.xml",
                         "junit-isolated-reviews.xml", "junit-solana-compact.xml",
                         "junit-jupiter-rfq.xml", "junit-block06-settlement.xml"}
                        <= {Path(i["path"]).name for i in evidence})
        self.assertEqual(len(self.paths), len(evidence))
        self.assertEqual({"full", "bitcoin-only"},
                         {item["variant"] for item in evidence})

    def test_all_three_isolated_review_suites_require_actual_passes(self):
        cases = report.isolated_review_cases()
        for module, expected in (("solana_schema_v4", 21),
                                 ("ethereum_erc7730_safe_nested", 18),
                                 ("ethereum_erc7730_bridges", 17)):
            self.assertEqual(expected, sum(key.startswith("test_msg_" + module + ".")
                                           for key in cases))
        self.assertEqual(56, len(cases))
        filename = "junit-isolated-reviews.xml"
        self.assertNotIn(filename, dict(report.contracts("bitcoin-only")))
        path = self.root / report.CONTRACT_JUNIT_DIRS["full"] / filename
        tree = ET.parse(path)
        for case in tree.getroot():
            with self.subTest(method=case.get("name")):
                case.set("status", "notrun")
                tree.write(path)
                with self.assertRaisesRegex(RuntimeError, filename):
                    report.validate_contract_junit(self.root)
                del case.attrib["status"]

    def test_compact_swap_requires_every_full_case_without_skip_waivers(self):
        self.assert_swap_contract("junit-solana-compact.xml",
                                  "test_compact.TestCompactSwap", 40)

    def test_jupiter_rfq_requires_every_full_case_without_skip_waivers(self):
        self.assert_swap_contract("junit-jupiter-rfq.xml",
                                  "test_jupiter_rfq.TestJupiterRfq", 116)

    def assert_swap_contract(self, filename, test_class, count):
        self.assertNotIn(filename, dict(report.contracts("bitcoin-only")))
        required = dict(report.contracts("full"))[filename]["full"]
        self.assertEqual(count, len(required))
        self.assertEqual({"pass"}, set(required.values()))
        self.assertTrue(all(name.startswith(test_class + ".test_")
                            for name in required))
        path = self.root / report.CONTRACT_JUNIT_DIRS["full"] / filename
        declared = {"solana-two-step-signing", "solana-certified-review"}
        original = path.read_bytes()
        for case in ET.fromstring(original):
            with self.subTest(method=case.get("name")):
                suite = ET.fromstring(original)
                target = suite.find("testcase[@name='%s']" % case.get("name"))
                ET.SubElement(target, "skipped", {
                    "message": report.CAPABILITY_SKIP_PREFIX + "solana-two-step-signing"})
                ET.ElementTree(suite).write(path)
                with self.assertRaisesRegex(RuntimeError, filename):
                    report.validate_contract_junit(self.root, declared)
        suite = ET.fromstring(original)
        suite[0].set("name", "test_unrelated")
        ET.ElementTree(suite).write(path)
        with self.assertRaisesRegex(RuntimeError, filename):
            report.validate_contract_junit(self.root)

    def test_each_product_is_judged_by_its_own_missing_capabilities(self):
        path = (self.root / report.CONTRACT_JUNIT_DIRS["bitcoin-only"] /
                "junit-stack06-contracts.xml")
        tree = ET.parse(path)
        case = next(c for c in tree.getroot() if "%s.%s" % (
            c.get("classname"), c.get("name")) in report._SESSION_BOTH)
        ET.SubElement(case, "skipped", {
            "message": report.CAPABILITY_SKIP_PREFIX + "session-trust-lifetime"})
        tree.write(path)
        report.validate_contract_junit(self.root, set(), {"session-trust-lifetime"})
        with self.assertRaisesRegex(
                RuntimeError, "bitcoin-only junit-stack06-contracts.xml contract cases wrong"):
            report.validate_contract_junit(self.root, {"session-trust-lifetime"}, set())

    def test_each_missing_contract_file_is_refused(self):
        for path in self.paths:
            with self.subTest(path=path):
                original = path.read_bytes()
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, "JUnit missing"):
                    report.validate_contract_junit(self.root)
                path.write_bytes(original)

    def test_removed_failed_or_wrong_variant_case_is_refused(self):
        for path in self.paths:
            original = path.read_bytes()
            for mutation in ("remove", "failure", "invert", "duplicate"):
                with self.subTest(path=path, mutation=mutation):
                    tree = ET.parse(path)
                    suite = tree.getroot()
                    case = suite[0]
                    if mutation == "remove":
                        suite.remove(case)
                    elif mutation == "failure":
                        ET.SubElement(case, "failure")
                    elif mutation == "duplicate":
                        suite.append(ET.fromstring(ET.tostring(case)))
                    elif case.find("skipped") is None:
                        ET.SubElement(case, "skipped")
                    else:
                        case.remove(case.find("skipped"))
                    tree.write(path)
                    with self.assertRaises(RuntimeError):
                        report.validate_contract_junit(self.root)
                    path.write_bytes(original)

    def test_a_pass_case_may_skip_only_for_its_own_declared_capability(self):
        path = self.root / report.CONTRACT_JUNIT_DIRS["full"] / "junit-stack12.xml"
        original = path.read_bytes()
        for reason, declared, ok in (
                ("hive-release-review", {"hive-release-review"}, True),
                ("hive-release-review", set(), False),
                ("ripple-memo-policy", {"ripple-memo-policy"}, False),
                ("storage-v19-kdf", {"storage-v19-kdf", "hive-release-review"},
                 False),
                # A bitcoin-only product reason is never full-product evidence.
                ("@Hive signing is unavailable in bitcoin-only firmware",
                 {"hive-release-review"}, False)):
            with self.subTest(reason=reason, declared=declared):
                tree = ET.parse(path)
                ET.SubElement(tree.getroot()[0], "skipped", {
                    "message": reason[1:] if reason.startswith("@") else
                    report.CAPABILITY_SKIP_PREFIX + reason})
                tree.write(path)
                if ok:
                    report.validate_contract_junit(self.root, declared)
                else:
                    with self.assertRaisesRegex(RuntimeError, "contract cases wrong"):
                        report.validate_contract_junit(self.root, declared)
                path.write_bytes(original)

    def test_cases_without_a_capability_can_never_be_waived(self):
        path = (self.root / report.CONTRACT_JUNIT_DIRS["full"] /
                "junit-stack09-integration.xml")
        tree = ET.parse(path)
        ET.SubElement(tree.getroot()[0], "skipped", {
            "message": report.CAPABILITY_SKIP_PREFIX + "erc7730-runtime-review"})
        tree.write(path)
        with self.assertRaisesRegex(RuntimeError, "contract cases wrong"):
            report.validate_contract_junit(self.root, {"erc7730-runtime-review"})

    def test_metadata_absence_is_waived_only_while_declared(self):
        path = (self.root / report.CONTRACT_JUNIT_DIRS["full"] /
                "junit-stack06-contracts.xml")
        tree = ET.parse(path)
        additive = next(case for case in tree.getroot()
                        if "clearsign_additive" in case.get("classname"))
        ET.SubElement(additive, "skipped", {
            "message": "EthereumTxMetadata not supported by this firmware build"})
        tree.write(path)
        report.validate_contract_junit(self.root, {"evm-tx-metadata"})
        with self.assertRaisesRegex(RuntimeError, "contract cases wrong"):
            report.validate_contract_junit(self.root, {"erc7730-runtime-review"})

    def test_every_expected_skip_requires_its_product_reason(self):
        for path in self.paths:
            original = path.read_bytes()
            for index, case in enumerate(ET.parse(path).getroot()):
                if case.find("skipped") is None:
                    continue
                for reason in ("", "unrelated infrastructure failure"):
                    with self.subTest(path=path, case=index, reason=reason):
                        tree = ET.parse(path)
                        tree.getroot()[index].find("skipped").set("message", reason)
                        tree.write(path)
                        with self.assertRaisesRegex(RuntimeError, "contract cases wrong"):
                            report.validate_contract_junit(self.root)
                        path.write_bytes(original)


class NativeContractEvidence(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.paths = {}
        for variant, relative in report.NATIVE_CONTRACT_JUNIT.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            suite = ET.Element("testsuite")
            for name in sorted(report.BLOCK13_NATIVE_CASES[variant]):
                classname, method = name.rsplit(".", 1)
                ET.SubElement(suite, "testcase", {
                    "classname": classname, "name": method, "status": "run"})
            # These survive every corruption: nonempty XML or unrelated green
            # native checks cannot substitute for an owned security contract.
            ET.SubElement(suite, "testcase", {
                "classname": "Unrelated", "name": "StillPasses", "status": "run"})
            ET.ElementTree(suite).write(path)
            self.paths[variant] = path

    def test_complete_product_contracts_pass_and_bind_both_files(self):
        self.assertEqual(61, len(report.BLOCK13_NATIVE_CASES["full"]))
        self.assertEqual(19, len(report.BLOCK13_NATIVE_CASES["bitcoin-only"]))
        evidence = report.validate_native_contract_junit(self.root)
        self.assertEqual({"full", "bitcoin-only"},
                         {item["variant"] for item in evidence})
        for item in evidence:
            path = self.paths[item["variant"]]
            self.assertEqual(str(path.relative_to(self.root)), item["path"])
            self.assertEqual(report.sha256_file(path), item["sha256"])

    def test_a_staged_block_may_omit_only_its_own_native_controls(self):
        path = self.paths["full"]
        original = path.read_bytes()
        osmosis = "Block13OsmosisWire.SendAcceptsCanonicalUint64BoundaryAndZero"
        for mutation, declared, ok in (
                ("remove", {"osmosis-wire-guards"}, True),
                ("remove", set(), False),
                ("remove", {"tendermint-progress"}, False),
                ("failure", {"osmosis-wire-guards"}, False)):
            with self.subTest(mutation=mutation, declared=declared):
                tree = ET.parse(path)
                case = next(c for c in tree.getroot() if "%s.%s" % (
                    c.get("classname"), c.get("name")) == osmosis)
                if mutation == "remove":
                    tree.getroot().remove(case)
                else:
                    ET.SubElement(case, "failure")
                tree.write(path)
                if ok:
                    report.validate_native_contract_junit(self.root, declared)
                else:
                    with self.assertRaises(RuntimeError):
                        report.validate_native_contract_junit(self.root, declared)
                path.write_bytes(original)

    def test_each_missing_native_product_file_is_refused(self):
        for variant, path in self.paths.items():
            original = path.read_bytes()
            with self.subTest(variant=variant):
                path.unlink()
                with self.assertRaisesRegex(RuntimeError, "JUnit missing"):
                    report.validate_native_contract_junit(self.root)
                path.write_bytes(original)

    def test_each_owned_case_must_run_once_and_pass(self):
        for variant, path in self.paths.items():
            original = path.read_bytes()
            owned_count = len(report.BLOCK13_NATIVE_CASES[variant])
            for index in range(owned_count):
                for mutation in ("remove", "skip", "failure", "error",
                                 "duplicate", "notrun", "missing-status"):
                    with self.subTest(variant=variant, case=index,
                                      mutation=mutation):
                        tree = ET.parse(path)
                        suite = tree.getroot()
                        case = suite[index]
                        if mutation == "remove":
                            suite.remove(case)
                        elif mutation == "skip":
                            ET.SubElement(case, "skipped")
                        elif mutation in ("failure", "error"):
                            ET.SubElement(case, mutation)
                        elif mutation == "duplicate":
                            suite.append(ET.fromstring(ET.tostring(case)))
                        elif mutation == "notrun":
                            case.set("status", "notrun")
                        else:
                            case.attrib.pop("status")
                        tree.write(path)
                        self.assertTrue(any(
                            c.get("classname") == "Unrelated"
                            for c in suite))
                        with self.assertRaises(RuntimeError):
                            report.validate_native_contract_junit(self.root)
                        path.write_bytes(original)

    def test_wrong_product_evidence_is_refused(self):
        full = self.paths["full"]
        btc = self.paths["bitcoin-only"]
        full_bytes, btc_bytes = full.read_bytes(), btc.read_bytes()
        full.write_bytes(btc_bytes)
        with self.assertRaisesRegex(RuntimeError, "native contract cases"):
            report.validate_native_contract_junit(self.root)
        full.write_bytes(full_bytes)
        btc.write_bytes(full_bytes)
        with self.assertRaisesRegex(RuntimeError, "full-only cases"):
            report.validate_native_contract_junit(self.root)

    def test_coincident_suffix_cannot_replace_native_identity(self):
        path = self.paths["full"]
        tree = ET.parse(path)
        case = tree.getroot()[0]
        case.set("classname", "Lookalike." + case.get("classname"))
        tree.write(path)
        with self.assertRaisesRegex(RuntimeError, "native contract cases"):
            report.validate_native_contract_junit(self.root)


def skipped(capability):
    return {"status": "skip",
            "skip_reason": report.CAPABILITY_SKIP_PREFIX + capability}


class CapabilitySkips(unittest.TestCase):
    """What a build lacks comes only from the firmware's own capability skips."""

    def test_missing_comes_only_from_capability_skips(self):
        cases = [skipped("evm-max-amount-review"),
                 {"status": "pass", "skip_reason": ""},
                 {"status": "skip", "skip_reason":
                  "Firmware version 7.16.0 or higher is required to run this test"}]
        self.assertEqual({"evm-max-amount-review"},
                         report.release_missing_capabilities(cases))

    def test_environment_cannot_declare_a_capability_missing(self):
        with unittest.mock.patch.dict(
                os.environ,
                {"KK_RELEASE_MISSING_CAPABILITIES": "evm-max-amount-review"}):
            self.assertEqual(set(), report.release_missing_capabilities([]))

    def test_unknown_capability_skip_cannot_shrink_the_gate(self):
        for cases in ([skipped("osmosis-wire-guards extra")],
                      [skipped("")],
                      [skipped("not-a-capability")]):
            with self.assertRaises(RuntimeError):
                report.release_missing_capabilities(cases)

    def test_every_gated_capability_is_known(self):
        named = (set(report.CONTRACT_CAPABILITY.values()) |
                 set(report.NATIVE_CAPABILITY.values()) |
                 {"hive-release-review", "evm-max-amount-review",
                  "ripple-memo-policy", "osmosis-wire-guards"})
        self.assertLessEqual(named, report.KNOWN_CAPABILITIES)

    def test_every_protocol_census_capability_is_known(self):
        protocol = (report.ROOT / "deps/device-protocol/messages.proto").read_text()
        values = re.findall(r"\bCAPABILITY_([A-Z0-9_]+)\s*=\s*(\d+)\s*;", protocol)
        self.assertTrue(values, "the pinned protocol must define capabilities")
        named = {name.lower().replace("_", "-") for name, value in values
                 if int(value) != 0}
        self.assertLessEqual(named, report.KNOWN_CAPABILITIES)


class NativeContractNames(unittest.TestCase):
    def test_progress_controls_cover_every_native_case(self):
        source = (report.ROOT / "unittests/firmware/block13_progress.cpp").read_text()
        declared = {f"{suite}.{method}" for suite, method in re.findall(
            r"^TEST_F\(\s*(Block13\w+),\s*(\w+)\s*\)", source, re.M)}
        for method in re.findall(r"^TEST_P\(\s*Block13CoinProgress,\s*(\w+)\s*\)", source, re.M):
            for chain in ("Cosmos", "Osmosis", "Thorchain", "Mayachain", "TendermintDirectHandler"):
                declared.add(f"Chains/Block13CoinProgress.{method}/{chain}")
        required = {name for name in report.BLOCK13_NATIVE_CASES["full"]
                    if name.startswith(("Block13ResetProgress.", "Block13OsmosisWire.",
                                        "Chains/Block13CoinProgress."))}
        self.assertEqual(declared, required)


@unittest.mock.patch.dict(os.environ, {"FW_VERSION": "7.15.0"})
class RequiredCaseMatching(unittest.TestCase):
    REQUIRED = "Ethereum.StructuredEip712IsDisabledForPointRelease"

    def gate(self, passed_name):
        # Only the base set is required when every staged capability is
        # waived, so this exercises the name match alone.
        cases = [{"classname": passed_name.rsplit(".", 1)[0],
                  "name": passed_name.rsplit(".", 1)[1],
                  "status": "pass", "skip_reason": ""}]
        cases += [{"classname": "c", "name": "n", "status": "pass",
                   "skip_reason": ""}]
        original = report.BASE_REQUIRED_CASES
        original_hive = report.HIVE_REQUIRED_CASES
        report.HIVE_REQUIRED_CASES = set()
        report.BASE_REQUIRED_CASES = {self.REQUIRED}
        try:
            with unittest.mock.patch.object(
                    report, "release_missing_capabilities",
                    return_value={"evm-max-amount-review",
                                  "osmosis-wire-guards",
                                  "ripple-memo-policy"}):
                report.validate_cases(cases)
        finally:
            report.BASE_REQUIRED_CASES = original
            report.HIVE_REQUIRED_CASES = original_hive

    def test_exact_and_module_prefixed_names_satisfy(self):
        self.gate(self.REQUIRED)
        self.gate("tests." + self.REQUIRED)

    def test_suffix_coincidence_does_not_satisfy(self):
        with self.assertRaises(RuntimeError):
            self.gate("X" + self.REQUIRED)


@unittest.mock.patch.dict(os.environ, {"FW_VERSION": "7.15.0"})
class HiveNativeEvidence(unittest.TestCase):
    def test_every_owned_native_identity_is_required(self):
        names = (report.BASE_REQUIRED_CASES | report.HIVE_REQUIRED_CASES |
                 report.RIPPLE_REQUIRED_CASES)
        cases = [{"classname": n.rsplit(".", 1)[0],
                  "name": n.rsplit(".", 1)[1], "status": "pass", "skip_reason": ""}
                 for n in sorted(names)]
        with unittest.mock.patch.object(
                report, "release_missing_capabilities",
                return_value={"evm-max-amount-review", "osmosis-wire-guards"}):
            report.validate_cases(cases)
            for name in report.HIVE_REQUIRED_CASES:
                for status in ("skip", "fail"):
                    altered = [dict(case) for case in cases]
                    for case in altered:
                        if case["classname"] + "." + case["name"] == name:
                            case["status"] = status
                    with self.subTest(name=name, status=status):
                        with self.assertRaises(RuntimeError):
                            report.validate_cases(altered)

    def test_a_duplicated_native_identity_cannot_hide_behind_a_pass(self):
        names = (report.BASE_REQUIRED_CASES | report.HIVE_REQUIRED_CASES |
                 report.RIPPLE_REQUIRED_CASES)
        cases = [{"classname": n.rsplit(".", 1)[0],
                  "name": n.rsplit(".", 1)[1], "status": "pass", "skip_reason": ""}
                 for n in sorted(names)]
        with unittest.mock.patch.object(
                report, "release_missing_capabilities",
                return_value={"evm-max-amount-review", "osmosis-wire-guards"}):
            report.validate_cases(cases)
            for name in sorted(report.HIVE_REQUIRED_CASES):
                for extra_status in ("pass", "skip"):
                    duplicate = dict(next(
                        case for case in cases
                        if case["classname"] + "." + case["name"] == name))
                    duplicate["status"] = extra_status
                    with self.subTest(name=name, extra=extra_status):
                        with self.assertRaises(RuntimeError):
                            report.validate_cases(cases + [duplicate])


if __name__ == "__main__":
    unittest.main()
