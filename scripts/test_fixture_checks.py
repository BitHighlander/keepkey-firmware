from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from xml.etree.ElementTree import Element

from scripts.emulator import test_contacts_clearsign as contacts
from scripts.emulator import test_safe_clearsign as safe


class FixtureChecks(unittest.TestCase):
    def test_safe_evidence(self):
        cls = "tests.test_msg_ethereum_erc7730_safe.TestBaseSafeIncident"
        names = sorted(safe.INCIDENT_TESTS) + [str(i) for i in range(11)]
        cases = [Element("testcase", classname=cls, name=n) for n in names]
        safe.check_cases(cases)
        other = "tests.test_msg_ethereum_erc7730_safe_batch.TestBatch"
        unrelated = [Element("testcase", classname=other, name=str(i)) for i in range(15)]
        for reason, invalid in (
                ("too few", cases[:-1]), ("duplicates", [cases[0]] * 15),
                ("extra duplicate", cases + cases[:1]), ("unrelated", unrelated),
                ("mixed", cases[:-1] + unrelated[:1]),
                ("missing class", cases + [Element("testcase", name="extra")]),
                ("missing name", cases + [Element("testcase", classname=cls)])):
            with self.subTest(reason=reason), self.assertRaises(RuntimeError):
                safe.check_cases(invalid)
        for tag in ("skipped", "failure", "error"):
            extra = Element("testcase", classname=cls, name="extra")
            extra.append(Element(tag))
            with self.subTest(tag=tag), self.assertRaises(RuntimeError):
                safe.check_cases(cases + [extra])

    def test_release_scripts(self):
        for script in ("release-date.sh", "token-def.sh"):
            with self.subTest(script=script):
                subprocess.run(["sh", "scripts/tests/" + script],
                               cwd=Path(__file__).resolve().parents[1], check=True)

    def test_missing_release_timestamp(self):
        script = Path(__file__).resolve().parent / "tests/release-date.sh"
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text("name: CI\n")
            result = subprocess.run(["sh", script], cwd=tmp, capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("Missing release timestamp command", result.stderr)

    def test_contact_timeouts(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "contacts.xml"
            report.write_text('<testsuite><testcase classname="a.Test" name="one"/></testsuite>')
            argv = ["contacts", "--emulator", "unused", "--python-keepkey", tmp,
                    "--junit", str(report), "--tests", "a.py", "--minimum-cases", "1"]
            for options, case, overall in [([], 300, 1800), (["--case-timeout", "45"], 45, 1800),
                                           (["--timeout", "900"], 300, 900)]:
                with self.subTest(options=options), patch("sys.argv", argv + options), \
                        patch.object(contacts, "owned_emulator"), patch("subprocess.run") as run:
                    contacts.main()
                    run.assert_called_once()
                    self.assertIn(f"--timeout={case}", run.call_args.args[0])
                    self.assertEqual(overall, run.call_args.kwargs["timeout"])

    def test_contact_evidence(self):
        cases = [Element("testcase", classname="a.Test", name=str(i)) for i in range(27)]
        with self.assertRaises(RuntimeError):
            contacts.check_cases(cases, ["a.py", "b.py"], 27, False)
        cases[-1].set("classname", "b.Test")
        contacts.check_cases(cases, ["a.py", "b.py"], 27, False)
        with self.assertRaises(RuntimeError):
            contacts.check_cases(cases + cases, ["a.py", "b.py"], 27, False)

    def test_occupied_socket_stops_before_launch(self):
        import socket
        from unittest.mock import patch
        from scripts.emulator.owned_emulator import owned_emulator
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(("127.0.0.1", 0))
            for offset in (0, 1):
                with patch("subprocess.Popen") as launch, self.assertRaises(OSError):
                    with owned_emulator("unused", ".", {}, None, busy.getsockname()[1] - offset):
                        self.fail("suite started on a busy socket")
                launch.assert_not_called()

    def test_unrelated_pong_cannot_authorize_a_suite(self):
        import tempfile
        from unittest.mock import patch, MagicMock
        from scripts.emulator.owned_emulator import owned_emulator
        child = MagicMock()
        child.poll.return_value = None
        with tempfile.NamedTemporaryFile() as log, patch("subprocess.Popen", return_value=child), \
                patch("socket.socket") as sock, patch("time.monotonic", side_effect=[0, 1, 7]):
            probe = sock.return_value.__enter__.return_value
            probe.recv.return_value = b"PONGPONG"
            with self.assertRaisesRegex(RuntimeError, "both sockets"):
                with owned_emulator("unused", ".", {}, log, 20000):
                    self.fail("suite started without child evidence")
            probe.send.assert_not_called()
            child.terminate.assert_called_once()
            child.wait.assert_called_once()

    def test_bad_tron_id(self):
        from scripts import tron_vectors
        bad = {"name": "bad", "raw_data_hex": "00", "txID": "wrong"}
        with patch("json.load", return_value={"vectors": [bad]}), self.assertRaises(ValueError):
            tron_vectors.header()
