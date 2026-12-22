"""Offline checks of capture-dice-flow.py against a scripted client.

No emulator is opened. The script runs under python -O, which drops every
assert, so only its explicit checks can stop a wrong flow.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "capture-dice-flow.py"

# Replaces keepkeylib with a client that answers from a script. The case is
# JSON: the reply to each call ("dice", "other", "word", "entropy", "success",
# "failure", or "bare" for a ButtonRequest without its code), whether a public
# screen has a layout and whether a private one wrongly has one.
DRIVER = r'''
import json, runpy, sys, time, types as module

time.sleep = lambda seconds: None  # the scripted client answers at once
case = json.loads(sys.argv[1])
replies = iter(case["replies"])


class Message:
    def __init__(self, **fields):
        self.__dict__.update(fields)

    def __repr__(self):
        return type(self).__name__

    def HasField(self, name):
        return name in self.__dict__


proto = module.ModuleType("keepkeylib.messages_pb2")
for name in ("ButtonRequest", "EntropyRequest", "Success", "Failure",
             "ResetDevice", "ButtonAck", "EntropyAck"):
    setattr(proto, name, type(name, (Message,), {}))
proto.ButtonRequest.code = 2  # protobuf's default: ButtonRequest_Other
kinds = module.ModuleType("keepkeylib.types_pb2")
kinds.ButtonRequest_DiceRoll, kinds.ButtonRequest_Other = 1, 2
kinds.ButtonRequest_ConfirmWord = 3


def reply(*_):
    kind = next(replies)
    codes = dict(dice=1, other=2, word=3)
    if kind in codes:
        return proto.ButtonRequest(code=codes[kind])
    if kind == "bare":
        return proto.ButtonRequest()
    if kind == "entropy":
        return proto.EntropyRequest()
    if kind == "failure":
        return proto.Failure(message="Reset aborted")
    return proto.Success(message="Device reset")


class Debug:
    private = False

    def read_layout(self):
        if self.private:
            return bytes(2048) if case["private_layout"] else b""
        return bytes(2048) if case["public_layout"] else b""

    def press_yes(self):
        pass

    def press_input(self, _):
        Debug.private = True


class Client:
    def __init__(self, transport):
        self.features = Message(supports_dice_modes=True)
        self.transport = Message(write=lambda _: None, read_blocking=reply)
        self.debug = Debug()

    def set_debuglink(self, _):
        pass

    def wipe_device(self):
        pass

    def call_raw(self, msg):
        if type(msg).__name__ == "ResetDevice":
            Debug.private = True
        result = reply()
        if isinstance(result, proto.Success):
            Debug.private = False
        return result


client = module.ModuleType("keepkeylib.client")
client.KeepKeyDebuglinkClient = Client
client._write_png = lambda path, w, h, rows: b"png"
udp = module.ModuleType("keepkeylib.transport_udp")
udp.UDPTransport = lambda address: address
package = module.ModuleType("keepkeylib")
package.messages_pb2, package.types_pb2 = proto, kinds
sys.modules.update({"keepkeylib": package, "keepkeylib.client": client,
                    "keepkeylib.transport_udp": udp,
                    "keepkeylib.messages_pb2": proto,
                    "keepkeylib.types_pb2": kinds})
sys.argv = [sys.argv[2], sys.argv[3]]
runpy.run_path(sys.argv[0], run_name="__main__")
'''

# Consent, roll entry, two digest pages, entropy, explainer, six pages of
# backup words.
GOOD = ["dice", "dice", "dice", "dice", "entropy", "other"] + ["word"] * 6 + [
    "success"]


def run(replies, public_layout=True, private_layout=False):
    with tempfile.TemporaryDirectory() as out:
        case = json.dumps(dict(replies=replies, public_layout=public_layout,
                               private_layout=private_layout))
        result = subprocess.run(
            [sys.executable, "-O", "-c", DRIVER, case, str(SCRIPT), out],
            capture_output=True, text=True, timeout=60)
        return result, sorted(p.name for p in Path(out).iterdir())


class CaptureDiceFlow(unittest.TestCase):
    def test_expected_flow_captures_only_public_screens(self):
        result, shots = run(GOOD)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("flow complete: Device reset", result.stdout)
        self.assertEqual(["00-before-reset.png", "06-setup-complete.png"], shots)

    def test_unexpected_replies_stop_even_when_optimized(self):
        for at, wrong in ((2, "other"), (4, "dice"), (4, "failure"),
                          (5, "dice"), (5, "bare"), (6, "other"), (6, "bare"),
                          (11, "success"), (12, "failure")):
            with self.subTest(at=at, wrong=wrong):
                replies = GOOD[:at] + [wrong] + GOOD[at + 1:]
                result, _ = run(replies)
                self.assertNotEqual(0, result.returncode, result.stdout)
                self.assertIn("Unexpected reply", result.stderr)
                self.assertNotIn("flow complete", result.stdout)

    def test_too_few_backup_pages_fail(self):
        for words in (0, 1, 5):
            with self.subTest(words=words):
                result, _ = run(GOOD[:6] + ["word"] * words + ["success"])
                self.assertNotEqual(0, result.returncode, result.stdout)
                self.assertIn("Unexpected reply", result.stderr)
                self.assertNotIn("flow complete", result.stdout)

    def test_private_screen_with_layout_is_never_written(self):
        result, shots = run(GOOD, private_layout=True)
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertIn("00-mode-consent.png: a private screen returned",
                      result.stderr)
        self.assertEqual(["00-before-reset.png"], shots)

    def test_public_screen_without_layout_fails(self):
        result, shots = run(GOOD, public_layout=False)
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertIn("00-before-reset.png: expected a 2048-byte layout",
                      result.stderr)
        self.assertEqual([], shots)


if __name__ == "__main__":
    unittest.main()
