#!/usr/bin/env python3
"""Drive Dice Only on a disposable kkemu and capture available screens.

This wipes the emulator and injects test rolls via DebugLinkDecision.input.
Firmware 7.17 hides the layout throughout dice setup. Report those steps
without writing blank screenshots.
"""

import os
import sys
import time
from pathlib import Path

os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
os.environ.setdefault("TEMPORARILY_DISABLE_PROTOBUF_VERSION_CHECK", "true")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deps" / "python-keepkey"))

from keepkeylib.client import KeepKeyDebuglinkClient, _write_png
from keepkeylib.transport_udp import UDPTransport
from keepkeylib import messages_pb2 as proto, types_pb2 as types

OUT = Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True, exist_ok=True)

client = KeepKeyDebuglinkClient(
    UDPTransport(os.environ.get("KK_TRANSPORT_MAIN", "127.0.0.1:11044")))
client.set_debuglink(
    UDPTransport(os.environ.get("KK_TRANSPORT_DEBUG", "127.0.0.1:11045")))


def check(ok, reply):
    # Not an assert: python -O would drop the check.
    if not ok:
        sys.exit("Unexpected reply: %s" % reply)


def snap(name, private=False):
    """A ceremony screen withholds its layout. Nothing of it is written."""
    time.sleep(0.3)
    layout = client.debug.read_layout()
    if private:
        if layout:
            sys.exit("%s: a private screen returned a %d-byte layout"
                     % (name, len(layout)))
        print(name, "skipped (private layout)")
        return
    if len(layout) != 2048:
        sys.exit("%s: expected a 2048-byte layout, got %d bytes" % (name, len(layout)))
    rows = []
    for y in range(64):
        row = bytearray(256)
        for x in range(256):
            b = layout[x + (y // 8) * 256]
            if isinstance(b, str):
                b = ord(b)
            if (b >> (y % 8)) & 1:
                row[x] = 255
        rows.append(bytes(row))
    path = OUT / name
    with open(path, "wb") as f:
        f.write(_write_png(str(path), 256, 64, rows))
    print(path)


def is_request(msg, code):
    # An omitted code reads as the enum's default, ButtonRequest_Other.
    return (isinstance(msg, proto.ButtonRequest) and msg.HasField("code") and
            msg.code == code)


def expect_dice_request(msg):
    check(is_request(msg, types.ButtonRequest_DiceRoll), msg)


# The backup of a 256-bit seed: 24 words, one request per page. A page holds
# at most four (three lines, a line break after every second word).
MIN_WORD_PAGES, MAX_WORD_PAGES = 6, 24


if not client.features.supports_dice_modes:
    sys.exit("This emulator does not advertise dice modes")

client.auto_button = True
client.wipe_device()
client.auto_button = False
snap("00-before-reset.png")

ret = client.call_raw(proto.ResetDevice(
    strength=256, passphrase_protection=False,
    pin_protection=False, language='english', label='dice evidence',
    dice_entropy=True, dice_only=True))
expect_dice_request(ret)

# Consent comes before the separate request for roll entry.
snap("00-mode-consent.png", private=True)
client.debug.press_yes()
ret = client.call_raw(proto.ButtonAck())
expect_dice_request(ret)

client.transport.write(proto.ButtonAck())
snap("01-dice-screen-initial.png", private=True)

client.debug.press_input("123")
snap("02-after-three-rolls.png", private=True)

client.debug.press_input("u")
snap("03-after-undo.png", private=True)

rolls = ("123456" * 17)[2:99]  # Undo left two rolls. Send the remaining 97.
client.debug.press_input(rolls[:40])
time.sleep(0.2)
client.debug.press_input(rolls[40:80])
time.sleep(0.2)
client.debug.press_input(rolls[80:])
ret = client.transport.read_blocking()
expect_dice_request(ret)
snap("04-digest-confirm.png", private=True)

# Each digest subpage needs its own decision and acknowledgement on DebugLink.
page = 1
while isinstance(ret, proto.ButtonRequest):
    if page > 1:
        expect_dice_request(ret)
        snap("04-digest-confirm-page%d.png" % page, private=True)
    client.debug.press_yes()
    ret = client.call_raw(proto.ButtonAck())
    page += 1
check(isinstance(ret, proto.EntropyRequest), ret)
ret = client.call_raw(proto.EntropyAck(entropy=b'E' * 32))

check(is_request(ret, types.ButtonRequest_Other), ret)
snap("05-backup-explainer.png", private=True)
client.debug.press_yes()
ret = client.call_raw(proto.ButtonAck())
word_pages = 0
while isinstance(ret, proto.ButtonRequest) and word_pages < MAX_WORD_PAGES:
    check(is_request(ret, types.ButtonRequest_ConfirmWord), ret)
    client.debug.press_yes()
    ret = client.call_raw(proto.ButtonAck())
    word_pages += 1
check(isinstance(ret, proto.Success) and word_pages >= MIN_WORD_PAGES, ret)
snap("06-setup-complete.png")
print("flow complete:", ret.message)
