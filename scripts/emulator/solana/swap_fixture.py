"""Shared offline Solana v0 fixtures and exact device page assertions."""
from hashlib import sha256
import os

from keepkeylib import types_pb2 as types
import oled_text
from solana_schema_v4 import TEST_ROOT_PUB, b58decode
from test_msg_display_disclosure import ScreenRecorder
from test_msg_solana_schema_v2 import SchemaReview


GENESIS = b58decode("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")
INITIAL = b"\x44" * 32
FRESH = b"\x55" * 32
OTHER = types.ButtonRequest_Other
SIGN = types.ButtonRequest_SignTx
ATA = b58decode("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
WSOL = b58decode("So11111111111111111111111111111111111111112")
USDC = b58decode("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")


def associated_account(owner, program, mint):
    """First off-curve PDA, with the SPL token program among the seeds."""
    return program_address(owner + program + mint, ATA)


def program_address(seeds, program_id):
    for bump in range(255, -1, -1):
        seed = seeds + bytes([bump]) + program_id
        candidate = sha256(seed + b"ProgramDerivedAddress").digest()
        prime = (1 << 255) - 19
        y = int.from_bytes(candidate, "little") & ((1 << 255) - 1)
        d = -121665 * pow(121666, prime - 2, prime) % prime
        product = (y*y - 1) * (d*y*y + 1) % prime
        if pow(product, (prime - 1) // 2, prime) == prime - 1:
            return candidate
    raise AssertionError("no program address bump")


def instruction(program, accounts, data):
    assert len(accounts) < 128 and len(data) < 128
    return bytes([program, len(accounts), *accounts, len(data)]) + data


class Trace(ScreenRecorder):
    """Capture one settled image per prompt, declining at the specified page."""
    def __init__(self, client, deny_at=None):
        super().__init__(client)
        self.codes = []
        self.deny_at = deny_at

    def __enter__(self):
        super().__enter__()
        record = self.client.callback_ButtonRequest

        def observe(msg):
            self.codes.append(msg.code)
            self.answer = self.deny_at is None or len(self.codes) < self.deny_at
            # Never approve a signature during a negative control.
            if self.deny_at is not None and msg.code == SIGN:
                self.answer = False
            return record(msg)

        self.client.callback_ButtonRequest = observe
        return self


class SwapReview(SchemaReview):
    def setUp(self):
        self.assertEqual(os.getenv("KK_FORCE_UDP"), "1")
        self.assertFalse(os.getenv("KK_TRANSPORT"))
        for key in ("KK_TRANSPORT_MAIN", "KK_TRANSPORT_DEBUG"):
            self.assertRegex(os.getenv(key, ""), r"^127\.0\.0\.1:[0-9]+$")
        self.assertEqual(os.getenv("KK_CLEARSIGN_TEST_ROOT"), TEST_ROOT_PUB)
        super().setUp()
        self.requires_firmware("7.17.0")
        self.assertIn("solana-two-step-signing", self.firmware_capabilities())
        self.client.apply_policy("AdvancedMode", False)
        self.signer = self._signer()
        self.client.reset_screenshots()

    def _assert_page(self, frame, title, lines):
        # Independent font tables from the pinned Python tests. Compare
        # every text pixel, including spaces and blank rows. The device
        # animates the right-side request icon outside this region.
        self.assertEqual(len(frame), 2048)
        self.assertEqual(len(lines), 3)
        expected = [0] * 64
        for y, line in zip((7, 24, 38, 52), [title, *lines]):
            font = oled_text.TITLE_FONT if y == 7 else oled_text.BODY_FONT
            width, rows = oled_text._render(line, font)
            self.assertLessEqual(width, 206 if y == 7 else 225)
            for i, row in enumerate(rows):
                expected[y + i] = row << 4
        self.assertEqual([row & ((1 << 229) - 1) for row in oled_text._rows(frame)],
                         expected)
