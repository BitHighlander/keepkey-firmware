"""Native JupiterZ Fill review on a disposable, isolated 7.17 emulator.

The v0 orders exercise existing accounts, associated account creation and
a maker-funded temporary WSOL account. All parties, fees, amounts, deadlines
and hashes are synthetic. No issuer, live order, RPC or broadcast is needed.
"""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import os
import struct

from Crypto.Signature import eddsa

from keepkeylib import messages_solana_pb2 as solana
from keepkeylib import types_pb2 as types
from keepkeylib.client import CallException
import oled_text
from solana_schema_v4 import TEST_ROOT_PUB, b58decode, b58encode
from test_msg_display_disclosure import ScreenRecorder
from test_msg_solana_schema_v2 import PATH, SchemaReview


GENESIS = b58decode("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")
INITIAL = b"\x44" * 32
FRESH = b"\x55" * 32
OTHER = types.ButtonRequest_Other
SIGN = types.ButtonRequest_SignTx
ATA = b58decode("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
WSOL = b58decode("So11111111111111111111111111111111111111112")
USDC = b58decode("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
TOKEN = b58decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
TOKEN_2022 = b58decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
ENGINE = b58decode("61DFfeTKM7trxYcPQCM78bJ794ddZprZpAwAnLiwTpYH")
COMPUTE = b58decode("ComputeBudget111111111111111111111111111111")
MAKER_KEY = eddsa.import_private_key(sha256(b"KeepKey JupiterZ RFQ offline test maker").digest())
MAKER = MAKER_KEY.public_key().export_key(format="raw")
OTHER_KEY = sha256(b"unrelated account").digest()
EXPIRY = 1_893_456_000
FILL = sha256(b"global:fill").digest()[:8]
SUFFIX = bytes.fromhex("0500000000")
TITLE = "SOLANA: JUPITERZ TO ME (5 BPS)"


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


def extended_order(taker, *, reverse=False, maker=MAKER, spend=None, receive=None,
                   expiry=EXPIRY, price=25_000, limit=200_000, suffix=SUFFIX,
                   discriminator=FILL, token=TOKEN, mint=USDC, replace=None,
                   slots=None, header=None, setup_slots=None, setup_data=b"\x01",
                   add_setup=False, omit_setup=False, extra_accounts=(),
                   swap_budget=False, price_meta=(), limit_meta=(), transfer=False,
                   lookup=False, taker_pays=False, writable_order=None,
                   existing=False, load_destination=False):
    """Build the complete unsigned message. Alter one component per control."""
    own = associated_account(taker, token, mint)
    other = associated_account(maker, token, mint)
    wrapped = associated_account(maker, token, WSOL)
    if reverse:
        temp = program_address(b"temporary-wsol-token-account" + maker, ENGINE)
        keys = [maker, taker, temp, own, wrapped, other, bytes(32), COMPUTE,
                WSOL, token, ENGINE, mint]
        accounts = [1, 0, 3, 5, 10, 4, 11, 9, 8, 9, 6, 2]
        pay, get = 70_000_000, 500_000_000
        system, budget, engine = 6, 7, 10
    else:
        keys = [maker, taker, own, other, wrapped, bytes(32), COMPUTE,
                WSOL, token, ENGINE, ATA, mint]
        accounts = [1, 0, 9, 4, 2, 3, 7, 8, 11, 8, 5]
        pay, get = 500_000_000, 70_000_000
        system, budget, engine = 5, 6, 9
    if existing:
        # Existing USDC destination. No ATA program, setup or extra key.
        assert not reverse
        del keys[10]
        accounts[8] = 10
    # Map each original key slot to its final position in every instruction.
    position = list(range(len(keys)))
    if writable_order is not None:
        # Permute the static writable keys and keep each instruction role
        # attached to the same public key. Do not change account privileges.
        end = 6 if reverse else 5
        assert sorted(writable_order) == list(range(2, end))
        keys[2:end] = [keys[i] for i in writable_order]
        for new, old in enumerate(writable_order, 2):
            position[old] = new
    if taker_pays:
        keys[0], keys[1] = keys[1], keys[0]
        position[0], position[1] = 1, 0
    if load_destination:
        assert not reverse and not existing and not lookup
        dest = position[2]
        del keys[dest]
        # The first writable loaded address follows all remaining static keys.
        position = [len(keys) if i == dest else i - (i > dest) for i in position]
    accounts = [position[i] for i in accounts]
    for i, key in (replace or {}).items():
        keys[i] = key
    for i, slot in (slots or {}).items():
        accounts[i] = slot
    ixs = [instruction(position[budget], price_meta, struct.pack("<BQ", 3, price)),
           instruction(position[budget], limit_meta, struct.pack("<BI", 2, limit))]
    if swap_budget:
        ixs.reverse()
    if not reverse and not existing and not omit_setup:
        create = [position[i] for i in (1, 2, 1, 11, 5, 8)]
        for i, slot in (setup_slots or {}).items():
            create[i] = slot
        ixs.append(instruction(position[10], create, setup_data))
        if add_setup:
            ixs.append(ixs[-1])
    fill = discriminator + struct.pack("<QQq", pay if spend is None else spend,
                                       get if receive is None else receive, expiry)
    ixs.append(instruction(position[engine], accounts + list(extra_accounts), fill + suffix))
    if transfer:
        ixs.append(instruction(position[system], [position[1], position[0]], struct.pack("<IQ", 2, 1)))
    readonly = 6 if reverse or existing else 7
    raw = bytes([0x80, *(header or (2, 0, readonly)), len(keys)]) + b"".join(keys)
    raw += INITIAL + bytes([len(ixs)]) + b"".join(ixs)
    if load_destination:
        return raw + b"\x01" + OTHER_KEY + b"\x01\x00\x00"
    # A single readonly lookup, even unused, changes the scope of the review.
    return raw + (b"\x01" + OTHER_KEY + b"\x00\x01\x00" if lookup else b"\x00")


def router_with_lookups(taker):
    """Synthetic RouteV2 shape. The route plan, keys and amounts are invented."""
    router = b58decode("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4")
    keys = [taker, associated_account(taker, TOKEN, USDC),
            associated_account(taker, TOKEN, WSOL), bytes(32), COMPUTE, ATA, router, TOKEN]
    loaded = [sha256(b"fixture" + bytes([i])).digest() for i in range(13)]
    loaded[13 - 8], loaded[16 - 8] = USDC, WSOL
    roles = [0, 2, 1, 16, 13, 7, 7, 6, 12, 6, 8, 19, 0, 11, 10, 9, 2, 1,
             16, 13, 7, 7, 20, 17, 18, 14, 6, 15]
    route = sha256(b"global:route_v2").digest()[:8]
    route += struct.pack("<QQHHHIBHBB", 500_000_000, 70_000_000, 50, 0, 0, 1, 0, 10000, 0, 1)
    ixs = [instruction(4, [], struct.pack("<BI", 2, 200_000)),
           instruction(4, [], struct.pack("<BQ", 3, 25_000)),
           instruction(5, [0, 2, 0, 16, 3, 7], b"\x01"),
           instruction(3, [0, 2], struct.pack("<IQ", 2, 500_000_000)),
           instruction(7, [2], b"\x11"), instruction(6, roles, route),
           instruction(7, [2, 0, 0], b"\x09")]
    assert [len(ix) for ix in ixs] == [8, 12, 10, 17, 5, 70, 7]
    raw = bytes([0x80, 1, 0, 5, len(keys)]) + b"".join(keys) + INITIAL
    raw += bytes([len(ixs)]) + b"".join(ixs)
    raw += b"\x01" + OTHER_KEY + bytes([4, 0, 1, 2, 3, 9, *range(4, 13)])
    return raw, loaded


def request(taker, **kwargs):
    return solana.SolanaSignTx(address_n=PATH, raw_tx=extended_order(taker, **kwargs))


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


class TestJupiterRfq(SchemaReview):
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
        expected = [0] * 64
        for y, line in zip((7, 24, 38, 52), [title, *lines]):
            font = oled_text.TITLE_FONT if y == 7 else oled_text.BODY_FONT
            width, rows = oled_text._render(line, font)
            self.assertLessEqual(width, 206 if y == 7 else 225)
            for i, row in enumerate(rows):
                expected[y + i] = row << 4
        self.assertEqual([row & ((1 << 229) - 1) for row in oled_text._rows(frame)],
                         expected)

    def _approve(self, *, reverse=False, expiry=EXPIRY, priority=5000,
                 amounts=None, **kwargs):
        tx = request(self.signer, reverse=reverse, expiry=expiry, **kwargs)
        original = bytes(tx.raw_tx)
        existing = kwargs.get("existing", False)
        self.assertEqual(len(original), 462 if existing else 495 if reverse else 504)
        self.assertEqual(original[5:69], MAKER + self.signer)
        blockhash = 5 + original[4] * 32
        self.assertEqual(original[blockhash:blockhash + 32], INITIAL)
        with Trace(self.client) as trace:
            result = self.client.call(tx)
        self.assertIsInstance(result, solana.SolanaSignedTx)
        self.assertEqual(trace.codes, [OTHER, SIGN])
        self.assertEqual(len(trace.screens), 2)
        self.assertEqual(len(result.signature), 64)
        # The device signs the original message as taker. A later maker can
        # co-sign, but refreshing the blockhash would invalidate both slots.
        maker_sig = eddsa.new(MAKER_KEY, "rfc8032").sign(original)
        changed = original[:blockhash] + FRESH + original[blockhash + 32:]
        for public, sig in ((MAKER, maker_sig), (self.signer, result.signature)):
            verifier = eddsa.new(eddsa.import_public_key(public), "rfc8032")
            verifier.verify(original, sig)
            with self.assertRaises(ValueError):
                verifier.verify(changed, sig)

        debit, credit = amounts or (("70 USDC", "0.5 SOL") if reverse
                                    else ("0.5 SOL", "70 USDC"))
        self._assert_page(trace.screens[0], TITLE, [
            f"Pay {debit}, get {credit}",
            "Maker unwraps WSOL for my payout" if reverse
            else "My USDC account, no setup" if existing
            else "+ SOL rent for my USDC account if new",
            f"Maker pays {10000 + priority} ({priority} priority) lamports"])
        public = b58encode(MAKER)
        deadline = datetime.fromtimestamp(expiry, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        self._assert_page(trace.screens[1], "EXPIRES " + deadline, [
            "Maker co-signer: " + public[:16], public[16:], "Verify maker and amounts"])
        if os.getenv("KK_COMPACT_EVIDENCE"):
            for i, frame in enumerate(trace.screens, 1):
                (Path(os.environ["KK_COMPACT_EVIDENCE"]) /
                 f"{self._testMethodName}-{i}.oled").write_bytes(frame)

    def _unrecognized(self, tx):
        # No malformed input may receive the trusted short review. An opaque
        # request may instead start the ordinary warning sequence. Deny there.
        with Trace(self.client, deny_at=1) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(tx)
        self.assertEqual(len(trace.codes), len(trace.screens))
        if trace.codes:
            self.assertEqual(error.exception.args[0], types.Failure_ActionCancelled)
            self.assertEqual(len(trace.screens), 1)
            self.assertIsNone(oled_text.find_line(trace.screens[0], TITLE, oled_text.TITLE_FONT))
            self.assertIsNotNone(oled_text.find_line(trace.screens[0], "NOT VERIFIED",
                                                     oled_text.TITLE_FONT))
        else:
            self.assertIn(error.exception.args[0], (types.Failure_SyntaxError, types.Failure_Other))

    def _invalid(self, **changes):
        self._unrecognized(request(self.signer, **changes))

    def _deny(self, reverse, page, **kwargs):
        with Trace(self.client, deny_at=page) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(request(self.signer, reverse=reverse, **kwargs))
        self.assertEqual(error.exception.args[0], types.Failure_ActionCancelled)
        self.assertEqual(trace.codes, [OTHER, SIGN][:page])
        self.assertEqual(len(trace.screens), page)
        self.assertIsNotNone(oled_text.find_line(trace.screens[0], TITLE, oled_text.TITLE_FONT))

    def _no_refresh(self, reverse, **kwargs):
        tx = request(self.signer, reverse=reverse, **kwargs)
        start = solana.SolanaReviewStart(transaction=tx, genesis_hash=GENESIS)
        finish = solana.SolanaReviewFinish(transaction=tx, genesis_hash=GENESIS,
                                           challenge=b"\x77" * 32)
        for msg, code in ((start, types.Failure_SyntaxError),
                          (finish, types.Failure_UnexpectedMessage)):
            with Trace(self.client, deny_at=1) as trace:
                with self.assertRaises(CallException) as error:
                    self.client.call(msg)
            self.assertEqual(error.exception.args[0], code)
            self.assertEqual(trace.codes, [])

    def test_sol_to_usdc_with_ata_creation(self):
        self._approve()

    def test_usdc_to_sol_with_temporary_wsol(self):
        self._approve(reverse=True)

    def test_one_lamport_and_one_usdc_unit(self):
        self._approve(spend=1, receive=1, amounts=("0.000000001 SOL", "0.000001 USDC"))

    def test_full_precision_reverse(self):
        self._approve(reverse=True, spend=23_456_789, receive=987_654_323,
                      amounts=("23.456789 USDC", "0.987654323 SOL"))

    def test_priority_rounds_up(self):
        self._approve(price=1, priority=1)

    def test_leap_day(self):
        self._approve(expiry=1835481599)

    def test_deny_setup_terms(self):
        self._deny(False, 1)

    def test_deny_unwrap_terms(self):
        self._deny(True, 1)

    def test_deny_setup_hold_requires_new_consent(self):
        self._deny(False, 2)
        self._deny(False, 1)

    def test_deny_unwrap_hold_requires_new_consent(self):
        self._deny(True, 2)
        self._deny(True, 1)

    def test_no_refresh_sol_to_usdc(self):
        self._no_refresh(False)

    def test_no_refresh_usdc_to_sol(self):
        self._no_refresh(True)

    def test_legacy_message(self):
        tx = request(self.signer)
        tx.raw_tx = tx.raw_tx[1:-1]
        self._unrecognized(tx)

    def test_missing_wallet_signer(self):
        self._unrecognized(request(OTHER_KEY))

    def test_device_in_maker_slot(self):
        self._unrecognized(request(MAKER, maker=self.signer))

    def test_invalid_certificate_cannot_use_native_path(self):
        tx = request(self.signer)
        tx.clearsign_certificate = bytes(139)
        self._unrecognized(tx)

    def test_taker_fee_payer(self):
        tx = request(self.signer, taker_pays=True)
        self.assertEqual(tx.raw_tx[5:69], self.signer + MAKER)
        self.assertIn(instruction(10, [0, 2, 0, 11, 5, 8], b"\x01"), tx.raw_tx)
        self._unrecognized(tx)

    def test_readonly_taker(self):
        self._invalid(header=(2, 1, 7))

    def test_additional_writable(self):
        self._invalid(header=(2, 0, 6))

    def test_readonly_maker_usdc(self):
        self._invalid(reverse=True, header=(2, 0, 7))

    def test_aliased_signers(self):
        self._invalid(maker=self.signer)

    def test_wrong_engine(self):
        self._invalid(replace={9: OTHER_KEY})

    def test_wrong_compute_program(self):
        self._invalid(replace={6: OTHER_KEY})

    def test_wrong_system_program(self):
        self._invalid(replace={5: OTHER_KEY})

    def test_wrong_wrapped_mint(self):
        self._invalid(replace={7: OTHER_KEY})

    def test_wrong_usdc_mint_even_with_matching_atas(self):
        self._invalid(mint=OTHER_KEY)

    def test_token_2022_even_with_matching_atas(self):
        self._invalid(token=TOKEN_2022)

    def test_wrong_fill_discriminator(self):
        self._invalid(discriminator=bytes(8))

    def test_no_suffix(self):
        self._invalid(suffix=b"")

    def test_only_documented_suffix(self):
        self._invalid(suffix=SUFFIX[:3])

    def test_fee_low_byte(self):
        self._invalid(suffix=bytes.fromhex("0400000000"))

    def test_fee_high_byte(self):
        self._invalid(suffix=bytes.fromhex("0501000000"))

    def test_exact_output_bit(self):
        self._invalid(suffix=bytes.fromhex("0500010000"))

    def test_fourth_suffix_byte(self):
        self._invalid(reverse=True, suffix=bytes.fromhex("0500000100"))

    def test_fifth_suffix_byte(self):
        self._invalid(reverse=True, suffix=bytes.fromhex("0500000001"))

    def test_extra_data(self):
        self._invalid(suffix=SUFFIX + bytes(1))

    def test_unknown_fill_account(self):
        self._invalid(extra_accounts=(0,))

    def test_redirect_taker_usdc(self):
        self._invalid(replace={2: OTHER_KEY})

    def test_redirect_maker_usdc(self):
        self._invalid(reverse=True, replace={5: OTHER_KEY})

    def test_redirect_maker_wsol(self):
        self._invalid(replace={4: OTHER_KEY})

    def test_wrong_maker_wsol_source(self):
        self._invalid(reverse=True, replace={4: OTHER_KEY})

    def test_redirect_temporary_wsol(self):
        self._invalid(reverse=True, replace={2: OTHER_KEY})

    def test_temporary_wsol_alias(self):
        self._invalid(reverse=True, slots={11: 4})

    def test_output_aliases_usdc_input(self):
        self._invalid(reverse=True, slots={4: 3})

    def test_wrapped_output_instead_of_native(self):
        # Replace the temporary unwrap account with the taker's WSOL ATA.
        # The engine ID is the absent-account sentinel for the temporary slot.
        wrapped = associated_account(self.signer, TOKEN, WSOL)
        tx = request(self.signer, reverse=True, replace={2: wrapped}, slots={4: 2, 11: 10})
        self.assertEqual(tx.raw_tx[69:101], wrapped)
        self.assertIn(bytes([10, 12, 1, 0, 3, 5, 2, 4, 11, 9, 8, 9, 6, 10]), tx.raw_tx)
        self._unrecognized(tx)

    def test_wrong_taker_slot(self):
        self._invalid(slots={0: 0})

    def test_crossed_usdc_slots(self):
        self._invalid(slots={4: 3, 5: 2})

    def test_wrong_ata_program(self):
        self._invalid(replace={10: OTHER_KEY})

    def test_wrong_setup_payer(self):
        self._invalid(setup_slots={0: 0})

    def test_wrong_setup_dest(self):
        self._invalid(setup_slots={1: 3})

    def test_wrong_setup_owner(self):
        self._invalid(setup_slots={2: 0})

    def test_wrong_setup_mint(self):
        self._invalid(setup_slots={3: 7})

    def test_non_idempotent_create(self):
        self._invalid(setup_data=bytes(1))

    def test_missing_setup(self):
        self._invalid(omit_setup=True)

    def test_duplicate_setup(self):
        self._invalid(add_setup=True)

    def test_unexpected_transfer(self):
        self._invalid(reverse=True, transfer=True)

    def test_address_lookup(self):
        self._invalid(lookup=True)

    def test_budget_order(self):
        self._invalid(swap_budget=True)

    def test_compute_price_account(self):
        self._invalid(price_meta=(0,))

    def test_compute_limit_account(self):
        self._invalid(limit_meta=(1,))

    def test_limit_over_maximum(self):
        self._invalid(limit=1_400_001)

    def test_priority_overflow(self):
        self._invalid(price=(1 << 64) - 1, limit=1_400_000)

    def test_zero_input(self):
        self._invalid(spend=0)

    def test_zero_output(self):
        self._invalid(reverse=True, receive=0)

    def test_negative_expiry(self):
        self._invalid(expiry=-1)

    def test_sol_in_reordered_maker_accounts(self):
        self._approve(writable_order=(2, 4, 3))

    def test_sol_in_reordered_setup_destination(self):
        self._approve(writable_order=(4, 3, 2))

    def test_sol_in_existing_account(self):
        self._approve(existing=True)

    def test_sol_in_existing_account_reordered(self):
        self._approve(existing=True, writable_order=(3, 4, 2))

    def test_usdc_in_reordered_unwrap(self):
        self._approve(reverse=True, writable_order=(5, 4, 2, 3))

    def test_reordered_decline_terms(self):
        self._deny(False, 1, writable_order=(2, 4, 3))

    def test_reordered_decline_hold(self):
        self._deny(False, 2, writable_order=(2, 4, 3))
        self._deny(False, 1, writable_order=(2, 4, 3))

    def test_existing_decline_both_screens(self):
        for page in (1, 2):
            self._deny(False, page, existing=True)

    def test_unwrap_reordered_decline_both_screens(self):
        for page in (1, 2):
            self._deny(True, page, writable_order=(5, 4, 2, 3))

    def test_existing_cannot_refresh(self):
        self._no_refresh(False, existing=True)

    def test_reordered_cannot_refresh(self):
        self._no_refresh(False, writable_order=(2, 4, 3))

    def test_reordered_wrong_owner(self):
        self._invalid(writable_order=(2, 4, 3), setup_slots={2: 0})

    def test_reordered_redirect_maker_wrapped(self):
        self._invalid(writable_order=(2, 4, 3), replace={3: OTHER_KEY})

    def test_reordered_redirect_maker_usdc(self):
        self._invalid(writable_order=(2, 4, 3), replace={4: OTHER_KEY})

    def test_reordered_redirect_taker_usdc(self):
        self._invalid(writable_order=(2, 4, 3), replace={2: OTHER_KEY})

    def test_reordered_alias(self):
        self._invalid(writable_order=(2, 4, 3), slots={3: 4})

    def test_reordered_setup_points_at_wrong_slot(self):
        self._invalid(writable_order=(4, 3, 2), setup_slots={1: 2})

    def test_reordered_aliased_maker_account(self):
        self._invalid(writable_order=(2, 4, 3), slots={5: 0})

    def test_reordered_duplicate_key(self):
        self._invalid(writable_order=(2, 4, 3), replace={4: MAKER})

    def test_reordered_unknown_fee(self):
        self._invalid(writable_order=(2, 4, 3), suffix=bytes([6, 0, 0, 0, 0]))

    def test_reordered_extra_debit(self):
        self._invalid(writable_order=(2, 4, 3), transfer=True)

    def test_reordered_readonly_destination(self):
        self._invalid(writable_order=(4, 3, 2), header=(2, 0, 8))

    def test_reordered_unsigned_destination_lookup(self):
        tx = request(self.signer, writable_order=(2, 4, 3), load_destination=True)
        destination = associated_account(self.signer, TOKEN, USDC)
        tx.lut_account.append(destination)
        self.assertNotIn(destination, tx.raw_tx)
        self.assertEqual(tx.raw_tx[4], 11)
        self.assertTrue(tx.raw_tx.endswith(b"\x01" + OTHER_KEY + b"\x01\x00\x00"))
        # Both idempotent setup and Fill reference loaded writable key 11.
        self.assertIn(instruction(9, [1, 11, 1, 10, 4, 7], b"\x01"), tx.raw_tx)
        self.assertIn(bytes([8, 11, 1, 0, 8, 2, 11, 3, 6, 7, 10, 7, 4]), tx.raw_tx)
        self._unrecognized(tx)

    def test_existing_wrong_destination(self):
        self._invalid(existing=True, replace={2: OTHER_KEY})

    def test_existing_wrong_fill_mint_slot(self):
        self._invalid(existing=True, slots={8: 7})

    def test_existing_taker_pays_fee(self):
        self._invalid(existing=True, taker_pays=True)

    def test_existing_extra_debit(self):
        self._invalid(existing=True, transfer=True)

    def test_existing_extra_lookup(self):
        self._invalid(existing=True, lookup=True)

    def test_existing_token_substitution(self):
        self._invalid(existing=True, token=TOKEN_2022)

    def test_existing_exact_out(self):
        self._invalid(existing=True, suffix=bytes([5, 0, 1, 0, 0]))

    def test_unwrap_reordered_temporary_alias(self):
        self._invalid(reverse=True, writable_order=(5, 4, 2, 3), slots={11: 3})

    def test_unwrap_reordered_wrong_pda(self):
        self._invalid(reverse=True, writable_order=(5, 4, 2, 3), replace={4: OTHER_KEY})

    def test_unwrap_reordered_extra_debit(self):
        self._invalid(reverse=True, writable_order=(5, 4, 2, 3), transfer=True)

    def test_route_v2_unresolved_lookups(self):
        raw, _ = router_with_lookups(self.signer)
        self._unrecognized(solana.SolanaSignTx(address_n=PATH, raw_tx=raw))

    def test_route_v2_host_lookups(self):
        raw, loaded = router_with_lookups(self.signer)
        self._unrecognized(solana.SolanaSignTx(address_n=PATH, raw_tx=raw, lut_account=loaded))
