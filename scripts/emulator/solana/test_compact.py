"""Offline emulator wire checks for the 7.17 certified Raydium CPMM fast path.

Synthetic v0 messages, public test delegate and test root. No network lookup,
signature submission or live blockhash. Run via test_contacts_clearsign.py.
"""
from hashlib import sha256
from pathlib import Path
import os
import struct

from Crypto.Signature import eddsa


import solana_schema_v4 as V
import solana_v4_specs as S
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib import types_pb2 as types
from keepkeylib.client import CallException
import oled_text
from test_msg_solana_schema_v2 import PATH

from swap_fixture import (
    ATA, FRESH, GENESIS, INITIAL, OTHER, SIGN, USDC, WSOL, SwapReview, Trace,
    associated_account, instruction,
)


MEMO = V.b58decode("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
AUTHORITY = V.b58decode("GpMZbSM2GgvTKHJirzeGfMFoaZ8UR2X7F4v8vHTvxFbL")
CONFIG = V.b58decode("FMmwToGqT9iwDgsqvzLg65vcKSzKme4szbWqX1kyCBCJ")
POOL = V.b58decode("fAjTnZ9QqJkUmrr8cXutkYhpVge2qqtSZNt9qKn7YC2")
USDC_VAULT = V.b58decode("HG2WgeYsjqQhnjhwHj7QdTVvjyWpFRk6VREAQ8MURv2u")
WSOL_VAULT = V.b58decode("v3YN4d7JRhKFcwtex7qNtyg2r5hKYW96Cayb6GivSvY")
OBSERVATION = V.b58decode("BeMRiScNtZrU1Ce4D6Kv5FYKLyhGTRbmMq2KPVxupuDv")

# V2 carries explicit account labels with no receipt roles or intent text.
SPEC = dict(S.SPECS["cpmm_swap_base_input"],
            accounts=[S.A(4, "Source account"), S.A(5, "Output account")])
SCHEMA = V.schema(SPEC, version=2)
CHANGED = V.schema(dict(SPEC, instructionName="Swap exact input"), version=2)
assert sha256(SCHEMA).hexdigest() == (
    "ef3c473599e4006f1c2ee80ca957861f8f94ddf663d006b161561e68b73df58c")


def request(payer, blockhash=INITIAL, *, reverse=False, spend=None, minimum=None,
            program=S.TOKEN, schema=SCHEMA, memo=False, key_change=None,
            swap_vaults=False, output_owner=0):
    src = (WSOL, WSOL_VAULT, 500_000_000)
    dst = (USDC, USDC_VAULT, 70_000_000)
    if reverse:
        src, dst = dst, src
    token = V.b58decode(program)
    keys = [payer, POOL, associated_account(payer, token, src[0]),
            associated_account(payer, token, dst[0]), src[1], dst[1],
            OBSERVATION, AUTHORITY, CONFIG, token, src[0], dst[0],
            V.b58decode(S.CPMM), bytes(32), ATA]
    if swap_vaults:
        keys[4], keys[5] = keys[5], keys[4]
    if key_change is not None:
        keys[key_change] = sha256(b"different account" + bytes([key_change])).digest()
    data = bytes.fromhex("8fbe5adac41e33de") + struct.pack(
        "<QQ", src[2] if spend is None else spend, dst[2] if minimum is None else minimum)
    instructions = [
        instruction(12, [0, 7, 8, 1, 2, 3, 4, 5, 9, 9, 10, 11, 6], data),
        instruction(14, [0, 2, 0, 10, 13, 9], b"\x01"),
        instruction(14, [0, 3, output_owner, 11, 13, 9], b"\x01"),
    ]
    if memo:
        keys.append(MEMO)
        instructions.append(instruction(15, [], b"extra memo"))
    assert len(set(keys)) == len(keys) and all(len(key) == 32 for key in keys)
    raw = bytes([0x80, 1, 0, len(keys) - 7, len(keys)]) + b"".join(keys)
    raw += blockhash + bytes([len(instructions)]) + b"".join(instructions) + b"\x00"
    return solana.SolanaSignTx(
        address_n=PATH, raw_tx=raw, schema_payload=schema,
        schema_signature=V.delegate_sign(schema), schema_signer_key_id=128,
        clearsign_certificate=V.certificate())


class TestCompactSwap(SwapReview):
    def _verify(self, result, tx, original=None):
        self.assertIsInstance(result, solana.SolanaSignedTx)
        self.assertEqual(len(result.signature), 64)
        verifier = eddsa.new(eddsa.import_public_key(self.signer), "rfc8032")
        verifier.verify(tx.raw_tx, result.signature)
        if original is not None:
            with self.assertRaises(ValueError):
                verifier.verify(original.raw_tx, result.signature)

    def _start(self, original):
        with Trace(self.client) as trace:
            result = self.client.call(solana.SolanaReviewStart(
                transaction=original, genesis_hash=GENESIS))
        self.assertIsInstance(result, solana.SolanaRefreshRequest)
        self.assertEqual(len(result.challenge), 32)
        self.assertNotEqual(result.challenge, bytes(32))
        self.assertEqual(trace.codes, [OTHER])
        self.assertEqual(len(trace.screens), 1)
        return result.challenge, trace.screens

    @staticmethod
    def _finish(challenge, tx):
        return solana.SolanaReviewFinish(transaction=tx, genesis_hash=GENESIS,
                                         challenge=challenge)

    def _approve(self, *, reverse=False, refresh=False):
        original = request(self.signer, reverse=reverse)
        if refresh:
            challenge, first = self._start(original)
            tx = request(self.signer, FRESH, reverse=reverse)
            finish = self._finish(challenge, tx)
            with Trace(self.client) as trace:
                result = self.client.call(finish)
            self.assertEqual(trace.codes, [SIGN])
            screens = first + trace.screens
            self._verify(result, tx, original)
            self._reject(finish, types.Failure_UnexpectedMessage)
        else:
            with Trace(self.client) as trace:
                result = self.client.call(original)
            self.assertEqual(trace.codes, [OTHER, SIGN])
            screens = trace.screens
            self._verify(result, original)
        self.assertEqual(len(screens), 2)
        self.assertNotEqual(screens[0], screens[1])
        pay, receive = ("70 USDC", "0.5 WSOL") if reverse else ("0.5 WSOL", "70 USDC")
        self._assert_page(screens[0], "SOLANA: RAYDIUM CPMM", [
            "Pay " + pay, "Receive at least " + receive, "To my account"])
        self._assert_page(screens[1], "CONFIRM SWAP", [
            "Network fee up to 0.000005 SOL",
            "Described by Solana TEST ONLY 563A4F5C", "certified by KeepKey"])
        if os.getenv("KK_COMPACT_EVIDENCE"):
            for i, frame in enumerate(screens, 1):
                (Path(os.environ["KK_COMPACT_EVIDENCE"]) /
                 f"{self._testMethodName}-{i}.oled").write_bytes(frame)

    def _reject(self, req, failure, codes=()):
        with Trace(self.client, deny_at=max(1, len(codes))) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(req)
        self.assertEqual(error.exception.args[0], failure)
        self.assertEqual(trace.codes, list(codes))
        self.assertEqual(len(trace.screens), len(codes))

    def _long_or_rejected(self, **changes):
        self._assert_expanded(request(self.signer, **changes))

    def _assert_expanded(self, tx):
        with Trace(self.client, deny_at=3) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(tx)
        if not trace.codes:
            self.assertIn(error.exception.args[0], (types.Failure_SyntaxError,
                                                   types.Failure_Other))
        else:
            self.assertEqual(error.exception.args[0], types.Failure_ActionCancelled)
            self.assertEqual(len(trace.screens), 3)
            self.assertNotIn(SIGN, trace.codes[:2])

    def test_once_wsol_usdc(self):
        self._approve()

    def test_once_usdc_wsol(self):
        self._approve(reverse=True)

    def test_refresh_wsol_usdc(self):
        self._approve(refresh=True)

    def test_refresh_usdc_wsol(self):
        self._approve(reverse=True, refresh=True)

    def test_deny_first_page(self):
        self._reject(request(self.signer), types.Failure_ActionCancelled, [OTHER])

    def test_deny_signature_page(self):
        self._reject(request(self.signer), types.Failure_ActionCancelled, [OTHER, SIGN])

    def test_deny_start(self):
        start = solana.SolanaReviewStart(transaction=request(self.signer), genesis_hash=GENESIS)
        self._reject(start, types.Failure_ActionCancelled, [OTHER])

    def test_deny_finish_consumes_challenge(self):
        challenge, _ = self._start(request(self.signer))
        finish = self._finish(challenge, request(self.signer, FRESH))
        self._reject(finish, types.Failure_ActionCancelled, [SIGN])
        self._reject(finish, types.Failure_UnexpectedMessage)

    def _changed_finish(self, **changes):
        challenge, _ = self._start(request(self.signer))
        changed = self._finish(challenge, request(self.signer, FRESH, **changes))
        self._reject(changed, types.Failure_SyntaxError)
        self._reject(self._finish(challenge, request(self.signer, FRESH)),
                     types.Failure_UnexpectedMessage)

    def test_lower_minimum_on_finish(self):
        self._changed_finish(minimum=69_999_999)

    def test_resigned_schema_on_finish(self):
        self._changed_finish(schema=CHANGED)

    def test_changed_output_on_finish(self):
        self._changed_finish(key_change=3)

    def test_invalid_schema_signature(self):
        tx = request(self.signer)
        tx.schema_payload = CHANGED
        self._reject(tx, types.Failure_SyntaxError)

    def test_wrong_signer(self):
        tx = request(sha256(b"other payer").digest())
        with Trace(self.client, deny_at=1) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(tx)
        self.assertFalse(trace.codes)
        self.assertIn(error.exception.args[0], (types.Failure_SyntaxError, types.Failure_Other))

    def test_extra_memo(self):
        self._long_or_rejected(memo=True)

    def test_resigned_schema(self):
        self._long_or_rejected(schema=CHANGED)

    def test_zero_spend(self):
        self._long_or_rejected(spend=0)

    def test_zero_minimum(self):
        self._long_or_rejected(minimum=0)

    def test_token_2022(self):
        self._long_or_rejected(program=S.TOKEN_2022)

    def test_foreign_output_ata(self):
        self._long_or_rejected(key_change=3)

    def test_foreign_source_ata(self):
        self._long_or_rejected(key_change=2)

    def test_foreign_output_owner(self):
        self._long_or_rejected(output_owner=1)

    def test_different_pool(self):
        self._long_or_rejected(key_change=1)

    def test_swapped_vaults(self):
        self._long_or_rejected(swap_vaults=True)

    def test_different_authority(self):
        self._long_or_rejected(key_change=7)

    def test_different_config(self):
        self._long_or_rejected(key_change=8)

    def test_different_observation(self):
        self._long_or_rejected(key_change=6)

    def test_wrong_cluster_expands_start(self):
        self._assert_expanded(solana.SolanaReviewStart(
            transaction=request(self.signer), genesis_hash=b"\x77"*32))

    def test_changed_cluster_consumes_challenge(self):
        challenge, _ = self._start(request(self.signer))
        finish = self._finish(challenge, request(self.signer, FRESH))
        finish.genesis_hash = b"\x77"*32
        self._reject(finish, types.Failure_SyntaxError)
        finish.genesis_hash = GENESIS
        self._reject(finish, types.Failure_UnexpectedMessage)

    def test_maximum_amount_overflows_screen(self):
        self._long_or_rejected(minimum=(1 << 64) - 1)

    def test_one_base_unit_each(self):
        tx = request(self.signer, spend=1, minimum=1)
        with Trace(self.client) as trace:
            result = self.client.call(tx)
        self._verify(result, tx)
        self.assertEqual(trace.codes, [OTHER, SIGN])
        self._assert_page(trace.screens[0], "SOLANA: RAYDIUM CPMM", [
            "Pay 0.000000001 WSOL", "Receive at least 0.000001 USDC", "To my account"])

    def test_ordinary_create_cannot_replace_postcheck(self):
        tx = request(self.signer)
        self.assertEqual(tx.raw_tx[-2:], b"\x01\0")
        tx.raw_tx = tx.raw_tx[:-2] + b"\0\0"
        self._assert_expanded(tx)

    def test_missing_output_check(self):
        tx = request(self.signer)
        self.assertEqual(tx.raw_tx[517], 3)
        tx.raw_tx = tx.raw_tx[:517] + b"\x02" + tx.raw_tx[518:-11] + b"\0"
        self._assert_expanded(tx)

    def test_wrong_write_privileges(self):
        tx = request(self.signer)
        tx.raw_tx = tx.raw_tx[:3] + b"\x07" + tx.raw_tx[4:]
        self._assert_expanded(tx)

    def test_owner_hint_cannot_trigger_compaction(self):
        tx = request(self.signer)
        tx.token_recipient_owner.append(self.signer)
        self._assert_expanded(tx)

    def test_raw_sign_message_cannot_inherit_compact_consent(self):
        msg = solana.SolanaSignMessage(address_n=PATH, message=request(self.signer).raw_tx)
        with Trace(self.client, deny_at=1) as trace:
            with self.assertRaises(CallException) as error:
                self.client.call(msg)
        self.assertEqual(error.exception.args[0], types.Failure_ActionCancelled)
        self.assertEqual(trace.codes, [OTHER])
        self.assertIsNotNone(oled_text.find_line(trace.screens[0], "BLOCKED", oled_text.TITLE_FONT))

    def test_wrong_legacy_mint(self):
        self._long_or_rejected(key_change=11)

    def test_wrong_associated_token_program(self):
        self._long_or_rejected(key_change=14)

    def test_second_check_repeats_the_input(self):
        tx = request(self.signer)
        raw = tx.raw_tx
        self.assertEqual(len(raw), 579)
        # Repeat the first check, retaining the original empty lookup vector.
        tx.raw_tx = raw[:568] + raw[558:568] + raw[578:]
        self._assert_expanded(tx)

    def test_account_check_before_debit(self):
        tx = request(self.signer)
        raw = tx.raw_tx
        tx.raw_tx = raw[:518] + raw[558:568] + raw[518:558] + raw[568:]
        self._assert_expanded(tx)

    def test_sdk_reordering_within_writable_keys_preserves_payee(self):
        tx = request(self.signer)
        # Swap the two user keys, updating every reference atomically.
        raw = bytearray(tx.raw_tx)
        raw[69:101], raw[101:133] = raw[101:133], raw[69:101]
        for pos in (524, 525, 561, 571):
            self.assertIn(raw[pos], (2, 3))
            raw[pos] = 5 - raw[pos]
        tx.raw_tx = bytes(raw)
        with Trace(self.client) as trace:
            result = self.client.call(tx)
        self._verify(result, tx)
        self.assertEqual(trace.codes, [OTHER, SIGN])
        self._assert_page(trace.screens[0], "SOLANA: RAYDIUM CPMM", [
            "Pay 0.5 WSOL", "Receive at least 70 USDC", "To my account"])
