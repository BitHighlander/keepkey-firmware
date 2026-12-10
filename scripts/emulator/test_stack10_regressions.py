"""Stack 10 disclosure contract, using only the public test mnemonic."""
import os
import re

import common
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as types
from test_msg_ethereum_erc7730_runtime import Erc7730Harness, assert_failure


class TestStack10Disclosure(Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        variant = os.environ.get("KK_FIRMWARE_VARIANT")
        self.assertIn(variant, ("full", "bitcoin-only"))
        self.assertIn(self.client.features.firmware_variant,
                      ("EmulatorBTC", "KeepKeyBTC") if variant == "bitcoin-only"
                      else ("Emulator", "KeepKey"))
        if variant == "bitcoin-only":
            self.skipTest("Stack 10 EVM signing is absent from bitcoin-only")
        self.setup_mnemonic_nopin_nopassphrase()
        self.client.apply_policy("AdvancedMode", 1)

    def _tx(self, approve=False, amount=1, contract=b"\x42" * 20,
            recipient=b"\x24" * 20, **fields):
        data = bytes.fromhex("095ea7b3" if approve else "a9059cbb")
        data += b"\0" * 12 + recipient + amount.to_bytes(32, "big")
        tx = eth.EthereumSignTx(address_n=[0, 0], nonce=b"", gas_price=b"\x14",
                                gas_limit=b"\xea\x60", value=b"", to=contract,
                                chain_id=1, data_length=len(data),
                                data_initial_chunk=data)
        for key, value in fields.items():
            setattr(tx, key, value)
        return tx

    def _first_confirmation_pages(self):
        """The bodies of the first confirmation's pages, as the device drew
        them: its numbered continuation pages follow the first."""
        pages = []
        for _, title, body in self.confirmations.raw:
            if pages and not re.search(r" ([2-9]|[1-9][0-9]+)/[0-9]+$", title):
                break
            pages.append(body)
        return pages

    def _signed(self, tx, **kwargs):
        result, _, _, _ = self._walk(tx, **kwargs)
        self.assertIsInstance(result, eth.EthereumTxRequest)
        self.assertTrue(result.HasField("signature_r"))
        return result

    def _declines_sign_nothing(self, tx):
        """Decline each screen of the last walk in turn: no signature."""
        for button in range(1, len(self.screens) + 1):
            result, seen, _, _ = self._walk(tx, cancel_button=button)
            assert_failure(self, result, types.Failure_ActionCancelled,
                           "Signing cancelled by user")
            self.assertEqual(seen, button)

    def _assert_standard_call_needs_no_advanced_mode(self):
        """A canonical transfer() is reviewed in full either way: same exact
        screens and signature, no raw-data or NOT VERIFIED screen."""
        for adv in (1, 0):
            self.client.apply_policy("AdvancedMode", adv)
            signed = self._signed(self._tx())
            self.assertEqual(self._first_pages(), [
                ("Send", "Unknown token contract 0x" + "42" * 20 +
                 "\nSend 1 base units to 0x" + "24" * 20 + "?"),
                ("Transaction", "Send the tokens from your wallet, paying up "
                 "to 1200000 Wei for gas?")])
            if adv:
                reference = signed
        self.assertEqual((signed.signature_r, signed.signature_s),
                         (reference.signature_r, reference.signature_s))
        self._declines_sign_nothing(self._tx())

    def test_exact_raw_values_contract_and_counterparty(self):
        for approve in (False, True):
            # An allowance of 2^255 or more reads UNLIMITED, so the largest
            # exact approval is one below it.
            for amount in (0, 1,
                           (1 << 255) - 1 if approve else (1 << 256) - 1):
                self._signed(self._tx(approve, amount))
                title, body = self._first_pages()[0]
                self.assertEqual(title, "Approve" if approve else "Send")
                expected = "Unknown token contract 0x" + "42" * 20 + "\n"
                expected += ("Allow 0x" + "24" * 20 + " amount or token ID: " +
                             str(amount) + "?" if approve else
                             "Send " + str(amount) + " base units to 0x" +
                             "24" * 20 + "?")
                self.assertEqual(body, expected)
                pages = self._first_confirmation_pages()
                if amount > 10 ** 20:
                    # A page break never lands inside the number.
                    self.assertEqual(
                        len([p for p in pages if str(amount) in p]), 1)
                # The review states every argument: no raw-data screen.
                self.assertEqual([t for t, _ in self._first_pages()],
                                 [title, "Transaction"])
        # 2^255 is UNLIMITED for the warning too: it comes first, then the
        # approve screen states the allowance as UNLIMITED.
        self._signed(self._tx(True, 1 << 255))
        pages = self._first_pages()
        self.assertTrue(pages[0][1].startswith(
            "Allow 0x" + "24" * 20 + " to spend ALL your"), pages[0])
        self.assertIn(
            ("Approve",
             "Unknown token contract 0x" + "42" * 20 + "\nAllow 0x" + "24" * 20 +
             " to withdraw up to UNLIMITED?"), pages)

    def test_padded_zero_value_keeps_exact_token_review(self):
        for approve in (False, True):
            reference = self._signed(self._tx(approve))
            expected = self._first_pages()[0]
            for zero in (b"\0", b"\0" * 32):
                signed = self._signed(self._tx(approve, value=zero))
                self.assertEqual(self._first_pages()[0], expected)
                self.assertEqual(signed.signature_r, reference.signature_r)
                self.assertEqual(signed.signature_s, reference.signature_s)

    def test_noncanonical_transfers_keep_advanced_raw_fallback(self):
        canonical = self._tx()
        data = canonical.data_initial_chunk
        for representation in ("split", "trailing", "streamed_trailing",
                               "dirty_address"):
            tx = self._tx()
            arguments = None
            if representation == "split":
                tx.data_initial_chunk = data[:4]
                arguments = data[4:]
            elif representation == "trailing":
                tx.data_initial_chunk = data + b"\0"
                tx.data_length += 1
            elif representation == "streamed_trailing":
                tx.data_length += 1
                arguments = b"\0"
            else:
                tx.data_initial_chunk = data[:4] + b"\1" + data[5:]
            self.client.apply_policy("AdvancedMode", 1)
            reference = self._signed(tx, arguments=arguments)
            advanced = list(self._first_pages())
            title, body = advanced[0]
            self.assertEqual(title, "Send")
            self.assertIn("0x" + "42" * 20, body)
            self.assertNotIn("Unknown token contract", body)
            self.assertTrue(any("data" in t.lower() for t, _ in self.screens))
            self.client.apply_policy("AdvancedMode", 0)
            result, buttons, _, _ = self._walk(tx, arguments=arguments)
            if representation in ("split", "streamed_trailing"):
                # A first chunk shorter than min(data_total, 132) is refused:
                # only the payment screen, no warning and no signature.
                assert_failure(self, result, types.Failure_SyntaxError,
                               "Data arrived in a shape the device will not "
                               "sign")
                self.assertEqual(buttons, 1)
                self.assertEqual(self.screens, [advanced[0]])
                continue
            self.assertTrue(result.HasField("signature_r"))
            self.assertEqual((result.signature_r, result.signature_s),
                             (reference.signature_r, reference.signature_s))
            self.assertEqual(self._first_pages(), advanced[:1] + [
                ("NOT VERIFIED", "Nobody has checked what this transaction "
                 "does. It can take your funds."),
                ("Unverified Call", "To 0x" + "42" * 20),
                ("Unverified Call", "Selector 0xA9059CBB\nData %d bytes\n"
                 "Value 0 Wei" % tx.data_length),
            ] + advanced[1:])
            self._declines_sign_nothing(tx)

    def test_contract_substitution_changes_review_and_signature(self):
        first = self._signed(self._tx())
        first_body = self._first_pages()[0][1]
        second = self._signed(self._tx(contract=b"\x43" * 20))
        second_body = self._first_pages()[0][1]
        self.assertNotEqual(first_body, second_body)
        self.assertIn("0x" + "43" * 20, second_body)
        self.assertNotEqual(first.signature_r, second.signature_r)

    def test_transfer_account_keeps_raw_review_and_recipient_binding(self):
        self.client.apply_policy("ShapeShift", 1)
        path = [0x8000002c, 0x8000003c, 0x80000001, 0, 0]
        recipient = self.client.ethereum_get_address(path)
        tx = self._tx(recipient=recipient, address_type=types.TRANSFER)
        tx.to_address_n.extend(path)
        self._signed(tx)
        title, body = self._first_pages()[0]
        self.assertEqual(title, "Transfer")
        self.assertIn("Unknown token contract 0x" + "42" * 20, body)
        self.assertIn("Send 1 base units to 0x", body)
        self.assertIn(recipient.hex(), body.lower())
        wrong = self._tx(address_type=types.TRANSFER)
        wrong.to_address_n.extend(path)
        result, buttons, _, _ = self._walk(wrong)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(buttons, 0)

    def test_transfer_account_padded_zero_keeps_contract_review(self):
        self.client.apply_policy("ShapeShift", 1)
        path = [0x8000002c, 0x8000003c, 0x80000001, 0, 0]
        recipient = self.client.ethereum_get_address(path)
        reference = self._tx(amount=0, recipient=recipient,
                             address_type=types.TRANSFER)
        reference.to_address_n.extend(path)
        signed_reference = self._signed(reference)
        expected_review = self._first_pages()[0]
        self.assertIn("Unknown token contract", expected_review[1])
        for value in (b"\0", b"\0" * 32):
            tx = self._tx(amount=0, recipient=recipient, value=value,
                          address_type=types.TRANSFER)
            tx.to_address_n.extend(path)
            signed = self._signed(tx)
            self.assertEqual(self._first_pages()[0], expected_review)
            self.assertEqual(signed.signature_r, signed_reference.signature_r)
            self.assertEqual(signed.signature_s, signed_reference.signature_s)

    def test_transfer_account_rejects_noncanonical_total_length(self):
        self.client.apply_policy("ShapeShift", 1)
        path = [0x8000002c, 0x8000003c, 0x80000001, 0, 0]
        recipient = self.client.ethereum_get_address(path)
        dai = bytes.fromhex("6b175474e89094c44da98b954eedeac495271d0f")
        for contract in (b"\x42" * 20, dai):
            canonical = self._tx(contract=contract, recipient=recipient,
                                 address_type=types.TRANSFER)
            canonical.to_address_n.extend(path)
            reference = self._signed(canonical)
            self.assertIn("DAI" if contract == dai else "Unknown token contract",
                          self._first_pages()[0][1])
            for representation in ("trailing", "streamed_trailing", "short",
                                   "zero", "absent"):
                tx = eth.EthereumSignTx()
                tx.CopyFrom(canonical)
                arguments = None
                if representation == "trailing":
                    tx.data_initial_chunk += b"\0"
                    tx.data_length = 69
                elif representation == "streamed_trailing":
                    tx.data_length = 69
                    arguments = b"\0"
                elif representation == "short":
                    tx.data_length = 67
                elif representation == "zero":
                    tx.data_length = 0
                else:
                    tx.ClearField("data_length")
                with self.subTest(contract=contract.hex(), shape=representation):
                    result, buttons, _, _ = self._walk(tx, arguments=arguments)
                    self.assertIsInstance(result, proto.Failure)
                    self.assertEqual(buttons, 0)
                    retried = self._signed(canonical)
                    self.assertEqual(retried.signature_r, reference.signature_r)
                    self.assertEqual(retried.signature_s, reference.signature_s)

    def test_cancel_every_disclosure_page_then_retry(self):
        tx = self._tx(approve=True, amount=(1 << 256) - 2)
        baseline = self._signed(tx)
        count = len(self.screens)
        self.assertGreater(count, 3)
        for button in range(1, count + 1):
            result, seen, _, _ = self._walk(tx, cancel_button=button)
            self.assertIsInstance(result, proto.Failure)
            self.assertEqual(result.code, types.Failure_ActionCancelled)
            self.assertEqual(seen, button)
            retried = self._signed(tx)
            self.assertEqual(retried.signature_r, baseline.signature_r)
            self.assertEqual(retried.signature_s, baseline.signature_s)

    def test_unlimited_approval_warns_and_raw_signing_requires_advanced_mode(self):
        tx = self._tx(True, (1 << 256) - 1)
        # Unlimited approvals are allowed after the explicit warning. Pin its
        # spender and unknown token contract, and prove it cannot be bypassed
        # by declining the first screen.
        self._signed(tx)
        self.assertEqual(self._first_pages()[0], (
            "UNLIMITED approval", "Allow 0x" + "24" * 20 +
            " to spend ALL your 0x" + "42" * 20))
        result, buttons, _, _ = self._walk(tx, cancel_button=1)
        assert_failure(self, result, types.Failure_ActionCancelled,
                       "Signing cancelled by user")
        self.assertEqual(buttons, 1)
        self._assert_standard_call_needs_no_advanced_mode()

    def test_unlimited_approval_is_reviewed_and_disabled_advanced_mode_still_refuses(self):
        # D-010: an unlimited approve() is reviewed on screen and signed, not
        # refused (it was refused before 7.16).
        result, buttons, _, _ = self._walk(self._tx(True, (1 << 256) - 1))
        self.assertIsInstance(result, eth.EthereumTxRequest)
        self.assertTrue(result.HasField("signature_r"))
        self.assertGreater(buttons, 0)
        self._assert_standard_call_needs_no_advanced_mode()
