"""Block 6 settlement review regressions; run against an isolated full-feature
emulator whose test root is the public one below (KK_CLEARSIGN_TEST_ROOT).

PYTHONPATH must include deps/python-keepkey and deps/python-keepkey/tests.
Uses only the "abandon" test mnemonic and public test keys.

p1.2 / p1.3: a Seaport definition that omits offer[] (an authoring mistake
under KeepKey's root, or a runtime signer) made the device's own screen read
"Order summary | You give: Nothing | You receive: 0.5534078319 ETH" while the
order gave away the NFT. The device now never says an order gives nothing,
and only a KeepKey-certified definition gets the neutral title.

evm-decode.1: an ERC-20 item naming 0xEeee...EEeE, the token table's mainnet
"ETH" sentinel, read "1 ETH" on its amount page; so did one naming 0x0, the
definition's native alias. Both are refused. So is 0x0 on an item whose
TYPE word is not exactly 0 (256 read as the native coin), and a second TYPE
in one item (a zero word marked TYPE before the amounts, the real ERC-20
type after them).
"""

import os
import re
import unittest

import common
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib.erc7730_compiler import EXTENDED_CAPABILITIES
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import types_pb2 as types
from test_msg_ethereum_erc7730_bridges import TEST_ROOT, certified_envelope
from test_msg_ethereum_erc7730_runtime import Erc7730Harness, assert_failure
import test_msg_ethereum_erc7730_settlement as settlement

SUMMARY = "Order summary"
UNREAD = "Some outgoing items are not listed."
NOT_LISTED = "+ items not listed here"
LISTING = settlement.MAINNET[0]
LISTING_BODY = settlement._expected(LISTING)[1]
# What the listing pays this wallet, as the device shows it.
RECEIVED = LISTING_BODY.split("You receive:\n", 1)[1]


def without_offer():
    """The settlement definition with offer[] left out."""
    descriptor = settlement.seaport_descriptor()
    fields = descriptor["display"]["formats"][settlement.ORDER_FORMAT]["fields"]
    fields[:] = [f for f in fields if f["path"] != "offer.[]"]
    return descriptor


class TestBlock06Settlement(Erc7730Harness, common.KeepKeyTest):
    _start = settlement.TestMsgEthereumErc7730Settlement._start
    _sign = settlement.TestMsgEthereumErc7730Settlement._sign
    _settlement_of = settlement.TestMsgEthereumErc7730Settlement._settlement_of

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_firmware("7.17.0")
        self.requires_release_capability("erc7730-typed-settlement")
        self.requires_structured_eip712()
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 1)

    def _certified(self, doc, descriptor):
        """`doc` signed with `descriptor` certified by the test root
        (AdvancedMode off): the settlement screens, after checking the
        signature equals plain streaming's."""
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != TEST_ROOT:
            raise unittest.SkipTest("requires emulator-only test root")
        self.client.apply_policy("AdvancedMode", 0)
        baseline, _, _, _ = self._walk(self._start(doc), doc=doc)
        self.assertIsInstance(baseline, eth.EthereumTypedDataSignature)
        program = erc7730_compiler.compile_eip712(
            descriptor, doc, capabilities=EXTENDED_CAPABILITIES)
        envelope = certified_envelope(program, doc["domain"]["chainId"])
        erc7730.preload(self.client, self._definition(program, envelope))
        self._drop_setup_screenshots()
        result, _, _, _ = self._walk(self._start(doc), envelope, doc)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature)
        self.assertEqual(result.signature, baseline.signature)
        titles = [title for title, _ in self.screens]
        self.assertIn("Verified by KeepKey", titles)
        return self._settlement_of(self._first_pages())

    def test_runtime_definition_without_offer_never_says_nothing(self):
        shown = self._settlement_of(self._sign(LISTING, without_offer()))
        self.assertEqual(shown, [("WARNING", "%s\nYou give:\n%s\nYou receive:\n%s"
                                  % (UNREAD, NOT_LISTED, RECEIVED))])

    def test_runtime_definition_is_never_an_order_summary(self):
        # The full definition on a real listing: the same body, which is calm
        # under KeepKey's root, carries the WARNING title on the runtime tier.
        shown = self._settlement_of(self._sign(LISTING))
        self.assertEqual(shown, [("WARNING", LISTING_BODY)])

    def test_certified_definition_without_offer_never_says_nothing(self):
        self.assertEqual(self._certified(LISTING, without_offer()),
                         [("WARNING", "%s\nYou give:\n%s\nYou receive:\n%s"
                           % (UNREAD, NOT_LISTED, RECEIVED))])

    def test_certified_definition_is_an_order_summary(self):
        # Control: the full certified definition stays neutral.
        self.assertEqual(
            self._certified(LISTING, settlement.seaport_descriptor()),
            [(SUMMARY, LISTING_BODY)])

    def _refused(self, doc, descriptor=None, eth_pages=()):
        """`doc` under the runtime-tier settlement definition (or
        `descriptor`): the device refuses a field, and the pages reading
        "1 ETH" are `eth_pages` (none by default)."""
        program = erc7730_compiler.compile_eip712(
            descriptor or settlement.seaport_descriptor(), doc,
            capabilities=EXTENDED_CAPABILITIES)
        self._load_signer()
        envelope = self._envelope(program, chain=1)
        erc7730.preload(self.client, self._definition(program, envelope))
        self._drop_setup_screenshots()
        result, _, _, _ = self._walk(self._start(doc), envelope, doc)
        assert_failure(self, result, types.Failure_SyntaxError,
                       "Unable to format ERC-7730 field")
        self.assertListEqual([text for _, text in self.screens
                              if re.search(r"\b1 +ETH\b", text)],
                             list(eth_pages), self.screens)

    def test_an_erc20_item_naming_the_native_placeholder_is_refused(self):
        self._refused(settlement._paid(
            LISTING, (1, settlement.EEEE, "1000000000000000000",
                      settlement.SIGNER)))
        # Control: WETH, the same amount, reads as WETH.
        pages = self._sign(settlement._paid(
            LISTING, (1, settlement.WETH, "1000000000000000000",
                      settlement.SIGNER)))
        self.assertIn("1 WETH", "\n".join(text for _, text in pages))

    def test_an_erc20_item_naming_the_zero_address_is_refused(self):
        # 0x0 is the definition's native alias: on an ERC-20 item it read
        # "Payment type: ERC-20 (1)", then "Payment amount: 1 ETH", with no
        # "Signer native alias" line, and the order signed.
        self._refused(settlement._paid(
            LISTING, (1, settlement.ZERO, "1000000000000000000",
                      settlement.SIGNER),
            (0, settlement.ZERO, "1000000000000000", settlement.SIGNER)))
        # Control: the native coin item, the same amount, reads as ETH.
        pages = self._sign(settlement._paid(
            LISTING, (0, settlement.ZERO, "1000000000000000000",
                      settlement.SIGNER)))
        self.assertIn("1 ETH", "\n".join(text for _, text in pages))

    def test_a_type_word_over_255_is_not_the_native_coin(self):
        # itemType as uint256: 256 has a low byte of 0, which read as the
        # native coin, so an item naming 0x0 read "1 ETH" and signed.
        doc = settlement._paid(
            LISTING, (256, settlement.ZERO, "1000000000000000000",
                      settlement.SIGNER),
            (0, settlement.ZERO, "1000000000000000", settlement.SIGNER))
        for name in ("OfferItem", "ConsiderationItem"):
            for member in doc["types"][name]:
                if member["name"] == "itemType":
                    member["type"] = "uint256"
        self._refused(doc)

    def test_a_second_item_type_is_refused(self):
        # A definition marks identifierOrCriteria (0) as the item's TYPE and
        # shows itemType (1, ERC-20), the real one, after the amounts: the
        # item read as the native coin, its 0x0 amounts "1 ETH", and the
        # order signed. The second TYPE is refused: the amounts were shown,
        # the type page is not, and nothing is signed.
        descriptor = settlement.seaport_descriptor()
        fields = None
        for field in descriptor["display"]["formats"][
                settlement.ORDER_FORMAT]["fields"]:
            if field["path"] == "consideration.[]":
                fields = field["fields"]
                fields[1]["params"] = {"settlement": "type"}
                fields.insert(3, fields.pop(0))
        self.assertIsNotNone(fields)
        self.assertEqual([f["path"] for f in fields],
                         ["identifierOrCriteria", "startAmount", "endAmount",
                          "itemType", "recipient"])
        self._refused(settlement._paid(
            LISTING, (1, settlement.ZERO, "1000000000000000000",
                      settlement.SIGNER),
            (0, settlement.ZERO, "1000000000000000", settlement.SIGNER)),
            descriptor,
            ["Payment amount:\n1 ETH", "Payment end amount:\n1 ETH"])
        self.assertFalse([text for _, text in self.screens
                          if text.startswith("Payment type:")], self.screens)


if __name__ == "__main__":
    unittest.main()
