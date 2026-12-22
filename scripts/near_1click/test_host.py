"""Offline QA of the device runner. No HTTP or device is opened."""
import copy
import json
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

import device_test as host


DATA = host.ROOT / "deps/python-keepkey/tests/fixtures/near-swap-orders.json"
REQUEST = ("dry", "swapType", "slippageTolerance", "originAsset", "depositType",
           "destinationAsset", "amount", "refundTo", "refundType", "recipient", "recipientType")


def envelope(sample):
    # Reconstruct provider defaults outside the signed projection.
    quote = sample["terms"].copy()
    order = {key: quote.pop(key) for key in REQUEST}
    issued = quote.pop("timestamp")
    order["deadline"] = (host.timestamp(issued) + host.timedelta(minutes=15)).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z")
    request = dict(order, depositMode="SIMPLE", confidentiality="public",
                   appFees=[], insured=False, quoteWaitingTimeMs=0)
    signature = host.tools.b58encode(bytes.fromhex(sample["signature"]))
    return order, dict(quote=quote, quoteRequest=request, timestamp=issued,
                       signature="ed25519:" + signature)


class HostChecks(unittest.TestCase):
    def setUp(self):
        self.fixtures = json.loads(DATA.read_text())
        self.order, self.reply = envelope(self.fixtures["eth-zec"])
        self.proof = host.verify_quote(self.reply, self.order)

    def test_status_normalizes_only_omitted_defaults(self):
        for sample in self.fixtures.values():
            # Signed referrals use 3% slippage, outside this runner's 1% policy.
            if "referral" in sample["terms"]:
                continue
            order, reply = envelope(sample)
            proof = host.verify_quote(reply, order)
            self.assertEqual(proof[0], host.canonical(sample["terms"]))
            status = copy.deepcopy(reply)
            request = status["quoteRequest"]
            del request["insured"], request["quoteWaitingTimeMs"]
            request.update(referral=None, virtualChainRecipient=None, virtualChainRefundRecipient=None)
            self.assertEqual(host.verify_quote(status, order), proof)
            self.assertEqual(json.loads(proof[0])["deadline"], reply["quote"]["deadline"])
            self.assertNotEqual(order["deadline"], reply["quote"]["deadline"])

    def test_refuses_tampering_and_unexpected_options(self):
        for group, key, value in (
                ("quote", "withdrawFee", "1"), ("quote", "depositMemo", "memo"),
                ("quote", "depositAddress", "0x" + "12"*20),
                ("quoteRequest", "appFees", [{}]), ("quoteRequest", "depositMode", "MEMO"),
                ("quoteRequest", "insured", True), ("quoteRequest", "dry", 0),
                ("quoteRequest", "refundTo", "0x" + "11"*20),
                ("quoteRequest", "recipient", "0x" + "11"*20),
                ("quoteRequest", "deadline", "2026-12-16T04:16:05.000Z")):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.reply)
                bad[group][key] = value
                with self.assertRaises(host.Refused):
                    host.verify_quote(bad, self.order)
        # The signature covers these too. Each is refused by its own check.
        for key, value in (("amountIn", "10"), ("minAmountOut", "1"),
                           ("refundFee", self.order["amount"])):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.reply)
                bad["quote"][key] = value
                with self.assertRaisesRegex(host.Refused, "Unexpected quote economics"):
                    host.verify_quote(bad, self.order)
        for key in ("timestamp", "timeWhenInactive"):
            with self.subTest(order=key):
                bad = copy.deepcopy(self.reply)
                # The issue time at the inactive time, or inactive after the deadline.
                if key == "timestamp":
                    bad["timestamp"] = bad["quote"]["timeWhenInactive"]
                else:
                    later = host.timestamp(bad["quote"]["deadline"]) + host.timedelta(seconds=1)
                    bad["quote"]["timeWhenInactive"] = later.strftime("%Y-%m-%dT%H:%M:%S.000Z")
                with self.assertRaisesRegex(host.Refused, "Inconsistent signed times"):
                    host.verify_quote(bad, self.order)
        bad = dict(self.reply, signature=envelope(self.fixtures["usdttrx-eth"])[1]["signature"])
        with self.assertRaises(host.Refused):
            host.verify_quote(bad, self.order)
        with self.assertRaises(host.Refused):
            json.loads('{"quote":1,"quote":2}', object_pairs_hook=host.unique)

    def test_short_signature_is_rejected_before_verification(self):
        short = host.tools.b58encode(self.proof[1][1:])
        with self.assertRaisesRegex(host.Refused, "Bad signature length"):
            host.verify_quote(dict(self.reply, signature="ed25519:" + short), self.order)

    def test_signing_requires_matched_payment_capability(self):
        client = Mock(features=host.proto.Features(capabilities=[38]))
        with patch.object(host, "address") as address, patch("builtins.input", return_value=""), \
                self.assertRaisesRegex(host.Refused, "capability 39"):
            host.run_trial(client, "eth", "zec")
        address.assert_not_called()
        for source in ("btc", "usdtton"):
            with patch.object(host, "address") as address, patch("builtins.input", return_value=""):
                host.run_trial(client, source, "eth")
            self.assertEqual(address.call_count, 2)

    def test_activity_during_review_prevents_payment(self):
        client = Mock(features=host.proto.Features(capabilities=[38, 39]))
        client.call.return_value = Mock(signature_r=bytes(32), signature_s=bytes(32))
        details = dict(depositedAmount=None, originChainTxHashes=[], nearTxHashes=[],
                       destinationChainTxHashes=[], intentHashes=[])
        status = dict(status="PENDING_DEPOSIT", quoteResponse=self.reply, swapDetails=details)
        client.near_swap_order.side_effect = lambda *args: details.update(depositedAmount="1")
        addresses = [self.order["refundTo"], self.order["recipient"]]
        with patch.object(host, "address", side_effect=addresses), \
                patch("builtins.input", return_value="QUOTE"), \
                patch.object(host, "exchange", side_effect=[self.reply, status, status]), \
                patch.object(host, "datetime") as clock, patch.object(host, "payment") as payment:
            clock.strptime.side_effect = datetime.strptime
            clock.now.return_value = host.timestamp(self.reply["timestamp"])
            with self.assertRaisesRegex(host.Refused, "Order already has activity"):
                host.run_trial(client, "eth", "zec")
        client.near_swap_order.assert_called_once()
        payment.assert_not_called()
        client.call.assert_not_called()
        client.init_device.assert_called_once()

    def test_consumed_expired_or_changed_orders_fail(self):
        status = dict(status="PENDING_DEPOSIT", quoteResponse=self.reply,
                      swapDetails=dict(depositedAmount=None, originChainTxHashes=[],
                                       nearTxHashes=[], destinationChainTxHashes=[], intentHashes=[]))
        with patch.object(host, "exchange", return_value=status), patch.object(host, "datetime") as clock:
            clock.strptime.side_effect = datetime.strptime
            clock.now.return_value = host.timestamp(self.reply["timestamp"])
            started = host.time.monotonic()
            def pending():
                host.check_pending(self.order, self.reply, self.proof, started)

            pending()
            with patch.dict(status, status="SUCCESS"), self.assertRaises(host.Refused):
                pending()
            with patch.dict(status["swapDetails"], depositedAmount="1"), self.assertRaises(host.Refused):
                pending()
            changed = (self.proof[0], bytes(64))
            with self.assertRaisesRegex(host.Refused, "Order proof changed"):
                host.check_pending(self.order, self.reply, changed, started)
            with self.assertRaises(host.Refused):
                host.check_pending(self.order, self.reply, self.proof, started - 601)
            clock.now.return_value += host.timedelta(seconds=601)
            with self.assertRaises(host.Refused):
                pending()

    def test_fresh_quote_past_any_deadline_has_expired(self):
        started = host.time.monotonic()
        issued = host.timestamp(self.reply["timestamp"])
        with patch.object(host, "datetime") as clock:
            clock.strptime.side_effect = datetime.strptime
            clock.now.return_value = issued + host.timedelta(seconds=1)
            host.require_fresh(self.order, self.reply, started)
            past = issued.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            for group, key in ((None, "deadline"), ("quote", "deadline"),
                               ("quote", "timeWhenInactive")):
                with self.subTest(group=group, key=key):
                    order, reply = copy.deepcopy(self.order), copy.deepcopy(self.reply)
                    (reply[group] if group else order)[key] = past
                    with self.assertRaisesRegex(host.Refused, "Quote has expired"):
                        host.require_fresh(order, reply, started)

    def test_only_a_complete_signature_passes(self):
        from keepkeylib import messages_ethereum_pb2 as eth, messages_ripple_pb2 as xrp
        from keepkeylib import messages_solana_pb2 as sol, messages_ton_pb2 as ton
        from keepkeylib import messages_tron_pb2 as trx
        evm = dict(signature_v=27, signature_r=bytes(32), signature_s=bytes(32))
        # TRON signs raw_data and returns only the signature.
        der = b"\x30\x44" + (b"\x02\x20" + b"\x01" * 32) * 2
        complete = (("eth", eth.EthereumTxRequest(**evm)),
                    ("usdcsol", sol.SolanaSignedTx(signature=bytes(64))),
                    ("ton", ton.TonSignedTx(signature=bytes(64))),
                    ("trx", trx.TronSignedTx(signature=bytes(65))),
                    ("usdttrx", trx.TronSignedTx(signature=bytes(65))),
                    ("xrp", xrp.RippleSignedTx(signature=der, serialized_tx=b"\x12")))
        for source, reply in complete:
            with self.subTest(source=source):
                host.check_signature(source, reply)
        incomplete = (
            ("eth", eth.EthereumTxRequest(signature_r=bytes(32), signature_s=bytes(32))),
            ("eth", eth.EthereumTxRequest(data_length=4, **evm)),
            ("eth", sol.SolanaSignedTx(signature=bytes(64))),
            ("sol", sol.SolanaSignedTx(signature=bytes(1))),
            ("sol", ton.TonSignedTx(signature=bytes(64))),
            ("ton", ton.TonSignedTx(signature=bytes(63))),
            ("trx", trx.TronSignedTx(signature=bytes(64))),
            ("xrp", xrp.RippleSignedTx(serialized_tx=b"\x12")),
            ("xrp", xrp.RippleSignedTx(signature=der)),
            ("xrp", xrp.RippleSignedTx(signature=b"\x30", serialized_tx=b"\x12")),
            ("xrp", xrp.RippleSignedTx(signature=bytes(71), serialized_tx=b"\x12")),
            ("xrp", xrp.RippleSignedTx(signature=der[:-1], serialized_tx=b"\x12")),
            ("xrp", xrp.RippleSignedTx(signature=b"\x30\x22" + der[2:36],
                                       serialized_tx=b"\x12")),  # one INTEGER
            ("xrp", xrp.RippleSignedTx(signature=der + b"\x00", serialized_tx=b"\x12")))
        for source, reply in incomplete:
            with self.subTest(source=source, reply=reply):
                with self.assertRaises(host.Refused):
                    host.check_signature(source, reply)

    def test_mismatched_firmware_is_terminal(self):
        revision = b"a" * 40
        payload = b"NEAR 1CLICK" + revision
        image = b"KPKY" + len(payload).to_bytes(4, "little") + bytes(248) + payload
        features = host.proto.Features(major_version=7, minor_version=17, patch_version=0,
                                       revision=revision, capabilities=[38],
                                       firmware_hash=host.hashlib.sha256(image).digest())
        host.check_image(features, image)
        features.firmware_hash = bytes(32)
        with self.assertRaises(host.Refused):
            host.check_image(features, image)
        features.firmware_hash = host.hashlib.sha256(image).digest()
        features.revision = b"b" * 40
        with self.assertRaises(host.Refused):
            host.check_image(features, image)
        features.revision = revision
        del features.capabilities[:]
        with self.assertRaises(host.Refused):
            host.check_image(features, image)


if __name__ == "__main__":
    unittest.main()
