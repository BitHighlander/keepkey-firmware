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
                ("quote", "amountIn", "10"), ("quote", "minAmountOut", "1"),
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
