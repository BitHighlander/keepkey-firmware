"""Offline QA of the device runner. No HTTP or device is opened."""
import copy
import json
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

import device_test as host


DATA = host.ROOT / "deps/python-keepkey/tests/fixtures/near-1click.json"
ACCOUNT = "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"
DEADLINE = "2026-12-16T04:15:05.000Z"


class HostChecks(unittest.TestCase):
    def setUp(self):
        self.fixtures = json.loads(DATA.read_text())
        self.order = host.order_for("eth", ACCOUNT, DEADLINE)
        self.reply = self.fixtures["eth"]
        self.proof = host.verify_quote(self.reply, self.order)

    def test_status_normalizes_only_omitted_defaults(self):
        for asset, reply in self.fixtures.items():
            order = host.order_for(asset, ACCOUNT, DEADLINE)
            proof = host.verify_quote(reply, order)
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
        bad = dict(self.reply, signature=self.fixtures["usdt"]["signature"])
        with self.assertRaises(host.Refused):
            host.verify_quote(bad, self.order)
        with self.assertRaises(host.Refused):
            json.loads('{"quote":1,"quote":2}', object_pairs_hook=host.unique)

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
            with patch.dict(status, quoteResponse=self.fixtures["usdt"]), self.assertRaises(host.Refused):
                pending()
            with self.assertRaises(host.Refused):
                host.check_pending(self.order, self.reply, self.proof, started - 60)
            clock.now.return_value += host.timedelta(seconds=60)
            with self.assertRaises(host.Refused):
                pending()

    def test_mismatched_firmware_and_reply_are_terminal(self):
        revision = b"a" * 40
        payload = b"NEAR 1CLICK / ETHEREUM" + revision
        image = b"KPKY" + len(payload).to_bytes(4, "little") + bytes(248) + payload
        features = host.proto.Features(major_version=7, minor_version=17, patch_version=0,
                                       revision=revision, capabilities=[37],
                                       firmware_hash=host.hashlib.sha256(image).digest())
        host.check_image(features, image)
        with self.assertRaises(host.Refused):
            host.check_image(features, image[:-1] + b"b")
        del features.capabilities[:]
        with self.assertRaises(host.Refused):
            host.check_image(features, image)
        client = Mock()
        tx = host.payment("eth", self.reply["quote"]["depositAddress"], False)
        with self.assertRaises(host.Refused):
            host.review(client, tx, *self.proof, "sign")
        client.ethereum_sign_near_deposit.assert_called_once()
        client.ethereum_sign_tx.assert_not_called()


if __name__ == "__main__":
    unittest.main()
