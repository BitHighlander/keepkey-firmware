"""THORChain / Maya swap memos on the BTC OP_RETURN and Cosmos send paths.

Runs against a blank-flash emulator (see scripts/emulator/run.sh); the memos
are real swap memos with checksum-valid addresses, the BTC input is the
fixture transaction used by the other OP_RETURN tests.
"""
from binascii import unhexlify

import common
import keepkeylib.messages_pb2 as proto
import keepkeylib.messages_cosmos_pb2 as cosmos_proto
import keepkeylib.types_pb2 as proto_types
from keepkeylib.tools import parse_path

MAYA_DEST = "maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm"
THOR_BTC_DEST = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
ATOM_FROM = "cosmos15cenya0tr7nm3tz2wn3h3zwkht2rxrq7q7h3dj"
ATOM_TO = "cosmos18vhdczjut44gpsy804crfhnd5nq003nz0nf20v"
PREV = unhexlify("d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882")


def make_send(from_address, to_address, amount):
    return {"type": "cosmos-sdk/MsgSend", "value": {
        "from_address": from_address, "to_address": to_address,
        "amount": [{"denom": "uatom", "amount": str(amount)}]}}


class TestCosmosMemos(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.setup_mnemonic_nopin_nopassphrase()

    def capture(self):
        screens = []
        original = self.client.callback_ButtonRequest

        def grab(msg):
            screens.append(tuple(self.client.debug.read_confirm_text()[:2]))
            return original(msg)

        self.client.callback_ButtonRequest = grab
        self.addCleanup(setattr, self.client, "callback_ButtonRequest", original)
        return screens

    def assert_destination(self, screens, title, expected):
        body = "".join(b for t, b in screens if t.startswith(title))
        self.assertEqual(body.split("Confirm to ")[1].split("Confirm limit ")[0], expected)

    def btc_memo(self, memo):
        screens = self.capture()
        inp = proto_types.TxInputType(address_n=[0], prev_hash=PREV, prev_index=0)
        out = proto_types.TxOutputType(op_return_data=memo, amount=0,
                                       script_type=proto_types.PAYTOOPRETURN)
        self.client.sign_tx("Bitcoin", [inp], [out])
        return screens

    def cosmos_memo(self, memo):
        screens = self.capture()
        sig = self.client.cosmos_sign_tx(
            address_n=parse_path("m/44'/118'/0'/0/0"), account_number=19637,
            chain_id="cosmoshub-4", fee=5000, gas=200000,
            msgs=[make_send(ATOM_FROM, ATOM_TO, 8675309)], memo=memo, sequence=3)
        send = "".join(b for t, b in screens if not t)
        self.assertEqual(send, "Send 8.675309 ATOM to\n" + ATOM_TO)
        return screens, sig

    # Row 33: a memo that names a Maya-only chain is shown as Maya.
    def test_btc_maya_only_memo_is_titled_mayachain(self):
        screens = self.btc_memo(
            ("=:MAYA.CACAO:%s:0:kk:30" % MAYA_DEST).encode())
        titles = {t for t, _ in screens}
        self.assertIn("Mayachain swap", titles)
        self.assertNotIn("Thorchain swap", titles)
        text = "\n".join(b for _, b in screens)
        self.assertIn("asset CACAO", text)
        self.assert_destination(screens, "Mayachain swap", MAYA_DEST)

    # A BTC.BTC memo exists on both networks: the bytes cannot say which.
    def test_btc_shared_chain_memo_keeps_thorchain_title(self):
        screens = self.btc_memo(
            ("=:BTC.BTC:%s:0/1/0:kk:30" % THOR_BTC_DEST).encode())
        self.assertIn("Thorchain swap", {t for t, _ in screens})
        self.assertNotIn("Mayachain swap", {t for t, _ in screens})
        self.assert_destination(screens, "Thorchain swap", THOR_BTC_DEST)

    # Row 35: the Cosmos Hub send to a THORChain inbound shows the swap fields.
    def test_cosmos_send_swap_memo_is_parsed(self):
        memo = "=:BTC.BTC:%s:0/1/0:kk:30" % THOR_BTC_DEST
        screens, sig = self.cosmos_memo(memo)
        titles = [t for t, _ in screens]
        self.assertIn("Thorchain swap", titles)
        self.assertNotIn("Memo", titles)
        text = "\n".join(b for _, b in screens)
        self.assertIn("asset BTC", text)
        self.assert_destination(screens, "Thorchain swap", THOR_BTC_DEST)
        self.assertEqual(len(sig.signature), 64)

    def test_cosmos_send_maya_only_memo_is_titled_mayachain(self):
        screens, _ = self.cosmos_memo("=:MAYA.CACAO:%s" % MAYA_DEST)
        titles = {t for t, _ in screens}
        self.assertIn("Mayachain swap", titles)
        self.assertNotIn("Thorchain swap", titles)
        self.assertIn("Confirm to " + MAYA_DEST + "Limit field omitted",
                      "".join(b for t, b in screens if t.startswith("Mayachain swap")))

    # Anything that is not a swap memo keeps the raw Memo page.
    def test_cosmos_send_plain_memo_stays_raw(self):
        screens, _ = self.cosmos_memo("test memo")
        self.assertIn("Memo", [t for t, _ in screens])
        self.assertNotIn("Thorchain swap", [t for t, _ in screens])

    # A memo the parser rejects (bad fee) falls back to the raw page, so the
    # bytes are still shown in full.
    def test_cosmos_send_unparseable_swap_memo_stays_raw(self):
        memo = "=:BTC.BTC:%s:0:kk:notanumber" % THOR_BTC_DEST
        screens, _ = self.cosmos_memo(memo)
        self.assertIn("Memo", [t for t, _ in screens])
        self.assertIn(memo, "".join(b for t, b in screens if t.startswith("Memo")))

    # Refusing a parsed memo screen aborts the signature and does not re-ask
    # the same bytes on a raw Memo screen.
    def test_cosmos_send_refused_swap_memo_signs_nothing(self):
        memo = "=:BTC.BTC:%s:0/1/0:kk:30" % THOR_BTC_DEST
        msg = cosmos_proto.CosmosSignTx(
            address_n=parse_path("m/44'/118'/0'/0/0"), account_number=19637,
            chain_id="cosmoshub-4", fee_amount=5000, gas=200000, memo=memo,
            sequence=3, msg_count=1)
        resp = self.client.call_raw(msg)
        resp = self.client.call_raw(cosmos_proto.CosmosMsgAck(
            send=cosmos_proto.CosmosMsgSend(
                from_address=ATOM_FROM, to_address=ATOM_TO, amount=8675309)))
        titles = []
        for _ in range(20):
            if not isinstance(resp, proto.ButtonRequest):
                break
            titles.append(self.client.debug.read_confirm_text()[0])
            if titles[-1] == "Thorchain swap":
                self.client.debug.press_no()
                resp = self.client.call_raw(proto.ButtonAck())
                break
            self.client.debug.press_yes()
            resp = self.client.call_raw(proto.ButtonAck())
        self.assertIsInstance(resp, proto.Failure)
        self.assertEqual(resp.code, proto_types.Failure_ActionCancelled)
        self.assertNotIn("Memo", titles)
