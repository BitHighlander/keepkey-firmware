"""Magi (VSC) router swaps on the emulator: the custom_json id vsc.call is
decoded into what is sold, the least accepted back, the full recipient and any
referral, and anything off the template keeps the raw JSON screens.

The payload shapes are the ones on the Hive chain (block 112352217 and
112363341 for HBD->HIVE) and the shape crosschain-core builds for BTC with a
referral. The account is a synthetic test name, not the on-chain one.
"""
import json
import os
import struct

import common
from keepkeylib import messages_pb2 as proto
from keepkeylib import messages_hive_pb2 as hive
from keepkeylib import types_pb2 as types

HIVE_CHAIN_ID = bytes.fromhex("beeab0de" + "00" * 28)
ACTIVE_PATH = [0x80000030, 0x8000000d, 0x80000001, 0x80000000, 0x80000000]
ROUTER = "vsc1Brvi4YZHLkocYNAFd7Gf1JpsPjzNnv4i45"
BTC = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def string(s):
    s = s.encode() if isinstance(s, str) else s
    return varint(len(s)) + s


def custom_json_tx(account, op_id, json_text):
    op = (varint(18) + varint(1) + string(account) + varint(0) +
          string(op_id) + string(json_text))
    return struct.pack("<HII", 12345, 67890, 1700000000) + varint(1) + op + b"\x00"


def swap_json(caller, ain, aout, amount_in, min_out, recipient, extra=None,
              limit=None, token=None, contract=ROUTER):
    payload = {"type": "swap", "version": "1.0.0", "asset_in": ain,
               "asset_out": aout, "amount_in": amount_in,
               "min_amount_out": min_out, "recipient": recipient}
    payload.update(extra or {})
    body = {"net_id": "vsc-mainnet", "caller": "hive:" + caller,
            "contract_id": contract, "action": "execute",
            "payload": json.dumps(payload, separators=(",", ":")),
            "rc_limit": 1400,
            "intents": [{"type": "transfer.allow", "args": {
                "limit": limit, "token": token}}]}
    return json.dumps(body, separators=(",", ":"))


class TestMagiVscCall(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_firmware("7.15.0")
        self.requires_message("HiveSignOperations")
        self.setup_mnemonic_nopin_nopassphrase()
        self.record = os.environ.get("KK_REPLAY_OUT")

    def walk(self, tx, cancel=None):
        screens = []
        resp = self.client.call_raw(hive.HiveSignOperations(
            address_n=ACTIVE_PATH, serialized_tx=tx, chain_id=HIVE_CHAIN_ID))
        for index in range(100):
            if not isinstance(resp, proto.ButtonRequest):
                return resp, screens
            screens.append(self.client.debug.read_confirm_text())
            if index == cancel:
                self.client.debug.press_no()
            else:
                self.client.debug.press_yes()
            resp = self.client.call_raw(proto.ButtonAck())
        self.fail("confirmation did not terminate")

    def log(self, name, screens):
        if self.record:
            with open(self.record, "a") as f:
                f.write("## %s\n" % name)
                for title, body in screens:
                    f.write("- [%s] %s\n" % (title, body.replace("\n", " / ")))
                f.write("\n")

    def test_hbd_to_hive_on_chain_shape(self):
        j = swap_json("kkplayer", "HBD", "HIVE", "10000", "276198",
                      "hive:kkplayer", {"destination_chain": "HIVE"},
                      "10.000", "hbd")
        resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j))
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.log("HBD to HIVE, on-chain shape (destination_chain)", screens)
        titles = [t for t, _ in screens]
        self.assertEqual(titles[:2], ["Custom JSON Auth", "Custom JSON ID"])
        self.assertEqual(screens[2], ("Magi Swap", "Sell 10.000 HBD\nfrom @kkplayer\nRC limit 1400"))
        self.assertEqual(screens[3], ("Magi Minimum", "Receive at least\n276.198 HIVE\non HIVE"))
        self.assertEqual("".join(b for t, b in screens if t.startswith("Magi Recipient")),
                         "hive:kkplayer")
        self.assertNotIn("Custom JSON", titles[2:])

    def test_hive_to_btc_with_referral_shows_whole_address(self):
        j = swap_json("kkplayer", "hive", "btc", "100000", "6096", BTC,
                      {"beneficiary": "hive:sopadevs", "ref_bps": 100},
                      "100.000", "hive")
        resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j))
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.log("HIVE to BTC with referral", screens)
        self.assertEqual(screens[2], ("Magi Swap", "Sell 100.000 HIVE\nfrom @kkplayer\nRC limit 1400"))
        self.assertEqual(screens[3], ("Magi Minimum", "Receive at least\n0.00006096 BTC"))
        self.assertEqual("".join(b for t, b in screens if t.startswith("Magi Recipient")), BTC)
        self.assertEqual(screens[-2], ("Magi Referral", "Referral fee 100 bps\nto hive:sopadevs"))

    def test_off_template_keeps_raw_json(self):
        # intents limit disagrees with amount_in: not decoded, raw JSON shown
        j = swap_json("kkplayer", "hive", "btc", "100000", "6096", BTC, None,
                      "900.000", "hive")
        resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j))
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.log("Off template (limit 900 vs amount 100)", screens)
        self.assertFalse(any(t.startswith("Magi") for t, _ in screens))
        raw = "".join(b for t, b in screens
                      if t.startswith("Custom JSON") and not t.startswith("Custom JSON ID")
                      and not t.startswith("Custom JSON Auth"))
        self.assertEqual(raw, j.replace("\\", "\\x5C").replace(" ", "\\x20"))
        # a foreign router contract is also raw
        j2 = swap_json("kkplayer", "hive", "btc", "100000", "6096", BTC, None,
                       "100.000", "hive", contract="vsc1" + "A" * 34)
        resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j2))
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.assertFalse(any(t.startswith("Magi") for t, _ in screens))
        raw = "".join(b for t, b in screens
                      if t.startswith("Custom JSON") and not t.startswith("Custom JSON ID")
                      and not t.startswith("Custom JSON Auth"))
        self.assertEqual(raw, j2.replace("\\", "\\x5C").replace(" ", "\\x20"))

    def test_upper_case_emitter_shape_with_the_largest_referral(self):
        # crosschain-core writes display symbols (HIVE/BTC) and a lower-case
        # intent token; 10000 bps is the most the Magi pool accepts.
        j = swap_json("kkplayer", "HIVE", "BTC", "100000", "6096", BTC,
                      {"beneficiary": "sopadevs", "ref_bps": 10000},
                      "100.000", "hive")
        resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j))
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.log("HIVE to BTC, upper-case assets, referral 10000 bps", screens)
        self.assertEqual(screens[2], ("Magi Swap", "Sell 100.000 HIVE\nfrom @kkplayer\nRC limit 1400"))
        self.assertEqual(screens[3], ("Magi Minimum", "Receive at least\n0.00006096 BTC"))
        self.assertEqual("".join(b for t, b in screens if t.startswith("Magi Recipient")), BTC)
        self.assertEqual(screens[-2], ("Magi Referral", "Referral fee 10000 bps\nto sopadevs"))

    def test_router_parsing_rules_keep_raw_json(self):
        # Each payload is one the Magi router reads differently from the
        # template (a key in another case is ignored there, a string ref_bps
        # or more than 10000 bps is refused, a mixed-case asset or an
        # upper-case intent token is no emitter's output, a leading zero is
        # not canonical): the device keeps the raw JSON screens.
        cases = [
            ("key in another case", "hive", "btc", "100000", "6096",
             {"beneficiary": "sopadevs", "Ref_bps": 100}, "100.000", "hive"),
            ("ref_bps 10001", "hive", "btc", "100000", "6096",
             {"beneficiary": "sopadevs", "ref_bps": 10001}, "100.000", "hive"),
            ("ref_bps as a string", "hive", "btc", "100000", "6096",
             {"beneficiary": "sopadevs", "ref_bps": "100"}, "100.000", "hive"),
            ("mixed-case asset", "Hive", "btc", "100000", "6096", None,
             "100.000", "hive"),
            ("upper-case intent token", "HIVE", "btc", "100000", "6096", None,
             "100.000", "HIVE"),
            ("leading zero amount", "hive", "btc", "0100000", "6096", None,
             "100.000", "hive"),
        ]
        for name, ain, aout, amount, min_out, extra, limit, token in cases:
            j = swap_json("kkplayer", ain, aout, amount, min_out, BTC, extra,
                          limit, token)
            resp, screens = self.walk(custom_json_tx("kkplayer", "vsc.call", j))
            self.assertIsInstance(resp, hive.HiveSignedOperations, name)
            self.log("Raw JSON kept: " + name, screens)
            self.assertFalse(any(t.startswith("Magi") for t, _ in screens), name)
            raw = "".join(b for t, b in screens
                          if t.startswith("Custom JSON") and not t.startswith("Custom JSON ID")
                          and not t.startswith("Custom JSON Auth"))
            self.assertTrue(raw == j.replace("\\", "\\x5C").replace(" ", "\\x20"), name)

    def test_each_decoded_screen_cancels(self):
        j = swap_json("kkplayer", "hive", "btc", "100000", "6096", BTC,
                      {"beneficiary": "hive:sopadevs", "ref_bps": 100},
                      "100.000", "hive")
        tx = custom_json_tx("kkplayer", "vsc.call", j)
        resp, screens = self.walk(tx)
        self.assertIsInstance(resp, hive.HiveSignedOperations)
        self.assertIn(("Magi Swap", "Sell 100.000 HIVE\nfrom @kkplayer\nRC limit 1400"), screens)
        self.assertIn(("Magi Minimum", "Receive at least\n0.00006096 BTC"), screens)
        self.assertEqual("".join(b for t, b in screens if t.startswith("Magi Recipient")), BTC)
        for i in range(len(screens)):
            resp, _ = self.walk(tx, cancel=i)
            self.assertIsInstance(resp, proto.Failure)
            self.assertEqual(resp.code, types.Failure_ActionCancelled)
