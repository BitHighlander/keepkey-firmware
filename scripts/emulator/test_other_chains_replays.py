"""Replays for the swaps.pro other-chains rows: Hive market ops, the Magi
deposit transfer, and the deposit-address sends (EVM native, ERC-20, XRP with
a destination tag, Cosmos, Solana) as the device shows them. Every screen is
read from the emulator display text before it is approved and, when
KK_REPLAY_OUT names a file, appended there verbatim.

Run from the python-keepkey tests directory (it imports helpers from
test_msg_hive and test_msg_solana_signtx).
"""
import binascii
import os

import common
from keepkeylib import hive
from keepkeylib import messages_pb2 as proto
from keepkeylib import messages_ripple_pb2 as ripple_messages
from keepkeylib import messages_solana_pb2 as solana_messages
from keepkeylib.tools import parse_path

from test_msg_hive import (HIVE_CHAIN_ID, ROLE_ACTIVE, hive_path, _ops_tx,
                           _op_limit_order_create, _op_limit_order_cancel,
                           _op_transfer_to_vesting, _op_withdraw_vesting)
from test_msg_solana_signtx import build_system_transfer_tx

# A real on-chain address standing in for a minted 1Click deposit address.
DEPOSIT_EVM = "4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97"
USDC_MAINNET = "A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
USDC_BASE = "833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
XRP_DEPOSIT = "rBKz5MC2iXdoS3XgnNSYmF69K1Yo4NS3Ws"
COSMOS_FROM = "cosmos15cenya0tr7nm3tz2wn3h3zwkht2rxrq7q7h3dj"
COSMOS_TO = "cosmos18vhdczjut44gpsy804crfhnd5nq003nz0nf20v"
# A real mainnet account standing in for a minted deposit address.
SOL_DEPOSIT_B58 = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def b58_32(s):
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    return n.to_bytes(32, 'big')


class TestOtherChainsReplays(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.record = os.environ.get("KK_REPLAY_OUT")
        self.setup_mnemonic_allallall()
        self.screens = []
        original = self.client.callback_ButtonRequest

        def capture(msg):
            self.screens.append(self.client.debug.read_confirm_text())
            return original(msg)

        self.client.callback_ButtonRequest = capture

    def tearDown(self):
        super().tearDown()

    def log(self, name):
        if self.record:
            with open(self.record, "a") as f:
                f.write("## %s\n" % name)
                for title, body in self.screens:
                    f.write("- [%s] %s\n" % (title, body.replace("\n", " / ")))
                f.write("\n")

    def sign_ops(self, op, role=ROLE_ACTIVE):
        self.screens = []
        resp = hive.sign_operations(self.client, hive_path(role), _ops_tx([op]),
                                    chain_id=HIVE_CHAIN_ID)
        self.assertEqual(len(resp.signature), 65)
        return resp

    # ---- Hive (rows 57-61) -------------------------------------------------

    def test_57_limit_order_create_alone(self):
        self.requires_firmware("7.15.0")
        self.sign_ops(_op_limit_order_create("kkplayer", 4242, 100000, "HIVE",
                                             27000, "HBD", True, 1700003600))
        self.log("57 Hive limit_order_create (HIVE to HBD), alone")
        titles = [t for t, _ in self.screens]
        self.assertIn("Market Order", titles)
        self.assertIn("Order Terms", titles)
        body = dict(self.screens)["Market Order"]
        self.assertIn("100", body)
        self.assertIn("@kkplayer", body)

    def test_58_fee_transfer_is_its_own_signing(self):
        self.requires_firmware("7.15.0")
        self.screens = []
        resp = hive.sign_tx(self.client, address_n=hive_path(ROLE_ACTIVE),
                            chain_id=HIVE_CHAIN_ID, ref_block_num=12345,
                            ref_block_prefix=67890, expiration=1700000000,
                            sender="kkplayer", recipient="kkfeeacct",
                            amount=250, decimals=3, asset_symbol="HIVE",
                            memo="swappro fee")
        self.assertEqual(len(resp.signature), 65)
        self.log("58 Hive market fee transfer (HiveSignTx), memo swappro fee")
        titles = [t for t, _ in self.screens]
        self.assertEqual(titles[0], "Send Hive")
        self.assertIn("Memo", titles)

    def test_59_limit_order_cancel(self):
        self.requires_firmware("7.15.0")
        self.sign_ops(_op_limit_order_cancel("kkplayer", 4242))
        self.log("59 Hive limit_order_cancel")
        self.assertIn("4242", " ".join(b for _, b in self.screens))

    def test_60_power_up(self):
        self.requires_firmware("7.15.0")
        self.sign_ops(_op_transfer_to_vesting("kkplayer", "kkplayer", 5000))
        self.log("60 Hive transfer_to_vesting (power up)")
        self.assertIn("Power Up", [t for t, _ in self.screens])

    def test_61_power_down(self):
        self.requires_firmware("7.15.0")
        self.sign_ops(_op_withdraw_vesting("kkplayer", 5000000))
        self.log("61 Hive withdraw_vesting (power down)")
        self.assertIn("Power Down", [t for t, _ in self.screens])

    def test_62_magi_deposit_transfer_to_gateway(self):
        """vsc.gateway and the to=<user> memo are what Magi's deposit uses on
        chain (see the gateway account history)."""
        self.requires_firmware("7.15.0")
        self.screens = []
        resp = hive.sign_tx(self.client, address_n=hive_path(ROLE_ACTIVE),
                            chain_id=HIVE_CHAIN_ID, ref_block_num=12345,
                            ref_block_prefix=67890, expiration=1700000000,
                            sender="kkplayer", recipient="vsc.gateway",
                            amount=100000, decimals=3, asset_symbol="HIVE",
                            memo="to=kkplayer")
        self.assertEqual(len(resp.signature), 65)
        self.log("62 Magi deposit: transfer to vsc.gateway, memo to=kkplayer")
        self.assertIn("@vsc.gateway", dict(self.screens)["Send Hive"])

    # ---- Deposit-address sends (rows 38, 39, 43, 42) ------------------------

    def test_38_evm_native_send_to_deposit_address(self):
        self.screens = []
        resp = self.client.ethereum_sign_tx(
            n=parse_path("m/44'/60'/0'/0/0"), nonce=0, gas_price=20 * 10**9,
            gas_limit=21000, value=10**15, to=binascii.unhexlify(DEPOSIT_EVM),
            chain_id=1)
        self.assertTrue(resp[2])
        self.log("38 EVM native send, 0.001 ETH to a deposit address")
        self.assertIn(DEPOSIT_EVM.lower(),
                      "".join(b for _, b in self.screens).lower().replace(" ", ""))

    def _erc20(self, token, chain_id, amount):
        data = binascii.unhexlify("a9059cbb" + "00" * 12 + DEPOSIT_EVM.lower() +
                                  "%064x" % amount)
        self.screens = []
        resp = self.client.ethereum_sign_tx(
            n=parse_path("m/44'/60'/0'/0/0"), nonce=0, gas_price=20 * 10**9,
            gas_limit=65000, value=0, to=binascii.unhexlify(token), data=data,
            chain_id=chain_id)
        self.assertTrue(resp[2])

    def test_39_erc20_transfer_mainnet_usdc(self):
        self._erc20(USDC_MAINNET, 1, 25_000_000)
        self.log("39 ERC-20 transfer, USDC on Ethereum, 25 USDC to a deposit address")
        text = "".join(b for _, b in self.screens).lower().replace(" ", "")
        self.assertIn(DEPOSIT_EVM.lower(), text)

    def test_39_erc20_transfer_base_usdc(self):
        self._erc20(USDC_BASE, 8453, 25_000_000)
        self.log("39 ERC-20 transfer, USDC on Base (8453), 25 USDC to a deposit address")
        text = "".join(b for _, b in self.screens).lower().replace(" ", "")
        self.assertIn(DEPOSIT_EVM.lower(), text)

    def test_43_xrp_payment_with_destination_tag(self):
        self.requires_firmware("6.4.0")
        self.screens = []
        resp = self.client.call(
            ripple_messages.RippleSignTx(
                address_n=parse_path("m/44'/144'/0'/0/0"),
                payment=ripple_messages.RipplePayment(
                    amount=100000000, destination=XRP_DEPOSIT,
                    destination_tag=2147483649),
                fee=100000, sequence=25))
        self.assertTrue(resp.signature)
        self.log("43 XRP payment with destination tag 2147483649")
        text = "".join(b for _, b in self.screens)
        self.assertIn(XRP_DEPOSIT, text.replace("\n", ""))
        self.assertIn("2147483649", text)

    def test_43_cosmos_send(self):
        self.requires_firmware("6.3.0")
        self.screens = []
        sig = self.client.cosmos_sign_tx(
            address_n=parse_path("m/44'/118'/0'/0/0"), account_number=19637,
            chain_id="cosmoshub-4", fee=5000, gas=200000,
            msgs=[{"type": "cosmos-sdk/MsgSend", "value": {
                "from_address": COSMOS_FROM, "to_address": COSMOS_TO,
                "amount": [{"denom": "uatom", "amount": "100000"}]}}],
            memo="", sequence=3)
        self.assertTrue(sig.signature)
        self.log("43 Cosmos MsgSend, 0.1 ATOM")
        text = "".join(b for _, b in self.screens).replace("\n", "")
        self.assertIn(COSMOS_TO, text)

    def test_42_solana_system_transfer(self):
        self.requires_firmware("7.14.0")
        addr = self.client.call(solana_messages.SolanaGetAddress(
            address_n=parse_path("m/44'/501'/0'/0'"), show_display=False))
        alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n = 0
        for c in addr.address:
            n = n * 58 + alphabet.index(c)
        raw_tx = build_system_transfer_tx(n.to_bytes(32, 'big'), b58_32(SOL_DEPOSIT_B58),
                                          1000000000)
        self.screens = []
        resp = self.client.call(solana_messages.SolanaSignTx(
            address_n=parse_path("m/44'/501'/0'/0'"), raw_tx=raw_tx))
        self.assertEqual(len(resp.signature), 64)
        self.log("42 Solana SystemProgram transfer, 1 SOL")
