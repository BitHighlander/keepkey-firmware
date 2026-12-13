"""Typed-data coverage rows of the swaps.pro action ledger, replayed on the
emulator (alpha, 7.17): CoW GPv2 Order and OrderCancellations (EIP-712), the
on-chain GPv2Settlement and EthFlow calls, Hyperliquid user-signed actions and
Permit2 off-chain permits.

Every row signs the same message twice, streamed (no definition) and with its
definition, and requires the same signature: a definition changes what is
shown, never what is signed. The definitions come from definitions/*.json
(written by make_definitions.py); they are signed here by the throwaway
runtime key (AdvancedMode, "NOT verified by KeepKey") or, in the certified
class, by the public test root. The production issuer is never involved.

Real data: CoW orders, settlement and EthFlow calldata are public Ethereum
mainnet records (fixtures/real-data.json). The device signs with the "abandon"
test mnemonic, so the order owner is not this wallet.

Run through run_typed_data_coverage.sh.
"""

import copy
import hashlib
import json
import os
import re
import unittest

import common
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import types_pb2 as types
from keepkeylib.erc7730_compiler import EXTENDED_CAPABILITIES
from keepkeylib.signed_metadata import keccak256
from test_msg_ethereum_erc7730_runtime import Erc7730Harness, assert_failure

# The compiler's identifier grammar has no ':' ; Hyperliquid's primary types
# are namespaced ("HyperliquidTransaction:UsdSend"). Only the signature text
# is parsed with it, the type hash is computed from the full name.
erc7730_compiler._SignatureParser._ident = re.compile(
    r"[A-Za-z_$][A-Za-z0-9_$:]*")

HERE = os.path.dirname(os.path.realpath(__file__))
DEFS = os.path.join(HERE, "definitions")
PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
SIGNER = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"  # abandon, m/44'/60'/0'/0/0
SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
ETHFLOW = "0xba3cb449bD2B4ADddBC894D8697F5170800EAdeC"
NATIVE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"

REPLAYS = []  # (row, name, [(title, body)]) written at exit


def load(name):
    with open(os.path.join(DEFS, name)) as f:
        return json.load(f)


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name)) as f:
        return json.load(f)


REAL = fixture("real-data.json")
PERMIT2 = fixture("permit2-shipped-programs.json")


def _dump():
    out = os.environ.get("KK_TD_REPLAY_JSON")
    if out and REPLAYS:
        with open(out, "w") as f:
            json.dump(REPLAYS, f, indent=1)


import atexit  # noqa: E402
atexit.register(_dump)


def cow_doc(order, chain=1, kind=None):
    d = load("cow-gpv2-order.eip712.json")
    msg = dict(order)
    if kind:
        msg["kind"] = kind
    msg["validTo"] = int(msg["validTo"])
    return {"primaryType": "Order", "types": d["typed_data"]["types"],
            "domain": dict(d["domain"], chainId=chain), "message": msg}


def hl_doc(primary, message, chain=421614):
    d = load("hyperliquid-%s.eip712.json" % primary.lower())
    return {"primaryType": d["typed_data"]["primaryType"],
            "types": d["typed_data"]["types"],
            "domain": dict(d["domain"], chainId=chain), "message": message}


class Base(Erc7730Harness, common.KeepKeyTest):
    chain_cert = 1

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_firmware("7.17.0")
        self.requires_release_capability("erc7730-runtime-review")
        self.requires_release_capability("erc7730-typed-iteration")
        self.requires_structured_eip712()
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 1)

    def _record(self, row, name, pages):
        if row in (2, 3, 5, 6):
            self.assertTrue(any(t == "Transaction" and "paying up to 65535 Wei for gas?" in b for t, b in pages), pages)
        REPLAYS.append([row, name, [list(p) for p in pages]])

    # ---- typed data ----
    def _start(self, doc):
        return eth.EthereumSignTypedData(
            address_n=PATH, primary_type=doc["primaryType"],
            metamask_v4_compat=True)

    def _preload_chain(self, program, chain):
        self._load_signer()
        envelope = self._envelope(program, chain=chain)
        erc7730.preload(self.client, self._definition(program, envelope))
        self._drop_setup_screenshots()
        return envelope

    def _typed(self, row, name, doc, descriptor, chain=None):
        """Sign `doc` streamed, then with its definition; same signature."""
        baseline, streamed, _, _ = self._walk(self._start(doc), doc=doc)
        self.assertIsInstance(baseline, eth.EthereumTypedDataSignature)
        streamed_pages = self._first_pages()
        program = erc7730_compiler.compile_eip712(
            descriptor, doc, capabilities=EXTENDED_CAPABILITIES)
        envelope = self._preload_chain(program, chain or doc["domain"]["chainId"])
        result, certified, _, walks = self._walk(self._start(doc), envelope, doc)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature)
        self.assertEqual(result.signature, baseline.signature)
        pages = self._first_pages()
        if row == 0:
            self.check_order(pages, doc["message"])
        self._record(row, name, pages)
        print("ROW %s %s: streamed %d screens, definition %d (%d field walks)"
              % (row, name, streamed, certified, walks))
        return pages, streamed, certified, streamed_pages

    def check_fields(self, pages, pairs):
        fields = [b.lower() for _, b in self._fields(pages)]
        self.assertTrue(fields)
        for label, value in pairs:
            self.assertIn(f"{label}:\n{value}".lower(), fields)

    def check_order(self, pages, order):
        self.assertEqual(order["feeAmount"], "0")  # No separate fee field in this definition.
        token, amount = order["sellToken"], order["sellAmount"]
        expected = {
            "0xdac17f958d2ee523a2206206994597c13d831ec7": "1399.913756 USDT",
            WETH.lower(): "0.038715676259644039 WETH",
            "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": "0.00604134 WBTC",
        }.get(token, amount + "\nunknown token\n" + token)
        buy = {"1375938691": "1375.938691 USDC", "58030335": "58.030335 USDC",
               "7702409226564855": "0.007702409226564855  ETH",
               "604216": "604216\nunknown token\n" + order["buyToken"]}[order["buyAmount"]]
        self.check_fields(pages, [("Pay up to", expected), ("Receive at least", buy),
                                  ("Receiver (0x0 is you)", order["receiver"] + ("\n(this wallet)" if order["receiver"] == SIGNER else ""))])

    def check_ethflow(self, pages, data, value=None):
        cancel = value is None
        sell = int(data[138:202], 16)
        if not cancel:
            self.assertEqual(value, sell)
            self.check_fields(pages, [("Fee amount", str(int(data[330:394], 16)))])
        whole, wei = divmod(sell, 10**18)
        units, fraction = divmod(int(data[202:266], 16), 10**6)
        self.check_fields(pages, [
            ("Refund up to" if cancel else "Sell (native coin)", f"{whole}.{wei:018d}".rstrip("0") + " ETH"),
            ("Order bought at least" if cancel else "Receive at least", f"{units}.{fraction:06d} USDC"),
            ("Receiver", "0x" + data[98:138])])

    def check_uid(self, pages, calldata):
        args = bytes.fromhex(calldata[10:])
        start = int.from_bytes(args[:32], "big") + 32
        self.assertEqual(int.from_bytes(args[start-32:start], "big"), 56)
        self.check_fields(pages, [("Order UID", "0x" + args[start:start+56].hex())])
        if start == 96:
            flag = int.from_bytes(args[32:64], "big")
            effect = load("cow-gpv2-settlement.calldata.json")["descriptor"]["metadata"]["enums"]["signed"][str(flag)]
            self.check_fields(pages, [("Effect", f"label set by signer\n{effect} ({str(bool(flag)).lower()})")])

    def _signature(self, tx):
        self.assertIsInstance(tx, eth.EthereumTxRequest)
        self.assertTrue(tx.HasField("signature_v"))
        self.assertEqual((len(tx.signature_r), len(tx.signature_s)), (32, 32))
        return tx.signature_v, tx.signature_r, tx.signature_s

    # ---- calldata ----
    def _calldata(self, row, name, to, value, calldata, descriptor, signature,
                  chain=1):
        arguments = bytes.fromhex(calldata[2:])[4:]
        selector = bytes.fromhex(calldata[2:])[:4]
        to_bytes = bytes.fromhex(to[2:])

        def start():
            return eth.EthereumSignTx(
                address_n=PATH, nonce=b"", gas_price=b"\x01",
                gas_limit=b"\xff\xff", to=to_bytes,
                value=value.to_bytes(max(1, (value.bit_length() + 7) // 8),
                                     "big") if value else b"",
                chain_id=chain, data_length=4 + len(arguments),
                data_initial_chunk=selector)

        baseline, _, _, _ = self._walk(start(), arguments=arguments)
        program = erc7730_compiler.compile_calldata(
            descriptor, signature, chain, to_bytes,
            capabilities=EXTENDED_CAPABILITIES)
        self.assertEqual(program[38:42], selector)
        envelope = self._preload_chain(program, chain)
        result, buttons, _, _ = self._walk(start(), envelope,
                                           arguments=arguments)
        self.assertGreater(self.definition_requests, 0)
        self.assertEqual(self._signature(result), self._signature(baseline))
        pages = self._first_pages()
        self._record(row, name, pages)
        print("ROW %s %s: %d screens" % (row, name, buttons))
        return pages

    @staticmethod
    def _flat(pages):
        """All screen text with every whitespace run removed: the screen
        wraps long values on its own."""
        return re.sub(r"\s+", "", "".join(b for _, b in pages)).lower()

    @staticmethod
    def _fields(pages):
        return [(t, b) for t, b in pages
                if t.startswith("Signer field") or t == "Inner field"]


class TestCowTypedData(Base):
    def _descr(self, name="cow-gpv2-order.eip712.json"):
        return load(name)["descriptor"]

    def test_row0_order_sell_erc20(self):
        o = REAL["orders"]["sell_erc20"]
        pages, streamed, certified, _ = self._typed(
            0, "CoW Order: sell USDT for USDC (real mainnet order %s)"
            % o["uid"][:14], cow_doc(o["order"]), self._descr())
        self.assertIn(("Signer field", "Pay up to:\n1399.913756 USDT"), pages)
        self.assertLess(certified, streamed)

    def test_row0_order_buy_native(self):
        o = REAL["orders"]["buy_native"]
        self._typed(0, "CoW Order: sell token for native (buyToken 0xEeee..., "
                    "real order %s)" % o["uid"][:14], cow_doc(o["order"]),
                    self._descr())

    def test_row0_order_zero_receiver(self):
        o = REAL["orders"]["zero_receiver"]
        self._typed(0, "CoW Order: receiver 0x0 means the signer (real order "
                    "%s)" % o["uid"][:14], cow_doc(o["order"]), self._descr())

    def test_row0_order_partially_fillable(self):
        o = REAL["orders"]["partial"]
        self._typed(0, "CoW Order: partiallyFillable (real order %s)"
                    % o["uid"][:14], cow_doc(o["order"]), self._descr())

    def test_row0_order_kind_buy_derived(self):
        o = REAL["orders"]["sell_erc20"]
        self._typed(0, "CoW Order: kind buy (derived from real order %s, kind "
                    "flipped)" % o["uid"][:14],
                    cow_doc(o["order"], kind="buy"), self._descr())

    def test_row0_order_receiver_is_signer(self):
        o = copy.deepcopy(REAL["orders"]["sell_erc20"]["order"])
        o["receiver"] = SIGNER
        pages = self._typed(
            0, "CoW Order: receiver is this wallet (derived: real order with "
            "receiver replaced)", cow_doc(o), self._descr())[0]
        self.assertIn(("Signer field", "Receiver (0x0 is you):\n%s\n(this wallet)"
                       % SIGNER), pages)

    def test_row0_order_foreign_receiver_still_signs_after_review(self):
        o = copy.deepcopy(REAL["orders"]["sell_erc20"]["order"])
        o["receiver"] = "0x00000000000000000000000000000000DeaDBeef"
        pages = self._typed(
            0, "CoW Order: receiver is a stranger (derived)", cow_doc(o),
            self._descr())[0]
        text = "\n".join(b for _, b in pages)
        self.assertIn("0x00000000000000000000000000000000DeaDBeef", text)
        self.assertNotIn("(this wallet)", text)

    def test_row0_wrong_domain_name_is_not_this_definition(self):
        # The definition binds the domain: another name gets no definition
        # and the device refuses to replay it as certified.
        o = REAL["orders"]["sell_erc20"]["order"]
        doc = cow_doc(o)
        program = erc7730_compiler.compile_eip712(
            self._descr(), doc, capabilities=EXTENDED_CAPABILITIES)
        envelope = self._preload_chain(program, 1)
        bad = copy.deepcopy(doc)
        bad["domain"]["name"] = "Gnosis Protocoo"
        result, _, _, _ = self._walk(self._start(bad), envelope, bad)
        self.assertNotIsInstance(result, eth.EthereumTypedDataSignature)

    def test_row1_order_cancellations(self):
        d = load("cow-gpv2-order-cancellations.eip712.json")
        uids = [REAL["orders"]["sell_erc20"]["uid"],
                REAL["orders"]["buy_native"]["uid"]]
        doc = {"primaryType": "OrderCancellations",
               "types": d["typed_data"]["types"],
               "domain": dict(d["domain"], chainId=1),
               "message": {"orderUids": uids}}
        pages, streamed, certified, streamed_pages = self._typed(
            1, "CoW OrderCancellations of two real orders", doc,
            d["descriptor"])
        for uid in uids:
            self.assertIn(uid.lower(), self._flat(streamed_pages))
            self.check_fields(pages, [("Order UID", uid)])
        # Streaming also shows the whole uid: the definition adds the label
        # and the count, it does not hide anything.
        self.assertLessEqual(certified, streamed + 2)

    def test_row1_empty_cancellation_list_is_shown(self):
        d = load("cow-gpv2-order-cancellations.eip712.json")
        doc = {"primaryType": "OrderCancellations",
               "types": d["typed_data"]["types"],
               "domain": dict(d["domain"], chainId=1),
               "message": {"orderUids": []}}
        pages = self._typed(1, "CoW OrderCancellations with no uid (empty "
                            "array)", doc, d["descriptor"])[0]
        self.assertIn("orderUids\nbytes[]: 0 items", "\n".join(b for _, b in pages))


class TestCowCalldata(Base):
    def test_row2_settlement_invalidate_order(self):
        d = load("cow-gpv2-settlement.calldata.json")
        tx = REAL["invalidate_tx"]
        pages = self._calldata(
            2, "GPv2Settlement.invalidateOrder (real tx %s)" % tx["hash"],
            SETTLEMENT, 0, tx["input"], d["descriptor"],
            "invalidateOrder(bytes orderUid)")
        self.check_uid(pages, tx["input"])

    def test_row3_settlement_pre_signature_authorize(self):
        d = load("cow-gpv2-settlement.calldata.json")
        ps = REAL["presig_inner"]
        pages = self._calldata(
            3, "GPv2Settlement.setPreSignature(uid, true) (real Safe tx %s)"
            % ps["safe_tx"], SETTLEMENT, 0, ps["calldata"], d["descriptor"],
            "setPreSignature(bytes orderUid,bool signed)")
        self.assertIn("AUTHORIZE", "\n".join(b for _, b in pages))
        self.check_uid(pages, ps["calldata"])

    def test_row3_settlement_pre_signature_revoke(self):
        d = load("cow-gpv2-settlement.calldata.json")
        ps = REAL["presig_inner"]
        data = ps["calldata"][:2 + 8 + 64] + "0" * 64 + ps["calldata"][2 + 8 + 128:]
        self.assertEqual(len(data), len(ps["calldata"]))
        pages = self._calldata(
            3, "GPv2Settlement.setPreSignature(uid, false) (derived from the "
            "real call: signed word 1 -> 0)", SETTLEMENT, 0, data,
            d["descriptor"], "setPreSignature(bytes orderUid,bool signed)")
        self.assertIn("REVOKE", "\n".join(b for _, b in pages))
        self.check_uid(pages, data)

    def test_row5_ethflow_create_order(self):
        d = load("cow-ethflow.calldata.json")
        for tx in REAL["ethflow_create"]:
            pages = self._calldata(
                5, "EthFlow.createOrder (real tx %s, value %d wei)"
                % (tx["hash"], tx["value"]), ETHFLOW, tx["value"], tx["input"],
                d["descriptor"], [s for s in d["descriptor"]["display"]["formats"]
                                  if s.startswith("createOrder")][0])
            self.check_ethflow(pages, tx["input"], tx["value"])

    def test_row6_ethflow_invalidate_order(self):
        d = load("cow-ethflow.calldata.json")
        tx = REAL["ethflow_create"][0]
        data = "0x7bc41b96" + tx["input"][10:]  # same order struct
        sig = [s for s in d["descriptor"]["display"]["formats"]
               if s.startswith("invalidateOrder")][0]
        pages = self._calldata(
            6, "EthFlow.invalidateOrder (derived: the order struct of real "
            "createOrder tx %s under selector 0x7bc41b96; no user-called "
            "invalidateOrder was found in ~2M blocks)" % tx["hash"],
            ETHFLOW, 0, data, d["descriptor"], sig)
        self.check_ethflow(pages, data)


class TestHyperliquid(Base):
    CHAINS = (421614, 42161)

    def _run(self, row, primary, message, label, chain=421614):
        d = load("hyperliquid-%s.eip712.json" % primary.lower())
        result = self._typed(row, label, hl_doc(primary, message, chain),
                           d["descriptor"], chain)
        pages = result[0]
        self.check_fields(pages, [("Network", message["hyperliquidChain"])])
        if "agentAddress" in message:
            self.check_fields(pages, [("Agent may trade for you", message["agentAddress"])])
        if "destination" in message:
            self.check_fields(pages, [("Withdraw to" if row == 117 else "Send to", message["destination"]),
                                      ("Amount" if "token" in message else "USDC amount", message["amount"])])
            if "token" in message:
                self.check_fields(pages, [("Token", message["token"])])
        return result

    def test_row116_approve_agent_real_dapp_values(self):
        # Values from the Vault regression test of a real dApp failure
        # (BasedApp, mainnet, signatureChainId 0x66eee).
        pages, streamed, certified, _ = self._run(
            116, "ApproveAgent",
            {"hyperliquidChain": "Mainnet",
             "agentAddress": "0x141d9959cae3853B035000490C03991Eb70Fc4AC",
             "agentName": "BasedApp", "nonce": "1783201736956"},
            "Hyperliquid approveAgent (BasedApp, chain 421614)")
        self.assertIn("0x141d9959cae3853b035000490c03991eb70fc4ac",
                      self._flat(pages))

    def test_row116_approve_agent_with_expiry_in_name(self):
        self._run(116, "ApproveAgent",
                  {"hyperliquidChain": "Mainnet",
                   "agentAddress": "0x141d9959cae3853B035000490C03991Eb70Fc4AC",
                   "agentName": "BasedApp valid_until 1796860151000",
                   "nonce": "1783201736956"},
                  "Hyperliquid approveAgent, agentName carries valid_until")

    def test_row116_approve_agent_arbitrum_one_chain(self):
        self._run(116, "ApproveAgent",
                  {"hyperliquidChain": "Testnet",
                   "agentAddress": "0x141d9959cae3853B035000490C03991Eb70Fc4AC",
                   "agentName": "", "nonce": "1783201736956"},
                  "Hyperliquid approveAgent on signatureChainId 42161, "
                  "Testnet, empty agentName", chain=42161)

    def test_row117_withdraw(self):
        self._run(117, "Withdraw",
                  {"hyperliquidChain": "Mainnet", "destination": SIGNER.lower(),
                   "amount": "12.5", "time": "1783201736956"},
                  "Hyperliquid withdraw to the signing address")

    def test_row117_withdraw_to_stranger(self):
        pages = self._run(
            117, "Withdraw",
            {"hyperliquidChain": "Mainnet",
             "destination": "0x00000000000000000000000000000000deadbeef",
             "amount": "1000", "time": "1783201736956"},
            "Hyperliquid withdraw to a stranger (full text, no ellipsis)")[0]
        self.assertIn("0x00000000000000000000000000000000deadbeef",
                      self._flat(pages))
        self.assertNotIn("...", self._flat(pages))

    def test_row118_usd_send(self):
        self._run(118, "UsdSend",
                  {"hyperliquidChain": "Mainnet",
                   "destination": "0x00000000000000000000000000000000deadbeef",
                   "amount": "25", "time": "1783201736956"},
                  "Hyperliquid usdSend")

    def test_row119_spot_send(self):
        self._run(119, "SpotSend",
                  {"hyperliquidChain": "Mainnet",
                   "destination": "0x00000000000000000000000000000000deadbeef",
                   "token": "PURR:0xc1fb593aeffbeb02f85e0308e9956a90",
                   "amount": "3.5", "time": "1783201736956"},
                  "Hyperliquid spotSend (token PURR)")

    def test_zero_contract_definition_must_pin_the_domain_name(self):
        """A typed-data definition may list the zero deployment only with a
        domain-name constraint (firmware: erc7730_catalog.c finish_binding).
        Without one the preload is refused before any screen."""
        d = load("hyperliquid-usdsend.eip712.json")
        doc = hl_doc("UsdSend", {
            "hyperliquidChain": "Mainnet", "destination": "0x" + "11" * 20,
            "amount": "1", "time": "1783201736956"})
        for drop in ("name", "version"):
            bad = copy.deepcopy(doc)
            del bad["domain"][drop]
            bad["types"]["EIP712Domain"] = [
                m for m in bad["types"]["EIP712Domain"] if m["name"] != drop]
            program = erc7730_compiler.compile_eip712(
                d["descriptor"], bad, capabilities=EXTENDED_CAPABILITIES)
            self._load_signer()
            result = self._raw_preload(self._envelope(program, chain=421614))
            if drop == "name":
                assert_failure(self, result, types.Failure_SyntaxError,
                               "Invalid certified ERC-7730 definition")
            else:
                self.assertIsInstance(result, eth.EthereumClearSignDefinitionAck)

    def test_zero_contract_definition_does_not_cover_another_domain_name(self):
        d = load("hyperliquid-usdsend.eip712.json")
        doc = hl_doc("UsdSend", {
            "hyperliquidChain": "Mainnet", "destination": "0x" + "11" * 20,
            "amount": "1", "time": "1783201736956"})
        program = erc7730_compiler.compile_eip712(
            d["descriptor"], doc, capabilities=EXTENDED_CAPABILITIES)
        envelope = self._preload_chain(program, 421614)
        other = copy.deepcopy(doc)
        other["domain"]["name"] = "SomeOtherExchange"
        result, _, _, _ = self._walk(self._start(other), envelope, other)
        self.assertNotIsInstance(result, eth.EthereumTypedDataSignature)

    def test_row120_usd_class_transfer_to_perp(self):
        pages = self._run(
            120, "UsdClassTransfer",
            {"hyperliquidChain": "Mainnet", "amount": "100",
             "toPerp": True, "nonce": "1783201736956"},
            "Hyperliquid usdClassTransfer to perps")[0]
        self.check_fields(pages, [("USDC amount", "100")])
        self.assertIn(("Signer field", "Move to:\nlabel set by signer\n"
                       "Perps account (true)"), pages)

    def test_row120_usd_class_transfer_to_spot(self):
        pages = self._run(
            120, "UsdClassTransfer",
            {"hyperliquidChain": "Mainnet", "amount": "100",
             "toPerp": False, "nonce": "1783201736957"},
            "Hyperliquid usdClassTransfer to spot")[0]
        self.check_fields(pages, [("USDC amount", "100")])
        self.assertIn(("Signer field", "Move to:\nlabel set by signer\n"
                       "Spot account (false)"), pages)


PERMIT_DETAILS = [{"name": "token", "type": "address"},
                  {"name": "amount", "type": "uint160"},
                  {"name": "expiration", "type": "uint48"},
                  {"name": "nonce", "type": "uint48"}]
PERMIT2_ADDR = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
UR = "0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af"  # Universal Router v2
USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"


def permit2_doc(primary, message, chain=1):
    types_ = {"EIP712Domain": [{"name": "name", "type": "string"},
                               {"name": "chainId", "type": "uint256"},
                               {"name": "verifyingContract", "type": "address"}],
              "PermitDetails": PERMIT_DETAILS}
    if primary == "PermitSingle":
        types_["PermitSingle"] = [{"name": "details", "type": "PermitDetails"},
                                  {"name": "spender", "type": "address"},
                                  {"name": "sigDeadline", "type": "uint256"}]
    else:
        types_["PermitBatch"] = [{"name": "details", "type": "PermitDetails[]"},
                                 {"name": "spender", "type": "address"},
                                 {"name": "sigDeadline", "type": "uint256"}]
    return {"primaryType": primary, "types": types_,
            "domain": {"name": "Permit2", "chainId": chain,
                       "verifyingContract": PERMIT2_ADDR},
            "message": message}


class TestPermit2(Base):
    SINGLE = {"details": {"token": USDC, "amount": "1000000000",
                          "expiration": "1796860151", "nonce": "0"},
              "spender": UR, "sigDeadline": "1796860151"}

    def _shipped(self, key, doc, label):
        """Replay the program the production catalog already ships for chain
        1 (worker/shared/production-erc7730-batch4.json), re-wrapped under
        the throwaway runtime signer."""
        shipped = PERMIT2[key]
        program = bytes.fromhex(shipped["program_hex"])
        self.assertEqual(hashlib.sha256(program).hexdigest(),
                         shipped["program_sha256"])
        baseline, streamed, _, _ = self._walk(self._start(doc), doc=doc)
        self.assertIsInstance(baseline, eth.EthereumTypedDataSignature)
        envelope = self._preload_chain(program, 1)
        result, certified, _, _ = self._walk(self._start(doc), envelope, doc)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature)
        self.assertEqual(result.signature, baseline.signature)
        pages = self._first_pages()
        self._record(137, label, pages)
        print("ROW 137 %s: streamed %d, definition %d" % (label, streamed,
                                                          certified))
        return pages

    def test_row137_permit_single_shipped_program(self):
        pages = self._shipped(
            "f3841cd1", permit2_doc("PermitSingle", self.SINGLE),
            "Permit2 PermitSingle: the catalog's shipped chain-1 program, "
            "USDC to Universal Router v2")
        self.check_fields(pages, [("Spender", UR), ("Amount allowance", "1000 USDC")])

    def test_row137_permit_batch_new_definition(self):
        d = load("permit2-permitbatch.eip712.json")
        doc = permit2_doc("PermitBatch", {
            "details": [
                {"token": USDC, "amount": "1000000000",
                 "expiration": "1796860151", "nonce": "0"},
                {"token": WETH, "amount": "500000000000000000",
                 "expiration": "1796860151", "nonce": "0"}],
            "spender": UR, "sigDeadline": "1796860151"})
        pages, streamed, certified, _ = self._typed(
            137, "Permit2 PermitBatch: new definition, USDC + WETH to "
            "Universal Router v2", doc, d["descriptor"])
        self.check_fields(pages, [("Spender", UR), ("Amount", "1000 USDC"), ("Amount", "0.5 WETH")])
        self.assertIn(("Signer field 1 of 2", "Amount:\n1000 USDC"), pages)
        self.assertIn(("Signer field 2 of 2", "Amount:\n0.5 WETH"), pages)
        self.assertLess(certified, streamed)

    def test_row137_permit_batch_unlimited_amount(self):
        d = load("permit2-permitbatch.eip712.json")
        doc = permit2_doc("PermitBatch", {
            "details": [{"token": USDC, "amount": str(2 ** 160 - 1),
                         "expiration": "1796860151", "nonce": "0"}],
            "spender": UR, "sigDeadline": "1796860151"})
        pages = self._typed(
            137, "Permit2 PermitBatch with the maximum uint160 amount",
            doc, d["descriptor"])[0]
        whole, fraction = divmod(2**160 - 1, 10**6)
        self.check_fields(pages, [("Spender", UR), ("Amount", f"Signer: Unlimited\n{whole}.{fraction:06d} USDC")])


class TestCertifiedTier(Base):
    """The same definitions certified by the public test root. Needs an
    emulator started with KK_CLEARSIGN_TEST_ROOT=<root below>: the public
    keys derive from fixed strings and must never certify a production
    catalog."""
    ROOT = "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"
    ROOT_KEY = hashlib.sha256(b"Safe ClearSign TEST ROOT ONLY").digest()
    DELEGATE_KEY = hashlib.sha256(b"Safe ClearSign TEST DELEGATE ONLY").digest()
    DOMAIN = bytes.fromhex(
        "8839401f8d0112b4348770ddace152e96fc5e5081aefeed6b5d8bef0d6ecdf66")

    def setUp(self):
        super().setUp()
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != self.ROOT:
            raise unittest.SkipTest("requires the emulator-only test root")
        self.client.apply_policy("AdvancedMode", 0)

    def _certificate(self, chain):
        from ecdsa import SigningKey, SECP256k1
        from ecdsa.util import sigencode_string_canonize
        root = SigningKey.from_string(self.ROOT_KEY, curve=SECP256k1)
        delegate = SigningKey.from_string(self.DELEGATE_KEY, curve=SECP256k1)
        self.assertEqual(root.verifying_key.to_string("compressed").hex(),
                         self.ROOT)
        body = (bytes([1, 1]) + chain.to_bytes(4, "big") +
                (1893456000).to_bytes(4, "big") +
                b"TEST ONLY".ljust(32, b"\0") +
                delegate.verifying_key.to_string("compressed"))
        digest = keccak256(b"\x19\x01" + self.DOMAIN + keccak256(body))
        return body + root.sign_digest_deterministic(
            digest, hashfunc=hashlib.sha256,
            sigencode=sigencode_string_canonize)

    def _certified_envelope(self, program, chain):
        return erc7730.sign_envelope(program, self._certificate(chain),
                                     self.DELEGATE_KEY)

    def _certified_typed(self, row, name, doc, descriptor):
        baseline, _, _, _ = self._walk(self._start(doc), doc=doc)
        self.assertIsInstance(baseline, eth.EthereumTypedDataSignature)
        chain = doc["domain"]["chainId"]
        program = erc7730_compiler.compile_eip712(
            descriptor, doc, capabilities=EXTENDED_CAPABILITIES)
        envelope = self._certified_envelope(program, chain)
        erc7730.preload(self.client, erc7730.Definition(
            envelope, program[7], chain, program[18:38], program[38:70]))
        self._drop_setup_screenshots()
        result, _, _, _ = self._walk(self._start(doc), envelope, doc)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature)
        self.assertEqual(len(result.signature), 65)
        self.assertEqual(result.signature, baseline.signature)
        pages = self._first_pages()
        for uid in doc["message"].get("orderUids", []):
            self.check_fields(pages, [("Order UID", uid)])
        if row == 0:
            self.check_order(pages, doc["message"])
        if row == 137:
            self.check_fields(pages, [("Spender", UR), ("Amount", "1000 USDC")])
        if row == 116:
            self.check_fields(pages, [("Network", doc["message"]["hyperliquidChain"])])
            self.check_fields(pages, [("Agent may trade for you", doc["message"]["agentAddress"])])
        self._record(row, name + " [certified by test root]", pages)
        titles = [t for t, _ in pages]
        self.assertIn("Verified by KeepKey", titles)
        self.assertNotIn("Unverified data", titles)
        return pages

    def test_certified_cow_order(self):
        o = REAL["orders"]["sell_erc20"]
        self._certified_typed(
            0, "CoW Order (real order %s)" % o["uid"][:14],
            cow_doc(o["order"]), load("cow-gpv2-order.eip712.json")["descriptor"])

    def test_certified_hyperliquid_approve_agent(self):
        self._certified_typed(
            116, "Hyperliquid approveAgent",
            hl_doc("ApproveAgent", {
                "hyperliquidChain": "Mainnet",
                "agentAddress": "0x141d9959cae3853B035000490C03991Eb70Fc4AC",
                "agentName": "BasedApp", "nonce": "1783201736956"}),
            load("hyperliquid-approveagent.eip712.json")["descriptor"])

    def _certified_calldata(self, row, name, descriptor, signature, to,
                            value, calldata):
        to_bytes = bytes.fromhex(to[2:])
        program = erc7730_compiler.compile_calldata(
            descriptor, signature, 1, to_bytes,
            capabilities=EXTENDED_CAPABILITIES)
        envelope = self._certified_envelope(program, 1)
        data = bytes.fromhex(calldata[2:])
        start = eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01",
            gas_limit=b"\xff\xff", to=to_bytes,
            value=value.to_bytes((value.bit_length() + 7) // 8, "big")
            if value else b"", chain_id=1, data_length=len(data),
            data_initial_chunk=data[:4])
        plain = copy.deepcopy(start)
        plain.data_initial_chunk = data[:132]
        baseline, _, _, _ = self._walk(plain, arguments=data[132:])
        erc7730.preload(self.client, erc7730.Definition(
            envelope, program[7], 1, program[18:38], program[38:42]))
        self._drop_setup_screenshots()
        result, _, _, _ = self._walk(start, envelope, arguments=data[4:])
        self.assertEqual(self._signature(result), self._signature(baseline))
        pages = self._first_pages()
        if row == 5:
            self.check_ethflow(pages, calldata, value)
        if row in (2, 3):
            self.check_uid(pages, calldata)
        self._record(row, name + " [certified by test root]", pages)
        titles = [t for t, _ in pages]
        self.assertIn("Verified by KeepKey", titles)
        self.assertNotIn("Unverified data", titles)
        return pages

    def test_certified_ethflow_create_order(self):
        d = load("cow-ethflow.calldata.json")
        tx = REAL["ethflow_create"][0]
        sig = [s for s in d["descriptor"]["display"]["formats"]
               if s.startswith("createOrder")][0]
        self._certified_calldata(
            5, "EthFlow.createOrder (real tx %s)" % tx["hash"],
            d["descriptor"], sig, ETHFLOW, tx["value"], tx["input"])

    def test_certified_settlement_pre_signature(self):
        d = load("cow-gpv2-settlement.calldata.json")
        ps = REAL["presig_inner"]
        self._certified_calldata(
            3, "GPv2Settlement.setPreSignature(uid, true) (real Safe tx %s)"
            % ps["safe_tx"], d["descriptor"],
            "setPreSignature(bytes orderUid,bool signed)", SETTLEMENT, 0,
            ps["calldata"])

    def test_certified_settlement_invalidate_order(self):
        d = load("cow-gpv2-settlement.calldata.json")
        tx = REAL["invalidate_tx"]
        self._certified_calldata(
            2, "GPv2Settlement.invalidateOrder (real tx %s)" % tx["hash"],
            d["descriptor"], "invalidateOrder(bytes orderUid)", SETTLEMENT, 0,
            tx["input"])

    def test_certified_order_cancellations(self):
        d = load("cow-gpv2-order-cancellations.eip712.json")
        uids = [REAL["orders"]["sell_erc20"]["uid"],
                REAL["orders"]["buy_native"]["uid"]]
        self._certified_typed(
            1, "CoW OrderCancellations of two real orders",
            {"primaryType": "OrderCancellations",
             "types": d["typed_data"]["types"],
             "domain": dict(d["domain"], chainId=1),
             "message": {"orderUids": uids}}, d["descriptor"])

    def test_certified_permit_batch(self):
        d = load("permit2-permitbatch.eip712.json")
        self._certified_typed(
            137, "Permit2 PermitBatch, USDC to Universal Router v2",
            permit2_doc("PermitBatch", {
                "details": [{"token": USDC, "amount": "1000000000",
                             "expiration": "1796860151", "nonce": "0"}],
                "spender": UR, "sigDeadline": "1796860151"}),
            d["descriptor"])


if __name__ == "__main__":
    unittest.main()
