"""evm-routers: replay swaps.pro ledger rows on a blank-flash emulator.

Every definition is wrapped in a certified envelope signed by the public TEST
root and delegate of keepkey-vault's unit tests (never the issuer), made by
gen_evm_routers_fixture.py (certify.ts) into fixtures/evm_routers_certified.json.
The emulator must run with KK_CLEARSIGN_TEST_ROOT set to that root's public key
(the fixture records it). Universal Router replays send real chain calldata
(fixtures/evm_routers_txs.json, public transactions by third parties). The
other replays use real chain ids, contract and token addresses with fixed
amounts and the public wallet below as the one non-contract address. Verbatim
device screens are appended to $KK_REPLAY_OUT (markdown) when it is set.

Run from python-keepkey's tests directory, as the other scripts/emulator tests.
"""
import json
import os

import common
from confirmation_pages import ConfirmationPages
from keepkeylib import erc7730
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path
from test_msg_ethereum_erc7730_runtime import Erc7730Harness

import evm_routers_programs as progs

HERE = os.path.dirname(os.path.abspath(__file__))
CERTIFIED = json.load(open(os.path.join(HERE, "fixtures", "evm_routers_certified.json")))
TXS = json.load(open(os.path.join(HERE, "fixtures", "evm_routers_txs.json")))
DELEGATE = 0x80
PATH = "44'/60'/0'/0/0"
REPLAY_OUT = os.environ.get("KK_REPLAY_OUT")
WALLET = bytes.fromhex("d8da6bf26964af9d7eed9e03e53415d37aa96045")

H = bytes.fromhex
SEL = {p["id"]: bytes.fromhex(p["selector"]) for p in progs.compile_all()}
USDC_ETH = H("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
WETH_ETH = H("c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
PATH_LABEL = "Path (token, fee, token, ...)"
WETH_NODE = "WETH\n0x" + WETH_ETH.hex()
USDC_NODE = "USDC\n0x" + USDC_ETH.hex()
USDC_BASE = H("833589fcd6edb6e08f4c7c32d4f71b54bda02913")
WETH_BASE = H("4200000000000000000000000000000000000006")
AERO = H("940181a94a35a4569e4529a3cdfb74e38fd98631")
UNKNOWN_TOKEN = H("4168e2ab94c3b8e6243f59c62c9cd84f9eace764")

V2_ROUTER_ETH = H("7a250d5630b4cf539739df2c5dacb4c659f2488d")
V3_ROUTER = H("e592427a0aece92de3edee1f18e0157c05861564")
ROUTER02_ETH = H("68b3465833fb72a70ecdf485e0e4c7bd8665fc45")
ROUTER02_BASE = H("2626664c2603336e57b271c5c0b26f421741e481")
NPM_BASE = H("03a520b32c04bf3beef7beb72e919cf822ed34f1")
AERO_ROUTER = H("cf77a3ba9a5ca399b7c97c74d54e5b1beb874e43")
SLIP_ROUTER = H("be6d8f0d05cc4be24d5167a3ef062215be6d18a5")
SLIP_NPM = H("827922686190790b37229fd06084350e74485b72")
VEAERO = H("ebf418fe2512e7e6bd9b87a8f0f294acdc67e6b4")
GAUGE = H("519bbd1dd8c6a94c46080e24f316c14ee758c025")  # WETH/USDC volatile pool gauge
ALLOWANCE_HOLDER = H("0000000000001ff3684f28c67538d4d072c22734")
ETH = 10**18
DEADLINE = 1893456000  # 2030-01-01


def raw(amount, token):
    return f"{amount}\nunknown token\n0x{token.hex()}"


def word(n):
    return int(n).to_bytes(32, "big")


def aword(a):
    return b"\0" * 12 + a


def sel(h):
    return H(h)


def pad(b):
    return b + b"\0" * (-len(b) % 32)


def dyn(b):
    return ("d", word(len(b)) + pad(b))


def enc(items):
    """ABI head/tail encoding of a list of static byte strings and ("d", body)."""
    head = sum(32 if isinstance(i, tuple) else len(i) for i in items)
    h, t = b"", b""
    for i in items:
        if isinstance(i, tuple):
            h += word(head + len(t))
            t += i[1]
        else:
            h += i
    return h + t


def array(items):
    """A dynamic array whose elements are the given static byte strings."""
    return ("d", word(len(items)) + b"".join(items))


def tuple_dyn(items):
    return ("d", enc(items))


class _Base(Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_message("EthereumTxMetadata")
        self.assertEqual(os.environ.get("KK_CLEARSIGN_TEST_ROOT"),
                         CERTIFIED["__test_root_public_key"])
        self.setup_mnemonic_nopin_nopassphrase()
        self._drop_setup_screenshots()

    # ---- recording -----------------------------------------------------
    def record(self, rows, label, chain, to, value, data, blob, screens, note=""):
        self.assertTrue(any(t.startswith(("Transaction", "Tx on ")) and b.endswith("paying up to 0.018 %s for gas?" % {137: "POL", 56: "BNB"}.get(chain, "ETH")) for t, b in self._first_pages()), screens)
        if not REPLAY_OUT:
            return
        with open(REPLAY_OUT, "a") as out:
            out.write("### Rows %s: %s\n\n" % (rows, label))
            out.write("- chain %d, to `0x%s`, value %d wei, calldata %d B%s\n" % (
                chain, to.hex(), value, len(data),
                ", selector `0x%s`" % data[:4].hex() if data else ""))
            out.write("- definition: %s\n" % (
                "none (firmware path)" if blob is None else
                "TEST-root certified, %d B" % len(blob)))
            if note:
                out.write("- %s\n" % note)
            out.write("\n")
            for i, (title, body) in enumerate(screens, 1):
                out.write("Screen %d, title `%s`:\n\n```\n%s\n```\n\n" % (i, title, body))

    def check_fields(self, screens, pairs):
        self.assertTrue(screens)
        for label, value in pairs:
            if isinstance(value, bytes):
                value = "0x" + value.hex()
            self.assertTrue(any((title == label or b.startswith(label + ":\n")) and
                                ("\n" + str(value).lower() + "\n") in ("\n" + b.lower() + "\n")
                                for title, b in screens), (label, value, screens))

    def shows(self, screens):
        return "\n".join("%s|%s" % s for s in screens)


class EvmRouters(_Base):
    # ---- flat 0x07 Universal Router decoders -----------------------------
    def run_ur(self, rows, label, tx_id, def_id, note="", expect_refused=False):
        t = TXS[tx_id]
        blob = bytes.fromhex(CERTIFIED[def_id])
        resp = self.client.ethereum_send_tx_metadata(
            signed_payload=blob, metadata_version=3, key_id=DELEGATE)
        self.assertEqual(resp.classification, 1)
        screens = []
        self.confirmations = ConfirmationPages()
        orig = self.client.callback_ButtonRequest

        def cb(msg):
            screens.append(self.client.debug.read_confirm_text())
            self.confirmations.add(msg.code, screens[-1])
            self.client.debug.press_yes()
            return proto.ButtonAck()

        self.client.callback_ButtonRequest = cb
        data = bytes.fromhex(t["input"][2:])
        to = bytes.fromhex(t["to"][2:])
        try:
            sig = self.client.ethereum_sign_tx(
                n=parse_path(PATH), nonce=7, gas_price=20 * 10**9, gas_limit=900000,
                to=to, value=t["value"], data=data, chain_id=t["chain"])
            self.assertEqual(len(sig[1]), 32)
        except CallException as e:
            if not expect_refused:
                raise
            screens.append(("refused", str(e.args)))
        finally:
            self.client.callback_ButtonRequest = orig
        screens = self._first_pages()
        spend, receive = {
            "aero-slipstream-token-to-usdc": ((108534727711050962546, UNKNOWN_TOKEN), "0 USDC"),
            "aero-usdc-to-token": ("0.0136 USDC", (0, UNKNOWN_TOKEN)),
            "aero-aero-to-weth-fee": ("3.586610672225687974 AERO", "0.000800117554577176 ETH"),
            "aero-wrap-swap": ("0.015 ETH", "22.548519 USDC"),
            "poly-wrap-swap": ("158.9 POL", (1258632040760371577476395, H("dda5fb87343000c85b27bdf5e2a059139528857c"))),
            "poly-split-route-xfer": ((2153411, H("3c499c542cef5e3811e1192ce70d8cc03d5c3359")),
                                      (1014000000000000000000, H("7e13b43065380acdec1c2d138c579cbbbafa0731"))),
            "bsc-wrap-swap": ("0.0118 BNB", (3554754708181435, H("2170ed0880ac9a755fd29b2688956bd959f933f8"))),
            "bsc-v3-swap-211": ((322788000000000019, H("55d398326f99059ff775485246999027b3197955")),
                                (170095643916358729, H("40d5cc92015f6de2dbf34714ccfafa54c4c6aaa3"))),
        }[tx_id]
        self.check_fields(screens, [("Recipient", "Output goes to\n" + t["from"])])
        # The output goes to the replayed sender, not this wallet, so the device
        # says "Output", never "You receive".
        for role, token, amount in (("You spend" + (" at most" if tx_id == "poly-split-route-xfer" else ""), "Token you spend", spend),
                                    ("Output at least", "Output token", receive)):
            if isinstance(amount, tuple):
                self.check_fields(screens, [(token, amount[1])])
                amount = f"{amount[0]} units of unverified token"
            self.check_fields(screens, [("Limits", f"{role}\n{amount}")])
        self.record(rows, label, t["chain"], to, t["value"], data, blob, screens,
                    note="real tx %s on chain %d; %s" % (t["tx"], t["chain"], note))
        return screens

    def test_row148_aerodrome_ur_five_word_swaps(self):
        s = self.run_ur([148], "Aerodrome UR, Slipstream swap, unknown token into Base USDC",
                        "aero-slipstream-token-to-usdc", "ur-aerodrome-8453")
        t = self.shows(s)
        self.assertIn("0x4168e2ab94c3b8e6243f59c62c9cd84f9eace764", t.lower())
        self.assertIn("Not identified by KeepKey", t)
        s = self.run_ur([148], "Aerodrome UR, Base USDC into an unknown token",
                        "aero-usdc-to-token", "ur-aerodrome-8453")
        self.assertIn("USDC", self.shows(s))

    def test_row148_aerodrome_ur_named_tokens_and_unwrap(self):
        s = self.run_ur([148], "Aerodrome UR, AERO into WETH then unwrap to ETH",
                        "aero-aero-to-weth-fee", "ur-aerodrome-8453")
        t = self.shows(s)
        self.assertIn("AERO", t)
        self.assertIn("ETH", t)  # the router unwraps: the user receives ETH

    def test_row148_aerodrome_ur_wrap_swap_with_value(self):
        s = self.run_ur([148], "Aerodrome UR, 0.015 ETH wrapped then swapped",
                        "aero-wrap-swap", "ur-aerodrome-8453")
        self.assertIn("ETH", self.shows(s))

    def test_rows135_136_uniswap_ur_polygon(self):
        s = self.run_ur([136], "Uniswap UR 2.1.2 on Polygon, POL wrapped then swapped",
                        "poly-wrap-swap", "ur-uniswap-v212-137")
        self.assertIn("POL", self.shows(s))

    def test_rows136_uniswap_ur_bnb_chain(self):
        s = self.run_ur([136], "Uniswap UR 2.1.2 on BNB Chain, BNB wrapped then swapped",
                        "bsc-wrap-swap", "ur-uniswap-v212-56")
        self.assertIn("BNB", self.shows(s))
        s = self.run_ur([136], "Uniswap UR 2.1.1 on BNB Chain, one V3 swap",
                        "bsc-v3-swap-211", "ur-uniswap-v211-56")
        self.assertTrue(len(s) >= 3, s)

    def test_row72_split_route_with_transfer_from_is_reviewed(self):
        """Exact output paid by PERMIT2_TRANSFER_FROM: V3 + V4 legs, the WETH
        rest swapped back to USDC and swept to the user, two SETTLE-only V4
        commands (no-ops). Was refused in round 1."""
        s = self.run_ur([72], "Uniswap UR 2.1.1 on Polygon, PERMIT2_TRANSFER_FROM + V4 + V3 split route",
                        "poly-split-route-xfer", "ur-uniswap-v211-137")
        t = self.shows(s)
        self.assertIn("You spend at most", t)
        self.assertIn("2153411 units of unverified token", t)  # Polygon native USDC: not in the token table
        self.assertIn("0x7e13b43065380acdec1c2d138c579cbbbafa0731", t.lower())
        self.assertIn("0x0841e37760942d6a0842bd196d8f926c8abb3c9f", t.lower())



class EvmRoutersPrograms(_Base):
    """ERC-7730 programs, streamed the way Desktop sends them."""

    def start(self, chain, to, value, data):
        return eth.EthereumSignTx(
            address_n=parse_path(PATH), nonce=b"\x07",
            gas_price=(20 * 10**9).to_bytes(5, "big"), gas_limit=b"\x0d\xbb\xa0",
            to=to, value=value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big") if value else b"",
            chain_id=chain, data_length=len(data), data_initial_chunk=data[:4])

    def run_program(self, rows, label, id_, chain, to, value, data, contract=None,
                    selector=None, inner=(), note=""):
        envelope = bytes.fromhex(CERTIFIED[id_])
        self.assertTrue(data[:4] == (selector or SEL[id_]), id_)
        outer = erc7730.Definition(envelope, eth.ERC7730_CALLDATA, chain, contract or to,
                                   selector or data[:4])
        erc7730.preload(self.client, outer)
        self._drop_setup_screenshots()
        catalog = None
        if inner:
            defs = [outer]
            for iid, icontract, isel in inner:
                defs.append(erc7730.Definition(bytes.fromhex(CERTIFIED[iid]), eth.ERC7730_CALLDATA,
                                               chain, icontract, isel))
            catalog = erc7730.Catalog(defs)
        result, buttons, passes, _ = self._walk(
            self.start(chain, to, value, data), envelope, arguments=data[4:], catalog=catalog)
        self.assertIsInstance(result, eth.EthereumTxRequest)
        self.assertTrue(result.HasField("signature_r"))
        screens = list(self.screens)
        self.record(rows, label, chain, to, value, data, envelope, screens, note)
        if inner:
            pages = self._first_pages()
            swap, payout = [i for i, (title, _) in enumerate(pages) if title == "Inner action"]
            self.check_fields(pages[swap:payout], [("Recipient", (2).to_bytes(20, "big")), (PATH_LABEL, "via 500"),
                                                   ("Spend", "2500 USDC" if rows == [66] else "1 WETH"),
                                                   ("Receive at least", "0 WETH" if rows == [66] else "0 USDC")])
            minimum = ("Receive at least", "0.000001 USDC") if rows == [65] else ("Receive at least (ETH, wei)", "1 ETH")
            self.check_fields(pages[payout:], [("Recipient", WALLET), minimum])
        if aword(WALLET) in data:
            self.assertIn("0x" + WALLET.hex(), self.flat(screens).lower())
        return self._first_pages()

    def flat(self, screens):
        """Every screen's text joined: a long value pages across screens."""
        return "".join(b.replace("\n", "") for _, b in screens)

    def has(self, screens, text):
        self.assertTrue(any(text in b for _, b in screens), "%r not in\n%s" % (text, self.shows(screens)))

    # ---- spike: what the language expresses (measured on the alpha emulator) --
    def test_spike_slices_of_bytes_and_arrays_are_not_executable(self):
        # Tuples, address[], struct arrays (Route[]), bytes[] with embedded calls
        # and "[-1]" indexes all run (the replays below). A "[a:b]" slice, the
        # only way to read the tokens out of a packed V3 path, is refused by the
        # compiler because the interpreter has no such step.
        from keepkeylib import erc7730_compiler as C
        sig = "swapExactTokensForTokens(uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline)"
        desc = {"display": {"formats": {sig: {"intent": "x", "fields": [
            {"path": "path.[0:1]", "label": "From", "format": "addressName"}]}}}}
        with self.assertRaises(C.DeviceCannotExecute):
            C.compile_calldata(desc, sig, 1, "0x" + V2_ROUTER_ETH.hex(),
                               capabilities=C.EXTENDED_CAPABILITIES)

    # ---- row 139: Uniswap V2 Router02 -----------------------------------
    def test_row139_v2_swaps(self):
        path = array([aword(USDC_ETH), aword(WETH_ETH)])
        data = sel("38ed1739") + enc([word(2500 * 10**6), word(10**18), path, aword(WALLET), word(DEADLINE)])
        s = self.run_program([139], "V2 swapExactTokensForTokens, 2500 USDC for at least 1 WETH (Ethereum)",
                             "v2-swapExactTokensForTokens-1", 1, V2_ROUTER_ETH, 0, data)
        self.check_fields(s, [("Spend", "2500 USDC"), ("Receive at least", "1 WETH"), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you spend", USDC_ETH), ("Token you receive", WETH_ETH)])
        self.has(s, "2500 USDC")
        data = sel("7ff36ab5") + enc([word(2000 * 10**6), array([aword(WETH_ETH), aword(USDC_ETH)]),
                                      aword(WALLET), word(DEADLINE)])
        s = self.run_program([139], "V2 swapExactETHForTokens, 1 ETH for at least 2000 USDC (Ethereum)",
                             "v2-swapExactETHForTokens-1", 1, V2_ROUTER_ETH, ETH, data)
        self.check_fields(s, [("ETH you spend", "1 ETH"), ("Receive at least", "2000 USDC"), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you receive", USDC_ETH)])
        self.has(s, "2000 USDC")

    # ---- rows 140, 141, 67: V3 SwapRouter / SwapRouter02 ------------------
    def test_rows140_141_67_single_and_path_swaps(self):
        single = enc([aword(WETH_ETH), aword(USDC_ETH), word(500), aword(WALLET),
                      word(DEADLINE), word(10**18), word(2000 * 10**6), word(0)])
        data = sel("414bf389") + single
        s = self.run_program([140], "SwapRouter exactInputSingle, 1 WETH for at least 2000 USDC (Ethereum)",
                             "v3-exactInputSingle-1", 1, V3_ROUTER, 0, data)
        self.check_fields(s, [("Spend", "1 WETH"), ("Receive at least", "2000 USDC"), ("Recipient", WALLET),
                              ("Pool fee (hundredths of a bip)", 500)])
        self.check_fields(s, [("Token you spend", WETH_ETH), ("Token you receive", USDC_ETH)])
        self.has(s, "2000 USDC")
        path = WETH_ETH + (500).to_bytes(3, "big") + USDC_ETH
        params = enc([dyn(path), aword(WALLET), word(DEADLINE), word(10**18), word(2000 * 10**6)])
        data = sel("c04b8d59") + word(32) + params
        s = self.run_program([140, 67], "SwapRouter exactInput along a packed path (Ethereum)",
                             "v3-exactInput-1", 1, V3_ROUTER, 0, data,
                             note="the firmware reads the packed path (uniswapV3Path): every token and fee")
        self.check_fields(s, [("Spend", "1 WETH"), ("Receive at least", "2000 USDC"), ("Recipient", WALLET),
                              ("Path (token, fee, token, ...)", "via 500")])
        self.check_fields(s, [(PATH_LABEL, f"{WETH_NODE}\nvia 500\n{USDC_NODE}")])
        self.has(s, "Path")
        self.has(s, "via 500")
        self.has(s, "1 WETH")
        self.has(s, "2000 USDC")
        self.assertIn("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", self.flat(s))
        self.assertIn("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", self.flat(s))
        single02 = enc([aword(WETH_BASE), aword(USDC_BASE), word(500), aword(WALLET),
                        word(10**18), word(2000 * 10**6), word(0)])
        data = sel("04e45aaf") + single02
        s = self.run_program([140, 67], "SwapRouter02 exactInputSingle, 1 WETH for at least 2000 raw USDC (Base)",
                             "r02-exactInputSingle-8453", 8453, ROUTER02_BASE, 0, data)
        self.check_fields(s, [("Spend", raw(ETH, WETH_BASE)), ("Receive at least", raw(2_000_000_000, USDC_BASE)),
                              ("Pool fee (hundredths of a bip)", 500), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you spend", WETH_BASE), ("Token you receive", USDC_BASE)])
        self.has(s, "unknown token")
        self.has(s, "1000000000000000000\nunknown token\n0x4200000000000000000000000000000000000006")

    def test_rows140_67_multi_hop_and_exact_output_paths(self):
        """Every hop of a packed path, and exact output (path written output first)."""
        dai = H("6b175474e89094c44da98b954eedeac495271d0f")
        path = USDC_ETH + (100).to_bytes(3, "big") + WETH_ETH + (3000).to_bytes(3, "big") + dai
        params = enc([dyn(path), aword(WALLET), word(DEADLINE), word(2500 * 10**6), word(2400 * ETH)])
        s = self.run_program([140, 67], "SwapRouter exactInput, two hops USDC -> WETH -> DAI (Ethereum)",
                             "v3-exactInput-1", 1, V3_ROUTER, 0, sel("c04b8d59") + word(32) + params)
        self.check_fields(s, [("Spend", "2500 USDC"), ("Receive at least", "2400 DAI"), ("Recipient", WALLET),
                              ("Path (token, fee, token, ...)", "via 100"), ("Path (token, fee, token, ...)", "via 3000")])
        self.check_fields(s, [(PATH_LABEL, f"{USDC_NODE}\nvia 100\n{WETH_NODE}\nvia 3000\nDAI\n0x{dai.hex()}")])
        t = self.flat(s)
        for want in ("via 100", "via 3000", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                     "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "0x6B175474E89094C44Da98b954EedeAC495271d0F"):
            self.assertIn(want, t)
        self.has(s, "2500 USDC")
        self.has(s, "2400 DAI")
        # exactOutput: receive exactly 2000 USDC (the path's first token), spend at most 1 WETH (its last)
        out_path = USDC_ETH + (500).to_bytes(3, "big") + WETH_ETH
        params = enc([dyn(out_path), aword(WALLET), word(DEADLINE), word(2000 * 10**6), word(ETH)])
        s = self.run_program([140, 67], "SwapRouter exactOutput, receive exactly 2000 USDC for at most 1 WETH (Ethereum)",
                             "v3-exactOutput-1", 1, V3_ROUTER, 0, sel("f28c0498") + word(32) + params)
        self.check_fields(s, [("Receive exactly", "2000 USDC"), ("Spend at most", "1 WETH"), ("Recipient", WALLET),
                              ("Path, output token first (token, fee, token, ...)", "via 500")])
        self.check_fields(s, [("Path, output token first (token, fee, token, ...)", f"{USDC_NODE}\nvia 500\n{WETH_NODE}")])
        self.has(s, "Receive exactly:\n2000 USDC")
        self.has(s, "Spend at most:\n1 WETH")
        self.has(s, "via 500")

    def test_row149_slipstream_exact_input_path(self):
        path = WETH_BASE + (100).to_bytes(3, "big") + USDC_BASE
        params = enc([dyn(path), aword(WALLET), word(DEADLINE), word(ETH), word(2000 * 10**6)])
        s = self.run_program([149], "Slipstream exactInput along a path, WETH -> USDC, tick spacing 100 (Base)",
                             "slip-exactInput-8453", 8453, SLIP_ROUTER, 0,
                             SEL["slip-exactInput-8453"] + word(32) + params)
        self.check_fields(s, [("Spend", raw(ETH, WETH_BASE)), ("Receive at least", raw(2_000_000_000, USDC_BASE)),
                              ("Path (token, tick spacing, token, ...)", "via 100"), ("Recipient", WALLET)])
        self.check_fields(s, [("Path (token, tick spacing, token, ...)", f"unknown token\n0x{WETH_BASE.hex()}\nvia 100\nunknown token\n0x{USDC_BASE.hex()}")])
        t = self.flat(s)
        self.has(s, "1000000000000000000\nunknown token\n0x4200000000000000000000000000000000000006")
        self.assertIn("via 100", t)
        self.assertIn("0x4200000000000000000000000000000000000006", t)
        self.assertIn("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", t)

    # ---- rows 65, 66, 68, 141: SwapRouter02 multicall -----------------------
    def multicall(self, steps):
        return sel("5ae401dc") + enc([word(DEADLINE), array_of_bytes(steps)])

    def test_rows65_66_68_multicall_swap_and_unwrap(self):
        r02 = ROUTER02_ETH
        path = WETH_ETH + (500).to_bytes(3, "big") + USDC_ETH
        swap = sel("b858183f") + word(32) + enc([dyn(path), aword(H("0000000000000000000000000000000000000002")),
                                                  word(10**18), word(0)])
        unwrap = sel("49404b7c") + enc([word(10**18), aword(WALLET)])
        inner = [("r02-exactInput-1", r02, sel("b858183f")), ("r02-unwrapWETH9-1", r02, sel("49404b7c"))]
        s = self.run_program([68, 141], "SwapRouter02 multicall: exactInput (recipient = the router) then unwrapWETH9 (Ethereum)",
                             "r02-multicall-deadline-1", 1, r02, 0, self.multicall([swap, unwrap]),
                             inner=inner, note="every step is its own certified definition")
        self.check_fields(s, [("Spend", "1 WETH"), ("Receive at least", "0 USDC"), ("Receive at least (ETH, wei)", "1 ETH")])
        self.assertTrue(any(t == "Inner action" for t, _ in s), self.shows(s))
        self.has(s, "via 500")
        self.check_fields(s, [(PATH_LABEL, f"{WETH_NODE}\nvia 500\n{USDC_NODE}")])
        self.has(s, "1 WETH")

    def test_rows65_66_multicall_with_fees(self):
        r02 = ROUTER02_ETH
        path = USDC_ETH + (500).to_bytes(3, "big") + WETH_ETH
        swap = sel("b858183f") + word(32) + enc([dyn(path), aword(H("0000000000000000000000000000000000000002")),
                                                  word(2500 * 10**6), word(0)])
        fee_recipient = H("1111111111111111111111111111111111111111")
        sweep = sel("e0e189a0") + enc([aword(USDC_ETH), word(1), aword(WALLET), word(25), aword(fee_recipient)])
        unwrap_fee = sel("9b2c0a37") + enc([word(10**18), aword(WALLET), word(25), aword(fee_recipient)])
        inner = [("r02-exactInput-1", r02, sel("b858183f")), ("r02-sweepTokenWithFee-1", r02, sel("e0e189a0")),
                 ("r02-unwrapWETH9WithFee-1", r02, sel("9b2c0a37"))]
        s = self.run_program([66], "SwapRouter02 multicall: exactInput then unwrapWETH9WithFee (Ethereum)",
                             "r02-multicall-deadline-1", 1, r02, 0, self.multicall([swap, unwrap_fee]),
                             inner=inner)
        self.assertTrue(any(t == "Inner action" for t, _ in s), self.shows(s))
        self.check_fields(s, [("Spend", "2500 USDC"), ("Receive at least", "0 WETH"), ("Receive at least (ETH, wei)", "1 ETH")])
        self.has(s, "2500 USDC")
        self.has(s, "1 ETH")
        self.check_fields(s, [(PATH_LABEL, f"{USDC_NODE}\nvia 500\n{WETH_NODE}")])
        self.check_fee(s, fee_recipient)
        path2 = WETH_ETH + (500).to_bytes(3, "big") + USDC_ETH
        swap2 = sel("b858183f") + word(32) + enc([dyn(path2), aword(H("0000000000000000000000000000000000000002")),
                                                   word(10**18), word(0)])
        s = self.run_program([65], "SwapRouter02 multicall: exactInput then sweepTokenWithFee (Ethereum)",
                             "r02-multicall-deadline-1", 1, r02, 0, self.multicall([swap2, sweep]),
                             inner=inner)
        self.assertTrue(any("Fee goes to" in b for _, b in s), self.shows(s))
        self.has(s, "via 500")

        self.check_fields(s, [("Spend", "1 WETH"), ("Receive at least", "0 USDC"), ("Receive at least", "0.000001 USDC")])
        self.check_fields(s, [("Token", USDC_ETH)])
        self.check_fields(s, [(PATH_LABEL, f"{WETH_NODE}\nvia 500\n{USDC_NODE}")])
        self.has(s, "1 WETH")
        self.has(s, "0.000001 USDC")
        self.check_fee(s, fee_recipient)

    def check_fee(self, screens, recipient):
        self.check_fields(screens, [("Fee (hundredths of a percent)", 25), ("Fee goes to", recipient)])
        self.assertIn(("Inner field", "Fee (hundredths of a percent):\n25"), screens)
        self.assertIn(("Inner field", "Fee goes to:\n0x" + recipient.hex()), screens)

    # ---- rows 142, 143: NonfungiblePositionManager -------------------------
    def test_rows142_143_position_manager(self):
        mint = enc([aword(USDC_BASE), aword(WETH_BASE), word(500), word(2**256 - 887270),
                    word(887270), word(1000 * 10**6), word(5 * 10**17), word(0), word(0),
                    aword(WALLET), word(DEADLINE)])
        s = self.run_program([142], "NPM mint, USDC/WETH 0.05% pool (Base)", "npm-mint-8453", 8453, NPM_BASE, 0,
                             sel("88316456") + mint)
        self.check_fields(s, [("Pool fee (hundredths of a bip)", 500), ("Position NFT goes to", WALLET),
                              ("Deposit up to", raw(10**9, USDC_BASE)), ("Deposit up to", raw(ETH // 2, WETH_BASE)),
                              ("At least", raw(0, USDC_BASE)), ("At least", raw(0, WETH_BASE))])
        self.check_fields(s, [("Token 0", USDC_BASE), ("Token 1", WETH_BASE)])
        self.has(s, "1000000000\nunknown token\n0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        self.has(s, "500000000000000000\nunknown token\n0x4200000000000000000000000000000000000006")
        s = self.run_program([143], "NPM collect (Base)", "npm-collect-8453", 8453, NPM_BASE, 0,
                             sel("fc6f7865") + enc([word(1234567), aword(WALLET), word(2**128 - 1), word(2**128 - 1)]))
        self.check_fields(s, [("Tokens go to", WALLET), ("Position (NFT id)", 1234567)])
        self.assertIn("tokens go to:\n0x" + WALLET.hex(), self.shows(s).lower())
        for i in (0, 1):
            self.check_fields(s, [(f"Up to token {i} (raw units)", 2**128 - 1)])
        s = self.run_program([143], "NPM decreaseLiquidity (Base)", "npm-decreaseLiquidity-8453", 8453, NPM_BASE, 0,
                             sel("0c49ccbe") + enc([word(1234567), word(10**12), word(0), word(0), word(DEADLINE)]))
        self.check_fields(s, [("Position (NFT id)", 1234567), ("Liquidity to remove", 10**12),
                              ("At least token 0 (raw units)", 0), ("At least token 1 (raw units)", 0)])
        self.has(s, "1000000000000")
        self.has(s, "1234567")
        s = self.run_program([143], "NPM burn (Base)", "npm-burn-8453", 8453, NPM_BASE, 0,
                             sel("42966c68") + word(1234567))
        self.check_fields(s, [("Position (NFT id)", 1234567)])
        self.has(s, "1234567")

    # ---- rows 146, 147: Aerodrome classic router -------------------------
    def test_rows146_147_aerodrome_router(self):
        factory = H("420dd381b31aef6683db6b902084cb0ffece40da")
        route = [aword(AERO) + aword(WETH_BASE) + word(0) + aword(factory)]
        data = sel("cac88ea9") + enc([word(100 * ETH), word(0), array(route), aword(WALLET), word(DEADLINE)])
        s = self.run_program([146], "Aerodrome swapExactTokensForTokens, 100 AERO for WETH, one volatile hop (Base)",
                             "aero-swapExactTokensForTokens-8453", 8453, AERO_ROUTER, 0, data)
        self.has(s, "Spend:\n100000000000000000000\nunknown token\n0x940181a94A35A4569E4529A3CDfB74e38FD98631")
        self.check_fields(s, [("Spend", raw(100 * ETH, AERO)), ("Receive at least", raw(0, WETH_BASE)), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you spend", AERO), ("Token you receive", WETH_BASE), ("Pool factory (per hop)", factory)])
        self.has(s, "Spend")
        s = self.run_program([147], "Aerodrome addLiquidity, AERO/WETH volatile (Base)", "aero-addLiquidity-8453", 8453,
                             AERO_ROUTER, 0, sel("5a47ddc3") + enc([aword(AERO), aword(WETH_BASE), word(0), word(100 * ETH),
                                                                    word(ETH), word(0), word(0), aword(WALLET), word(DEADLINE)]))
        self.check_fields(s, [("Deposit up to", raw(100 * ETH, AERO)), ("Deposit up to", raw(ETH, WETH_BASE)),
                              ("At least", raw(0, AERO)), ("At least", raw(0, WETH_BASE)), ("LP tokens go to", WALLET)])
        self.check_fields(s, [("Token A", AERO), ("Token B", WETH_BASE)])

    def test_rows146_147_aerodrome_eth_variants_and_liquidity(self):
        """The ETH-in / ETH-out swaps, addLiquidityETH and removeLiquidity
        (compile-only in round 1), byte-exact from the verified Router ABI."""
        factory = H("420dd381b31aef6683db6b902084cb0ffece40da")  # Aerodrome PoolFactory
        to_aero = [aword(WETH_BASE) + aword(AERO) + word(0) + aword(factory)]
        data = sel("903638a4") + enc([word(90 * ETH), array(to_aero), aword(WALLET), word(DEADLINE)])
        s = self.run_program([146], "Aerodrome swapExactETHForTokens, 0.05 ETH for at least 90 AERO (Base)",
                             "aero-swapExactETHForTokens-8453", 8453, AERO_ROUTER, 5 * 10**16, data,
                             selector=sel("903638a4"))
        self.check_fields(s, [("ETH you spend", "0.05 ETH"), ("Receive at least", raw(90 * ETH, AERO)), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you receive", AERO), ("Pool factory (per hop)", factory)])
        self.has(s, "0.05 ETH")
        self.assertIn("0x940181a94A35A4569E4529A3CDfB74e38FD98631", self.flat(s))
        to_weth = [aword(AERO) + aword(WETH_BASE) + word(0) + aword(factory)]
        data = sel("c6b7f1b6") + enc([word(100 * ETH), word(4 * 10**16), array(to_weth), aword(WALLET),
                                      word(DEADLINE)])
        s = self.run_program([146], "Aerodrome swapExactTokensForETH, 100 AERO for at least 0.04 ETH (Base)",
                             "aero-swapExactTokensForETH-8453", 8453, AERO_ROUTER, 0, data,
                             selector=sel("c6b7f1b6"))
        self.has(s, "Spend:\n100000000000000000000\nunknown token\n0x940181a94A35A4569E4529A3CDfB74e38FD98631")
        self.check_fields(s, [("Spend", raw(100 * ETH, AERO)), ("Receive at least (ETH, wei)", "0.04 ETH"), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you spend", AERO), ("Pool factory (per hop)", factory)])
        self.has(s, "0.04 ETH")
        self.assertIn("0x940181a94A35A4569E4529A3CDfB74e38FD98631", self.flat(s))
        data = sel("b7e0d4c0") + enc([aword(AERO), word(0), word(100 * ETH), word(99 * ETH),
                                      word(4 * 10**16), aword(WALLET), word(DEADLINE)])
        s = self.run_program([147], "Aerodrome addLiquidityETH, 100 AERO + 0.05 ETH, volatile pool (Base)",
                             "aero-addLiquidityETH-8453", 8453, AERO_ROUTER, 5 * 10**16, data,
                             selector=sel("b7e0d4c0"))
        self.check_fields(s, [("Deposit up to", raw(100 * ETH, AERO)), ("At least", raw(99 * ETH, AERO)),
                              ("ETH you deposit", "0.05 ETH"), ("At least ETH (wei)", "0.04 ETH"), ("LP tokens go to", WALLET)])
        self.check_fields(s, [("Token", AERO)])
        data = sel("0dede6c4") + enc([aword(AERO), aword(WETH_BASE), word(0), word(3 * 10**18),
                                      word(10 * ETH), word(10**16), aword(WALLET), word(DEADLINE)])
        s = self.run_program([147], "Aerodrome removeLiquidity, AERO/WETH volatile (Base)",
                             "aero-removeLiquidity-8453", 8453, AERO_ROUTER, 0, data,
                             selector=sel("0dede6c4"))
        self.check_fields(s, [("LP tokens to burn (raw units)", 3 * ETH), ("Tokens go to", WALLET),
                              ("At least", raw(10 * ETH, AERO)), ("At least", raw(10**16, WETH_BASE))])
        self.check_fields(s, [("Token A", AERO), ("Token B", WETH_BASE)])

    # ---- row 149: Slipstream ----------------------------------------------
    def test_row149_slipstream(self):
        single = enc([aword(WETH_BASE), aword(USDC_BASE), word(100), aword(WALLET), word(DEADLINE),
                      word(10**18), word(2000 * 10**6), word(0)])
        s = self.run_program([149], "Slipstream exactInputSingle, 1 WETH for USDC, tick spacing 100 (Base)",
                             "slip-exactInputSingle-8453", 8453, SLIP_ROUTER, 0, SEL["slip-exactInputSingle-8453"] + single)
        self.check_fields(s, [("Spend", raw(ETH, WETH_BASE)), ("Receive at least", raw(2_000_000_000, USDC_BASE)),
                              ("Tick spacing", 100), ("Recipient", WALLET)])
        self.check_fields(s, [("Token you spend", WETH_BASE), ("Token you receive", USDC_BASE)])
        self.has(s, "Tick spacing")
        self.has(s, "1000000000000000000\nunknown token\n0x4200000000000000000000000000000000000006")

    # ---- row 150: gauge, row 151: veAERO --------------------------------
    def test_row150_gauge_per_address(self):
        s = self.run_program([150], "gauge deposit(uint256) on the WETH/USDC gauge (Base)", "gauge-deposit-8453-519bbd1d", 8453,
                             GAUGE, 0, sel("b6b55f25") + word(5 * ETH))
        self.check_fields(s, [("LP tokens (raw units)", 5 * ETH)])
        s = self.run_program([150], "gauge getReward(account) (Base)", "gauge-getReward-8453-519bbd1d", 8453, GAUGE, 0,
                             sel("c00007b0") + aword(WALLET))
        self.check_fields(s, [("Rewards for", WALLET)])

    def test_row151_veaero(self):
        s = self.run_program([151], "veAERO createLock, 1000 AERO for 4 years (Base)", "veaero-createLock-8453", 8453,
                             VEAERO, 0, sel("b52c05fe") + word(1000 * ETH) + word(4 * 365 * 86400))
        self.check_fields(s, [("AERO to lock (raw units, 18 decimals)", 1000 * ETH)])

    def test_row151_veaero_vote_and_claims(self):
        """Voter and RewardsDistributor (addresses read from VotingEscrow on
        chain); real Base pools, gauges and their fee / bribe contracts."""
        voter, dist = H("16613524e02ad97edfef371bc883f2f5d6c480a5"), H("227f65131a261548b057215bb1d5ab2997964c7d")
        pools = [H("cdac0d6c6c59727a65f871236188350531885c43"), H("7f670f78b17dec44d5ef68a48740b6f8849cc2e6")]
        gauges = [H("519bbd1dd8c6a94c46080e24f316c14ee758c025"), H("96a24ab830d4ec8b1f6f04ceac104f1a3b211a01")]
        fees = [H("14df87824a11dc27aff185d3149e05aaa4735f60"), H("146433c5480d8136eece2a52951d8bd05fd6bab6")]
        bribes = [H("3371753209ea6975be5df825aece63766e374441"), H("51ae0fbffbe6770cade1423fb873e83758be00e3")]
        lock = 21497
        s = self.run_program([151], "Aerodrome Voter vote, lock 21497 split 70/30 over two pools (Base)",
                             "veaero-vote-8453", 8453, voter, 0,
                             sel("7ac09bf7") + enc([word(lock), array([aword(p) for p in pools]),
                                                    array([word(7000), word(3000)])]))
        self.check_fields(s, [("Lock (NFT id)", lock)])
        for i, pool in enumerate(pools):
            self.check_fields([(t, b) for t, b in s if t == f"Signer field {i+1} of 2"],
                              [("Pool (per vote)", pool), ("Weight (per vote)", (7000, 3000)[i])])
        for sig, id_, label in (("310bd74b", "veaero-reset-8453", "reset"), ("32145f90", "veaero-poke-8453", "poke")):
            s = self.run_program([151], "Aerodrome Voter %s, lock 21497 (Base)" % label, id_, 8453, voter, 0,
                                 sel(sig) + word(lock))
            self.check_fields(s, [("Lock (NFT id)", lock)])
        toks = ("d", word(2) + enc([array([aword(WETH_BASE), aword(USDC_BASE)]), array([aword(AERO)])]))
        for sig, id_, contracts in (("7715ee75", "veaero-claimBribes-8453", bribes),
                                    ("666256aa", "veaero-claimFees-8453", fees)):
            s = self.run_program([151], "Aerodrome Voter %s, lock 21497, two reward contracts (Base)" % id_.split("-")[1],
                                 id_, 8453, voter, 0,
                                 sel(sig) + enc([array([aword(c) for c in contracts]), toks, word(lock)]))
            role = "Bribe contract" if contracts == bribes else "Fee contract"
            self.check_fields(s, [("Lock (NFT id)", lock)] + [(role, c) for c in contracts])
        s = self.run_program([151], "Aerodrome Voter claimRewards, two gauges (Base)", "veaero-claimRewards-8453", 8453,
                             voter, 0, sel("f9f031df") + enc([array([aword(g) for g in gauges])]))
        self.check_fields(s, [("Gauge", g) for g in gauges])
        s = self.run_program([151], "Aerodrome RewardsDistributor claim, lock 21497 (Base)", "veaero-rebase-claim-8453",
                             8453, dist, 0, sel("379607f5") + word(lock))
        self.check_fields(s, [("Lock (NFT id)", lock)])
        s = self.run_program([151], "Aerodrome RewardsDistributor claimMany, locks 21497 and 21498 (Base)",
                             "veaero-rebase-claimMany-8453", 8453, dist, 0,
                             sel("925489a8") + enc([array([word(lock), word(lock + 1)])]))
        self.check_fields(s, [("Lock (NFT id)", lock), ("Lock (NFT id)", lock + 1)])

    # ---- rows 18, 80: 0x AllowanceHolder ---------------------------------
    def test_rows18_80_zerox_exec(self):
        settler = H("1111111111111111111111111111111111111111")
        data = sel("2213bc0b") + enc([aword(settler), aword(USDC_BASE), word(250 * 10**6), aword(settler),
                                      dyn(bytes(range(1, 101)))])
        s = self.run_program([18, 80], "0x AllowanceHolder exec, spend 250 raw USDC (Base)", "zerox-exec-8453", 8453,
                             ALLOWANCE_HOLDER, 0, data)
        self.check_fields(s, [("Spend (pulled from you)", raw(250_000_000, USDC_BASE)), ("ETH sent", "0 Wei"),
                              ("Spender (settler)", settler), ("Call target", settler)])
        self.check_fields(s, [("Token you spend", USDC_BASE)])
        self.has(s, "Spend")
        self.has(s, "250000000\nunknown token\n0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        self.has(s, "0x" + settler.hex())


def array_of_bytes(items):
    """bytes[]: offsets then length-prefixed padded bodies."""
    n = len(items)
    heads, tails = b"", b""
    base = 32 * n
    for it in items:
        heads += word(base + len(tails))
        tails += word(len(it)) + pad(it)
    return ("d", word(n) + heads + tails)
