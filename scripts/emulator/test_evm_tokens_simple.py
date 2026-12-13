"""evm-tokens-simple: replay swaps.pro ledger rows on a blank-flash emulator.

Every definition is wrapped in a certified envelope signed by the public TEST
root and delegate of keepkey-vault's unit tests (never the issuer), made by
tools/certify.ts into fixtures/evm_tokens_simple_certified.json. The emulator
must run with KK_CLEARSIGN_TEST_ROOT set to that root's public key (the fixture
records it). Real chain ids, contract addresses and selectors; amounts and the
one non-contract address (a public wallet) are fixed fixtures. The verbatim
device screens are appended to $KK_REPLAY_OUT (markdown) when it is set.

Run: pytest scripts/emulator/test_evm_tokens_simple.py from python-keepkey's
tests directory, as the other scripts/emulator tests do.
"""
import os
import re

import common
from confirmation_pages import ConfirmationPages
from keepkeylib import messages_pb2 as proto
from keepkeylib.signed_metadata import (
    ARG_FORMAT_ADDRESS, ARG_FORMAT_AMOUNT, ARG_FORMAT_TOKEN_AMOUNT,
    serialize_schema_metadata, sign_metadata, test_signer_compressed_pubkey)
from keepkeylib.tools import parse_path

TEST_KEY_ID = 3
PATH = "44'/60'/0'/0/0"
WALLET = bytes.fromhex("d8da6bf26964af9d7eed9e03e53415d37aa96045")
WALLET_CS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"  # as the device shows it
PERMIT2_CS = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
ROUTER02_CS = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"

STETH = bytes.fromhex("ae7ab96520de3a18e5e111b5eaab095312d7fe84")
PERMIT2 = bytes.fromhex("000000000022d473030f116ddee9f6b43ac78ba3")
PRO_PASS = bytes.fromhex("568fcbade475c1f20ed9a5155814eeeadf9c69ef")
SUSDE = bytes.fromhex("9d39a5de30e57443bff2a8307a4256c8797a3497")
USDC_BASE = bytes.fromhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913")
USDC_ETH = bytes.fromhex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
SUSDAI = bytes.fromhex("0b2b2b2076d95dda7817e785989fe353fe955ef9")
# chain id -> (wrapped native contract, ticker)
WRAPPED = {
    1: (bytes.fromhex("c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"), "WETH"),
    10: (bytes.fromhex("4200000000000000000000000000000000000006"), "WETH"),
    8453: (bytes.fromhex("4200000000000000000000000000000000000006"), "WETH"),
    42161: (bytes.fromhex("82af49447d8a07e3bd95bd0d56f35241523fbab1"), "WETH"),
    137: (bytes.fromhex("0d500b1d8e8ef31e21c99d1db9a6444d3adf1270"), "WPOL"),
    56: (bytes.fromhex("bb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"), "WBNB"),
    43114: (bytes.fromhex("b31f66aa3c1e785363f0875a1b74e27b85fd66c7"), "WAVAX"),
}


def word(n):
    return int(n).to_bytes(32, "big")


def aword(a):
    return b"\0" * 12 + a


def sel(hexs):
    return bytes.fromhex(hexs)


import json

import evm_tokens_simple_defs as defs
import evm_tokens_simple_programs as progs
from keepkeylib import erc7730
from keepkeylib import messages_ethereum_pb2 as eth
from test_msg_ethereum_erc7730_runtime import Erc7730Harness

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                       "evm_tokens_simple_certified.json")
CERTIFIED = json.load(open(FIXTURE))
DELEGATE = 0x80
REPLAY_OUT = os.environ.get("KK_REPLAY_OUT")
ETH = 10**18
VALUE_ROLE = {d["id"]: d for d in defs.definitions()}


def tail(addr_or_none=None):
    return aword(addr_or_none or WALLET)


class EvmTokensSimple(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_message("EthereumTxMetadata")
        self.assertEqual(os.environ.get("KK_CLEARSIGN_TEST_ROOT"),
                         CERTIFIED["__test_root_public_key"])
        self.setup_mnemonic_nopin_nopassphrase()
        self._drop_setup_screenshots()

    def definition(self, id_):
        return bytes.fromhex(CERTIFIED[id_])

    def run_tx(self, rows, label, chain, to, value, data, id_=None,
               envelope=None):
        """Sign one tx, with its certified definition when given; return the
        (title, body) of every confirmation, in order."""
        blob = envelope if envelope is not None else (
            self.definition(id_) if id_ else None)
        if blob is not None:
            resp = self.client.ethereum_send_tx_metadata(
                signed_payload=blob, metadata_version=3, key_id=DELEGATE)
            self.assertEqual(resp.classification, 1)
        screens = []
        pages = ConfirmationPages()
        orig = self.client.callback_ButtonRequest

        def cb(msg):
            screens.append(self.client.debug.read_confirm_text())
            pages.add(msg.code, screens[-1])
            self.client.debug.press_yes()
            return proto.ButtonAck()

        self.client.callback_ButtonRequest = cb
        try:
            sig = self.client.ethereum_sign_tx(
                n=parse_path(PATH), nonce=7, gas_price=20 * 10**9,
                gas_limit=100000, to=to, value=value, data=data,
                chain_id=chain)
        finally:
            self.client.callback_ButtonRequest = orig
        self.assertEqual(len(sig[1]), 32)
        screens = [(title, body) for _, title, body in pages]
        self.record(rows, label, chain, to, value, data, blob, screens)
        return screens

    def record(self, rows, label, chain, to, value, data, blob, screens):
        if to is not None:
            self.assertTrue(any(t.startswith(("Transaction", "Tx on ")) and b.endswith(f"paying up to 0.002 {defs.WRAPPED[chain][2]} for gas?") for t, b in screens), screens)
        if not REPLAY_OUT:
            return
        with open(REPLAY_OUT, "a") as out:
            out.write("### Rows %s: %s\n\n" % (rows, label))
            out.write("- personal message, %d B\n" % len(data) if to is None else
                      "- chain %d, to `0x%s`, value %d wei, calldata %d B%s\n" % (
                chain, to.hex(), value, len(data),
                ", selector `0x%s`" % data[:4].hex() if data else ""))
            out.write("- definition: %s\n\n" % (
                "none (firmware path)" if blob is None else
                "TEST-root certified, %d B" % len(blob)))
            for i, (title, body) in enumerate(screens, 1):
                out.write("Screen %d, title `%s`:\n\n```\n%s\n```\n\n" % (
                    i, title, body))

    def texts(self, screens):
        return ["%s|%s" % s for s in screens]

    def check_fields(self, screens, pairs):
        self.assertTrue(screens)
        for label, value in pairs:
            value = "0x" + value.hex() if isinstance(value, bytes) else value
            pattern = r"(?<![\w.])" + re.escape(value) + r"(?![\w.])"
            self.assertTrue(any(re.search(pattern, b, re.I) for t, b in screens
                                if t == label or b.startswith(label + ":\n")), (label, value, screens))

    def check_payment(self, screens, amount, address, title="Send"):
        self.check_fields(screens, [(title, amount), (title, address)])

    def assertShows(self, screens, title, body):
        self.check_fields(screens, [(title, body)])
        self.assertIn((title, body), screens, "\n".join(self.texts(screens)))

    def assertSays(self, screens, title, sentence):
        """A sentence is shown whole: on one screen, or paged as `title k/n`
        screens that read back as it, joined. No address is shortened."""
        self.assertNotIn("...", sentence)
        said, run = [], None
        for t, b in screens:
            m = re.match(r"^(.*) (\d+)/(\d+)$", t)
            if m and m.group(1) == title:
                run = (run or "") + (" " if run and not run.endswith(" ") else "") + b
                if m.group(2) == m.group(3):
                    said.append(run)
                    run = None
            elif t == title:
                said.append(b)
        norm = lambda x: " ".join(x.split())
        self.check_fields([(title, norm(x)) for x in said], [(title, norm(sentence))])
        self.assertIn(norm(sentence), [norm(x) for x in said],
                      "\n".join(self.texts(screens)))
        self.assertFalse(any("..." in b for _, b in screens),
                         "\n".join(self.texts(screens)))

    # ---- flat definitions, one replay per definition -------------------
    def flat(self, id_, value, args, label, rows=None):
        d = VALUE_ROLE[id_]
        data = bytes.fromhex(d["selector"][2:]) + b"".join(args)
        self.assertEqual(len(data), defs.calldata_len(d))
        return self.run_tx(rows or d["rows"], label, d["chain"],
                           bytes.fromhex(d["contract"][2:]), value, data, id_)

    def test_row11_lido_submit(self):
        s = self.flat("lido-submit", ETH, [aword(WALLET)],
                      "Lido stake 1 ETH, referral = public wallet")
        self.assertShows(s, "Lido stake", "Stake 1 ETH with Lido and receive stETH")
        self.assertShows(s, "referral", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")

    def test_rows15_16_145_wrap_unwrap_every_chain(self):
        for chain, (_, wrapped, native) in defs.WRAPPED.items():
            s = self.flat("wrap-deposit-%d" % chain, 5 * 10**17, [],
                          "Wrap 0.5 %s into %s (chain %d)" % (native, wrapped, chain))
            self.assertShows(s, "Wrap " + native,
                             "Wrap 0.5 %s into %s, one for one" % (native, wrapped))
            s = self.flat("wrap-withdraw-%d" % chain, 0,
                          [word(5 * 10**17)],
                          "Unwrap 0.5 %s into %s (chain %d)" % (wrapped, native, chain))
            self.assertShows(s, "Unwrap " + wrapped,
                             "Unwrap 0.5 %s back into %s, one for one" % (wrapped, native))

    def test_row19_propass_mint(self):
        s = self.flat("propass-mint", 10**16, [],
                      "Pro Pass mint(), price 0.01 ETH (priceWei read on chain)")
        self.assertShows(s, "SwapsPro Pass", "Mint a SwapsPro Pass for 0.01 ETH")

    def test_rows111_112_ethena(self):
        s = self.flat("susde-cooldown-assets", 0, [word(1000 * ETH)],
                      "sUSDe cooldownAssets(1000 USDe)")
        self.assertShows(s, "Ethena cooldown",
                         "Start unstaking sUSDe to receive 1000 USDe after the cooldown")
        s = self.flat("susde-cooldown-shares", 0, [word(1000 * ETH)],
                      "sUSDe cooldownShares(1000 sUSDe)")
        self.assertShows(s, "Ethena cooldown",
                         "Start unstaking 1000 sUSDe for USDe after the cooldown")
        s = self.flat("susde-unstake", 0, [aword(WALLET)],
                      "sUSDe unstake(receiver)")
        self.assertSays(s, "Ethena unstake",
                        "Claim cooled-down USDe from sUSDe to " + WALLET_CS)

    def test_rows109_110_113_vaults(self):
        for name, (chain, contract, share, under, dec) in defs.VAULTS.items():
            n = name.lower()
            s = self.flat(n + "-deposit", 0, [word(2500 * ETH), aword(WALLET)],
                          "%s deposit(2500 %s, receiver)" % (name, under))
            self.assertSays(s, "Deposit " + under,
                            "Deposit 2500 %s into %s, shares go to %s" % (under, share, WALLET_CS))
            s = self.flat(n + "-redeem", 0,
                          [word(2400 * ETH), aword(WALLET), aword(PERMIT2)],
                          "%s redeem(2400 %s, receiver, owner)" % (name, share))
            self.assertSays(s, "Redeem " + share,
                            "Redeem 2400 %s for %s, sent to %s" % (share, under, WALLET_CS))
            self.assertShows(s, "owner", PERMIT2_CS)
            s = self.flat(n + "-withdraw", 0,
                          [word(1000 * ETH), aword(WALLET), aword(PERMIT2)],
                          "%s withdraw(1000 %s, receiver, owner)" % (name, under))
            self.assertSays(s, "Withdraw " + under,
                            "Withdraw 1000 %s from %s, sent to %s" % (under, share, WALLET_CS))
            self.assertShows(s, "owner", PERMIT2_CS)

    def test_row113_susdai_request_redeem(self):
        s = self.flat("susdai-request-redeem", 0,
                      [word(750 * ETH), aword(WALLET), aword(PERMIT2)],
                      "sUSDai requestRedeem(750 sUSDai, controller, owner)")
        self.assertShows(s, "sUSDai request",
                         "Request redemption of 750 sUSDai; USDai is claimed later")
        self.assertShows(s, "controller", WALLET_CS)
        self.assertShows(s, "owner", PERMIT2_CS)

    # ---- the same calls with no definition, for contrast ---------------
    def test_baseline_without_definition(self):
        screens = self.run_tx([11], "Lido submit without definition", 1, STETH,
                              ETH, sel("a1903eab") + aword(WALLET))
        self.check_payment(screens, "Value 1 ETH", STETH, "Unverified Call")
        self.assertIn("Unverified Call", [t for t, _ in screens])


class EvmTokensSimplePrograms(Erc7730Harness, EvmTokensSimple):
    """ERC-7730 programs, streamed the way Desktop sends them: the device is
    given the selector, asks for the calldata, and asks for its definition."""

    def run_program(self, rows, label, id_, chain, to, value, data,
                    contract=None, selector=None):
        envelope = bytes.fromhex(CERTIFIED[id_])
        erc7730.preload(self.client, erc7730.Definition(
            envelope, eth.ERC7730_CALLDATA, chain, contract or to,
            selector or data[:4]))
        self._drop_setup_screenshots()
        start = eth.EthereumSignTx(
            address_n=parse_path(PATH), nonce=b"\x07",
            gas_price=(20 * 10**9).to_bytes(5, "big"), gas_limit=b"\x01\x86\xa0",
            to=to, value=value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big") if value else b"",
            chain_id=chain, data_length=len(data), data_initial_chunk=data[:4])
        result, buttons, passes, _ = self._walk(start, envelope, arguments=data[4:])
        self.assertIsInstance(result, eth.EthereumTxRequest)
        self.assertTrue(result.HasField("signature_r"))
        # Even cache hits send the first request to the host.
        self.assertGreater(self.definition_requests, 0 if len(envelope) <= 1152 else 1)
        screens = self._first_pages()
        self.record(rows, label, chain, to, value, data, envelope, screens)
        return screens

    def test_rows71_78_138_permit2_approve(self):
        USDC_BASE_T = USDC_BASE
        UR = bytes.fromhex("6ff5693b99212da76ad316178a184ab56d299b43")
        for chain, token, symbol in ((8453, USDC_BASE_T, "USDC"),
                                     (1, USDC_ETH, "USDC")):
            data = (sel("87517c45") + aword(token) + aword(UR) +
                    word(25 * 10**6) + word(1893456000))
            s = self.run_program([71, 78, 138], "Permit2.approve(%s, Universal Router, 25 USDC, exp 2030-01-01) chain %d" % (symbol, chain),
                                 "permit2-approve-%d" % chain, chain, PERMIT2, 0,
                                 data)
            amount = "25 USDC" if chain == 1 else "25000000\nunknown token\n0x" + token.hex()
            self.check_fields(s, [("Spender", UR), ("Token", token), ("Allowance", amount)])

    def test_row20_propass_mint_with_voucher(self):
        to = WALLET
        data = (sel("9d252a89") + aword(to) + word(1893456000) + word(96) +
                word(65) + bytes(range(1, 66)) + bytes(31))
        s = self.run_program([20], "Pro Pass mintWithVoucher(to, deadline 2030-01-01, 65-byte signature)",
                             "propass-mintwithvoucher", 8453, PRO_PASS, 0, data)
        self.check_fields(s, [("Pass goes to", WALLET)])

    def test_rows109_110_any_address_vaults(self):
        # A vault no per-vault definition names (Spark sUSDC, Ethereum
        # 0xBc65ad17c5C0a2A4D159fa5a503f4992c7B545FE), reached by the
        # any-address 4626 entries: raw units, addresses whole.
        vault = bytes.fromhex("bc65ad17c5c0a2a4d159fa5a503f4992c7b545fe")
        owner = bytes.fromhex("12" * 20)
        cases = (("6e553f65", [word(2500 * 10**6), aword(WALLET)], "deposit"),
                 ("94bf804d", [word(2400 * 10**6), aword(WALLET)], "mint"),
                 ("b460af94", [word(1000 * 10**6), aword(WALLET), aword(owner)], "withdraw"),
                 ("ba087652", [word(2400 * 10**6), aword(WALLET), aword(owner)], "redeem"))
        for selector, args, name in cases:
            data = sel(selector) + b"".join(args)
            s = self.run_program([109, 110], "ERC-4626 any-address %s on an unnamed vault (Ethereum)" % name,
                                 "erc4626-%s-1" % selector, 1, vault, 0, data,
                                 contract=bytes(20), selector=sel(selector))
            self.assertTrue(any(t == "Contract action" for t, _ in s), s)
            label = {"deposit": "Assets in", "mint": "Shares out", "withdraw": "Assets out", "redeem": "Shares in"}[name]
            self.check_fields(s, [("Send", vault), (label + " (raw units)", str(int.from_bytes(args[0], "big"))),
                                  ("Assets go to" if len(args) == 3 else "Shares go to", WALLET)])
            if len(args) == 3:
                self.check_fields(s, [("Shares burned from", owner)])

    def test_row84_clanker_deploytoken(self):
        data = bytes.fromhex(open(os.path.join(
            os.path.dirname(FIXTURE), "clanker-deploytoken-base.hex")).read().strip()[2:])
        s = self.run_program([84], "Clanker v4 deployToken, Base factory, 0.01 ETH dev buy",
                             "clanker-deploytoken-8453", 8453,
                             bytes.fromhex("E85A59c628F7d27878ACeB4bf3b35733630083a9"),
                             10**16, data)

        def address(index):
            return data[16+32*index:36+32*index]
        for label, index in (("Token admin", 6), ("Pool hook", 26), ("Paired token", 27),
                             ("Liquidity locker", 32), ("MEV module", 56), ("Extension", 61)):
            self.check_fields(s, [(label, address(index))])
        for i in range(2):
            pages = [(t, b) for t, b in s if t == f"Signer field {i+1} of 2"]
            self.check_fields(pages, [("Fee admin", address(41+i)), ("Fee recipient", address(44+i)),
                                      ("Fee share (bps)", ("9000", "1000")[i])])
        self.check_fields(s, [("Position share (bps)", "10000"), ("Extension ETH (wei)", "10000000000000000"),
                              ("ETH sent", "0.01 ETH")])
        # A space inside a signer string is shown as \x20 by design.
        self.assertTrue(any("Example\\x20Coin" in b for _, b in s), s)


MAXU = 2**256 - 1
COW_RELAYER = bytes.fromhex("c92e8bdf79f0507f65a392b0ab4667716bfe0110")
ALLOWANCE_HOLDER = bytes.fromhex("0000000000001ff3684f28c67538d4d072c22734")
LIFI_DIAMOND = bytes.fromhex("1231deb6f5749ef6ce6943a275a1d3e7486f4eae")
THOR_ROUTER = bytes.fromhex("d37bbe5744d730a1d98d8dc97c42f0ca46ad7146")
RELAY_PROXY = bytes.fromhex("bbbfd134e9b44bfb5123898ba36b01de7ab93d98")
SWAP_ROUTER02 = bytes.fromhex("68b3465833fb72a70ecdf485e0e4c7bd8665fc45")
HL_BRIDGE = bytes.fromhex("2df1c51e09aecf9cacb7bc98cb1742757f163df7")
USDC_ARB = bytes.fromhex("af88d065e77c8cc2239327c5edb3a432268e5831")
USDS = bytes.fromhex("dc035d45d973e3ec169d2276ddab16f1e407384f")
SUSDS = bytes.fromhex("a3931d71877c0e7a3148cb7eb4463524fec27fbd")
DEAD = bytes.fromhex("000000000000000000000000000000000000dead")
UNI_NPM = bytes.fromhex("c36442b4a4522e871399cd717abdd847ab11fe88")
AERO_NPM = bytes.fromhex("827922686190790b37229fd06084350e74485b72")
ZORA_TOKEN = bytes.fromhex("1111111111166b7fe7bd91427724b487980afc69")
TRANSFER, APPROVE = sel("a9059cbb"), sel("095ea7b3")
SWAPS_CHALLENGE = ("SwapsPro API access\n\nI control this address and claim SwapsPro "
                   "Pass rate-limit elevation for it.\n"
                   "address: 0xd8da6bf26964af9d7eed9e03e53415d37aa96045\n"
                   "issued: 2026-12-09T09:30:00.000Z")


class EvmTokensSimpleExisting(EvmTokensSimple):
    """Rows the firmware (or an already signed entry) covers with no new
    definition: replayed to record what the device shows."""

    def test_rows_erc20_approve_to_swap_spenders(self):
        for rows, label, spender in (
                ([4], "CoW GPv2VaultRelayer", COW_RELAYER),
                ([17], "0x AllowanceHolder", ALLOWANCE_HOLDER),
                ([23], "LI.FI Diamond", LIFI_DIAMOND),
                ([31], "THORChain router", THOR_ROUTER),
                ([47], "Relay approval proxy", RELAY_PROXY),
                ([64, 74], "Uniswap SwapRouter02", SWAP_ROUTER02)):
            s = self.run_tx(rows, "approve 25000 USDC to %s (Ethereum)" % label,
                            1, USDC_ETH, 0, APPROVE + aword(spender) + word(25000 * 10**6))
            self.check_payment(s, "25000 USDC", spender, "Approve")
        # LI.FI also resets the allowance first.
        s = self.run_tx([23], "approve(0) reset to the LI.FI Diamond", 1, USDC_ETH, 0,
                        APPROVE + aword(LIFI_DIAMOND) + word(0))
        self.assertTrue(any("withdraw USDC?" in b for _, b in s))
        self.check_payment(s, "Remove ability", LIFI_DIAMOND, "Approve")

    def test_row128_unlimited_approve(self):
        s = self.run_tx([128], "approve MAX_UINT256 USDC to AllowanceHolder (Ethereum)",
                        1, USDC_ETH, 0, APPROVE + aword(ALLOWANCE_HOLDER) + word(MAXU))
        self.check_payment(s, "full USDC balance", ALLOWANCE_HOLDER, "Approve")
        self.assertTrue(any("unlimited" in (t + b).lower() for t, b in s), s)

    def test_rows_native_and_burn_and_batch_sends(self):
        s = self.run_tx([75], "native fee transfer 0.0005 ETH, no data", 1, WALLET, 5 * 10**14, b"")
        self.check_payment(s, "0.0005 ETH", WALLET)
        s = self.run_tx([123], "native EVM send 1.25 ETH, no data", 1, WALLET, 125 * 10**16, b"")
        self.check_payment(s, "1.25 ETH", WALLET)
        s = self.run_tx([76], "burn: transfer 100 USDC to 0x000000000000000000000000000000000000dEaD", 1, USDC_ETH, 0,
                        TRANSFER + aword(DEAD) + word(100 * 10**6))
        self.check_payment(s, "100 USDC", DEAD)
        for i, amount in enumerate((10, 25, 40), 1):
            s = self.run_tx([77], "batch send / airdrop, transfer %d of 3: %d USDC" % (i, amount),
                            1, USDC_ETH, 0, TRANSFER + aword(WALLET) + word(amount * 10**6))
            self.check_payment(s, "%d USDC" % amount, WALLET)
        s = self.run_tx([122], "Hyperliquid bridge deposit: plain USDC transfer to Bridge2 (Arbitrum), signed entry",
                        42161, USDC_ARB, 0, TRANSFER + aword(HL_BRIDGE) + word(20 * 10**6),
                        "prod-arb-usdc-transfer")
        self.assertSays(s, "Token transfer", "Send 20 USDC to 0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7")
        s = self.run_tx([122], "Hyperliquid bridge deposit, same call with no definition (Arbitrum USDC is not in the firmware table)",
                        42161, USDC_ARB, 0, TRANSFER + aword(HL_BRIDGE) + word(20 * 10**6))
        self.check_fields(s, [("Send", "Unknown token contract 0x" + USDC_ARB.hex())])
        self.check_payment(s, "20000000 base units", HL_BRIDGE)

    def test_rows_catalogued_token_transfer_and_approve(self):
        s = self.run_tx([124], "transfer 12.5 USDC on Base (signed entry)", 8453, USDC_BASE, 0,
                        TRANSFER + aword(WALLET) + word(12_500_000), "prod-base-usdc-transfer")
        self.assertSays(s, "Token transfer", "Send 12.5 USDC to " + WALLET_CS)
        # NEAR Intents deposit: a plain USDC transfer to the quote's deposit
        # address (here the public wallet stands in for it), same signed entry.
        s = self.run_tx([39], "NEAR Intents deposit: transfer 25 USDC on Base to the deposit address (signed entry)",
                        8453, USDC_BASE, 0, TRANSFER + aword(WALLET) + word(25 * 10**6),
                        "prod-base-usdc-transfer")
        self.assertSays(s, "Token transfer", "Send 25 USDC to " + WALLET_CS)
        s = self.run_tx([126], "approve 500 USDC to the 0x AllowanceHolder on Base (signed entry)", 8453,
                        USDC_BASE, 0, APPROVE + aword(ALLOWANCE_HOLDER) + word(500 * 10**6),
                        "prod-base-usdc-approve")
        holder = "0x0000000000001fF3684f28c67538d4D072C22734"
        self.assertSays(s, "Token approval", f"Allow {holder} to spend up to 500 USDC; only approve apps you trust")
        s = self.run_tx([128], "approve MAX_UINT256 on Base USDC (signed entry)", 8453, USDC_BASE, 0,
                        APPROVE + aword(ALLOWANCE_HOLDER) + word(MAXU), "prod-base-usdc-approve")
        self.assertSays(s, "Token approval", f"Allow {holder} to spend up to UNLIMITED USDC; only approve apps you trust")
        s = self.run_tx([108], "approve 2500 USDS to the sUSDS vault (signed entry)", 1, USDS, 0,
                        APPROVE + aword(SUSDS) + word(2500 * ETH), "prod-usds-approve")
        self.check_fields(s, [("Allowance", "2500 USDS"), ("Spender", SUSDS)])
        s = self.run_tx([114], "transfer 100 sUSDS vault shares (signed entry)", 1, SUSDS, 0,
                        TRANSFER + aword(WALLET) + word(100 * ETH), "prod-susds-transfer")
        self.check_fields(s, [("Amount", "100 sUSDS"), ("Recipient", WALLET)])
        s = self.run_tx([70], "approve ZORA 1000 to Permit2 on Base, no definition", 8453, ZORA_TOKEN, 0,
                        APPROVE + aword(PERMIT2) + word(1000 * ETH))
        self.check_fields(s, [("Approve", "Unknown token contract 0x" + ZORA_TOKEN.hex()),
                              ("Approve", "Allow " + PERMIT2_CS + " amount or token ID: 1000000000000000000000")])
        # The same call with the ZORA approve entry the issuer already signed
        # (batch 3a-B, served): symbol, decimals, the spender whole.
        s = self.run_tx([70], "approve ZORA 1000 to Permit2 on Base (signed entry)", 8453, ZORA_TOKEN, 0,
                        APPROVE + aword(PERMIT2) + word(1000 * ETH), "prod-base-zora-approve")
        self.check_fields(s, [("Allowance", "1000 ZORA"), ("Spender", PERMIT2)])
        self.assertFalse(any("..." in b or "unknown" in b.lower() for _, b in s), s)

    def test_rows125_127_token_in_no_table(self):
        # A Base token in neither the firmware table nor the signed catalog.
        # 0x4200...0006 is the table's WETH; this one is a fixture contract
        # address with a real ERC-20 shape: Aerodrome's AERO is in the catalog,
        # so use Base's Zora creator-coin factory output instead.
        nameless = bytes.fromhex("1111111111111111111111111111111111111111")
        s = self.run_tx([125], "transfer of a token in no table, raw units", 8453, nameless, 0,
                        TRANSFER + aword(WALLET) + word(1234 * ETH + 5678))
        self.check_fields(s, [("Send", "Unknown token contract 0x" + nameless.hex()),
                              ("Send", "Send 1234000000000000005678 base units to " + WALLET_CS)])
        s = self.run_tx([127], "approve of a token in no table, raw units", 8453, nameless, 0,
                        APPROVE + aword(PERMIT2) + word(1234 * ETH + 5678))
        self.check_fields(s, [("Approve", "Unknown token contract 0x" + nameless.hex()),
                              ("Approve", "Allow " + PERMIT2_CS + " amount or token ID: 1234000000000000005678")])

    def test_rows125_127_drafted_token_entries(self):
        # Two of the 38 drafted token pairs, certified under the TEST root.
        for chain, token, sym, dec, ids in (
                (10, "7f5c764cbc14f9669b88837ca1490cca17c31607", "USDC", 6, "7f5c764c"),
                (42161, "6c84a8f1c29108f47a79964b5fe888d4f4d0de40", "tBTC", 18, "6c84a8f1")):
            t = bytes.fromhex(token)
            amount = 2500 * 10**(dec - 2)  # 25 tokens
            s = self.run_tx([125], "transfer 25 %s on chain %d, drafted entry" % (sym, chain), chain, t, 0,
                            TRANSFER + aword(WALLET) + word(amount),
                            "token-transfer-%d-%s" % (chain, ids))
            self.assertSays(s, "Token transfer", "Send 25 %s to %s" % (sym, WALLET_CS))
            s = self.run_tx([127], "approve 25 %s to Permit2 on chain %d, drafted entry" % (sym, chain), chain, t, 0,
                            APPROVE + aword(PERMIT2) + word(amount),
                            "token-approve-%d-%s" % (chain, ids))
            self.assertSays(s, "Token approval",
                            "Allow %s to spend up to 25 %s; only approve apps you trust" % (PERMIT2_CS, sym))

    def test_row152_nft_approve_with_a_definition(self):
        for chain, npm, id_, label in (
                (1, UNI_NPM, "uniswap-v3-npm-approve-1", "Uniswap v3 position NFT"),
                (8453, AERO_NPM, "aerodrome-slipstream-npm-approve-8453", "Aerodrome Slipstream position NFT")):
            s = self.run_tx([152], "%s approve(spender, id 987654), drafted entry" % label, chain, npm, 0,
                            sel("095ea7b3") + aword(SWAP_ROUTER02) + word(987654), id_)
            self.check_fields(s, [("Spender", ROUTER02_CS), ("Position ID", "987654 wei")])

    def test_row21_swapspro_access_personal_sign(self):
        screens = []
        orig = self.client.callback_ButtonRequest

        def cb(msg):
            screens.append(self.client.debug.read_confirm_text())
            self.client.debug.press_yes()
            return proto.ButtonAck()

        self.client.callback_ButtonRequest = cb
        try:
            self.client.ethereum_sign_message(parse_path(PATH), SWAPS_CHALLENGE.encode())
        finally:
            self.client.callback_ButtonRequest = orig
        self.record([21], "personal_sign of the SwapsPro access challenge (%d bytes)" % len(SWAPS_CHALLENGE),
                    1, None, 0, SWAPS_CHALLENGE.encode(), None, screens)
        text = "".join(b for t, b in screens if t.startswith("Sign Ethereum Message"))
        self.check_fields([("Sign Ethereum Message", text.replace("\\x20", " ").replace("\\x0A", "\n"))], [("Sign Ethereum Message", "address: 0x" + WALLET.hex())])

    def test_row152_nft_calls(self):
        token_id = 987654
        npm_cs = {UNI_NPM: "0xC36442b4a4522E871399CD717aBDD847Ab11FE88",
                  AERO_NPM: "0x827922686190790b37229fd06084350E74485b72"}
        for chain, npm, label in ((1, UNI_NPM, "Uniswap v3 position NFT"), (8453, AERO_NPM, "Aerodrome Slipstream position NFT")):
            s = self.run_tx([152], "%s approve(spender, id %d)" % (label, token_id), chain, npm, 0,
                            sel("095ea7b3") + aword(SWAP_ROUTER02) + word(token_id))
            self.check_fields(s, [("Approve", "Unknown token contract " + npm_cs[npm]),
                                  ("Approve", f"Allow {ROUTER02_CS} amount or token ID: {token_id}")])
            s = self.run_tx([152], "%s setApprovalForAll(operator, true)" % label, chain, npm, 0,
                            sel("a22cb465") + aword(SWAP_ROUTER02) + word(1))
            self.check_fields(s, [("Approve ALL", "Contract " + npm_cs[npm]),
                                  ("Approve ALL", f"Allow {ROUTER02_CS} to move ALL your NFTs")])
            s = self.run_tx([152], "%s safeTransferFrom(from, to, id %d)" % (label, token_id), chain, npm, 0,
                            sel("42842e0e") + aword(WALLET) + aword(SWAP_ROUTER02) + word(token_id))
            # With no definition the firmware shows the contract, both parties
            # and the ID, every address whole.
            self.check_fields(s, [("NFT transfer", "Contract " + npm_cs[npm]), ("NFT transfer", "From " + WALLET_CS),
                                  ("NFT transfer", "To " + ROUTER02_CS), ("NFT transfer", f"Token ID: {token_id}")])
