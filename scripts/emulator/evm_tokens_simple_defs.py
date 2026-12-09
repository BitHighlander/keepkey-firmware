"""Unsigned 0x05 (flat schema with intent) definitions for the evm-tokens-simple
group. Pure Python, no device: the emulator test wraps each body in a TEST-root
certified envelope, and the definition drafts for the owner's signing ceremony
are written from the same list, so what is replayed is what is proposed.

Body layout (firmware parse_metadata_binary, version 0x05):
  05 | chain u32 | contract 20 | selector 4 | method (u16 len + text)
  | nargs u8 | per arg: name (u8 len + text), format u8,
    [token amount: decimals u8, symbol len u8, symbol], role u8
  | value_role u8 | title (u8 len + text, <= 20) | intent (u8 len + text, <= 96)
  | classification u8 (1) | timestamp u32 (0) | key_id u8 (0x80, the delegate)
"""
import struct

ADDRESS, AMOUNT, BYTES, TOKEN_AMOUNT = 1, 2, 3, 5
NONE, SPEND_MAX, RECEIVE_MIN, SPEND_EXACT, RECEIVE_EXACT, CAP, ALLOWANCE = range(7)
DELEGATE_KEY_ID = 0x80


def _text(s):
    b = s.encode("ascii")
    assert 1 <= len(b) <= 255 and "%" not in s
    return bytes([len(b)]) + b


def addr(name):
    return dict(name=name, format=ADDRESS, role=NONE)


def tok(name, decimals, symbol, role):
    return dict(name=name, format=TOKEN_AMOUNT, decimals=decimals, symbol=symbol,
                role=role)


def body(d):
    out = bytearray([0x05]) + struct.pack(">I", d["chain"])
    out += bytes.fromhex(d["contract"][2:]) + bytes.fromhex(d["selector"][2:])
    method = d["method"].encode("ascii")
    out += struct.pack(">H", len(method)) + method + bytes([len(d["args"])])
    for a in d["args"]:
        out += _text(a["name"]) + bytes([a["format"]])
        if a["format"] == TOKEN_AMOUNT:
            sym = a["symbol"].encode("ascii")
            out += bytes([a["decimals"], len(sym)]) + sym
        out += bytes([a["role"]])
    out += bytes([d.get("value_role", NONE)]) + _text(d["title"]) + _text(d["intent"])
    out += bytes([1]) + struct.pack(">I", 0) + bytes([DELEGATE_KEY_ID])
    return bytes(out)


def body_v2(d):
    """Version 0x02 body: the schema without intent or roles (what the signed
    approve/transfer entries of batches 1-3 use)."""
    out = bytearray([0x02]) + struct.pack(">I", d["chain"])
    out += bytes.fromhex(d["contract"][2:]) + bytes.fromhex(d["selector"][2:])
    method = d["method"].encode("ascii")
    out += struct.pack(">H", len(method)) + method + bytes([len(d["args"])])
    for a in d["args"]:
        out += _text(a["name"]) + bytes([a["format"]])
        if a["format"] == TOKEN_AMOUNT:
            sym = a["symbol"].encode("ascii")
            out += bytes([a["decimals"], len(sym)]) + sym
    out += bytes([1]) + struct.pack(">I", 0) + bytes([DELEGATE_KEY_ID])
    return bytes(out)


def encode(d):
    return body_v2(d) if d.get("version") == 2 else body(d)


def calldata_len(d):
    return 4 + 32 * len(d["args"])


# chain -> (wrapped native contract, wrapped ticker, native ticker)
WRAPPED = {
    1: ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH", "ETH"),
    10: ("0x4200000000000000000000000000000000000006", "WETH", "ETH"),
    8453: ("0x4200000000000000000000000000000000000006", "WETH", "ETH"),
    42161: ("0x82af49447d8a07e3bd95bd0d56f35241523fbab1", "WETH", "ETH"),
    137: ("0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270", "WPOL", "POL"),
    56: ("0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", "WBNB", "BNB"),
    43114: ("0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7", "WAVAX", "AVAX"),
}

# vault -> (chain, contract, share ticker, underlying ticker, decimals)
VAULTS = {
    "sUSDS": (1, "0xa3931d71877c0e7a3148cb7eb4463524fec27fbd", "sUSDS", "USDS", 18),
    "sDAI": (1, "0x83f20f44975d03b1b09e64809b757c47f942beea", "sDAI", "DAI", 18),
    "sUSDe": (1, "0x9d39a5de30e57443bff2a8307a4256c8797a3497", "sUSDe", "USDe", 18),
    "sUSDai": (42161, "0x0b2b2b2076d95dda7817e785989fe353fe955ef9", "sUSDai", "USDai", 18),
}


def definitions():
    defs = []

    def add(rows, id_, **kw):
        kw.update(rows=rows, id=id_)
        kw.setdefault("value_role", NONE)
        defs.append(kw)

    add([11], "lido-submit", chain=1,
        contract="0xae7ab96520de3a18e5e111b5eaab095312d7fe84",
        selector="0xa1903eab", method="submit", args=[addr("referral")],
        value_role=SPEND_EXACT, title="Lido stake",
        intent="Stake {v} with Lido and receive stETH")
    for chain, (contract, wrapped, native) in WRAPPED.items():
        add([15, 145], "wrap-deposit-%d" % chain, chain=chain, contract=contract,
            selector="0xd0e30db0", method="deposit", args=[],
            value_role=SPEND_EXACT, title="Wrap " + native,
            intent="Wrap {v} into %s, one for one" % wrapped)
        add([16, 145], "wrap-withdraw-%d" % chain, chain=chain, contract=contract,
            selector="0x2e1a7d4d", method="withdraw",
            args=[tok("amount", 18, wrapped, SPEND_EXACT)],
            title="Unwrap " + wrapped,
            intent="Unwrap {0} back into %s, one for one" % native)
    add([19], "propass-mint", chain=8453,
        contract="0x568fcbade475c1f20ed9a5155814eeeadf9c69ef",
        selector="0x1249c58b", method="mint", args=[], value_role=SPEND_EXACT,
        title="SwapsPro Pass", intent="Mint a SwapsPro Pass for {v}")
    e = "0x9d39a5de30e57443bff2a8307a4256c8797a3497"
    add([111], "susde-cooldown-assets", chain=1, contract=e,
        selector="0xcdac52ed", method="cooldownAssets",
        args=[tok("assets", 18, "USDe", RECEIVE_EXACT)], title="Ethena cooldown",
        intent="Start unstaking sUSDe to receive {0} after the cooldown")
    add([111], "susde-cooldown-shares", chain=1, contract=e,
        selector="0x9343d9e1", method="cooldownShares",
        args=[tok("shares", 18, "sUSDe", SPEND_EXACT)], title="Ethena cooldown",
        intent="Start unstaking {0} for USDe after the cooldown")
    add([112], "susde-unstake", chain=1, contract=e,
        selector="0xf2888dbb", method="unstake", args=[addr("receiver")],
        title="Ethena unstake", intent="Claim cooled-down USDe from sUSDe to {0}")
    for name, (chain, contract, share, under, dec) in VAULTS.items():
        rows = [109, 110, 113] if name == "sUSDai" else [109, 110]
        add(rows, "%s-deposit" % name.lower(), chain=chain, contract=contract,
            selector="0x6e553f65", method="deposit",
            args=[tok("assets", dec, under, SPEND_EXACT), addr("receiver")],
            title="Deposit " + under,
            intent="Deposit {0} into %s, shares go to {1}" % share)
        add(rows, "%s-redeem" % name.lower(), chain=chain, contract=contract,
            selector="0xba087652", method="redeem",
            args=[tok("shares", dec, share, SPEND_EXACT), addr("receiver"),
                  addr("owner")],
            title="Redeem " + share,
            intent="Redeem {0} for %s, sent to {1}" % under)
        add(rows, "%s-withdraw" % name.lower(), chain=chain, contract=contract,
            selector="0xb460af94", method="withdraw",
            args=[tok("assets", dec, under, RECEIVE_EXACT), addr("receiver"),
                  addr("owner")],
            title="Withdraw " + under,
            intent="Withdraw {0} from %s, sent to {1}" % share)
    add([113], "susdai-request-redeem", chain=42161,
        contract=VAULTS["sUSDai"][1], selector="0x7d41c86e",
        method="requestRedeem",
        args=[tok("shares", 18, "sUSDai", SPEND_EXACT), addr("controller"),
              addr("owner")],
        title="sUSDai request",
        intent="Request redemption of {0}; USDai is claimed later")
    add([152], "uniswap-v3-npm-approve-1", version=2, chain=1,
        contract="0xc36442b4a4522e871399cd717abdd847ab11fe88",
        selector="0x095ea7b3", method="Uniswap v3 position approval",
        args=[dict(name="Spender", format=ADDRESS),
              dict(name="Position ID", format=AMOUNT)])
    for chain in (10, 137, 42161):
        add([152], "uniswap-v3-npm-approve-%d" % chain, version=2, chain=chain,
            contract="0xc36442b4a4522e871399cd717abdd847ab11fe88",
            selector="0x095ea7b3", method="Uniswap v3 position approval",
            args=[dict(name="Spender", format=ADDRESS),
                  dict(name="Position ID", format=AMOUNT)])
    add([152], "uniswap-v3-npm-approve-8453", version=2, chain=8453,
        contract="0x03a520b32c04bf3beef7beb72e919cf822ed34f1",
        selector="0x095ea7b3", method="Uniswap v3 position approval",
        args=[dict(name="Spender", format=ADDRESS),
              dict(name="Position ID", format=AMOUNT)])
    add([152], "aerodrome-slipstream-npm-approve-8453", version=2, chain=8453,
        contract="0x827922686190790b37229fd06084350e74485b72",
        selector="0x095ea7b3", method="Aerodrome position approval",
        args=[dict(name="Spender", format=ADDRESS),
              dict(name="Position ID", format=AMOUNT)])
    return defs


# The token entries the emulator replays (the rest are drafts of the same shape).
REPLAYED_TOKENS = ("0x7f5c764cbc14f9669b88837ca1490cca17c31607",  # USDC.e, Optimism
                   "0x6c84a8f1c29108f47a79964b5fe888d4f4d0de40")  # tBTC, Arbitrum


def token_definitions():
    """Rows 125 and 127: transfer and approve entries, in the shape of the
    signed batch 2 entries, for the swaps.pro hot-list tokens that neither the
    signed flat catalog nor the firmware table covers. Symbols the schema cannot
    carry (it allows letters and digits only) lose the other characters."""
    import json
    import os
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                        "tokens_not_in_signed_catalog.json")
    out = []
    for t in json.load(open(path)):
        sym = "".join(c for c in t["symbol"] if c.isalnum())[:10]
        base = dict(chain=t["chain"], contract=t["address"].lower(), rows=[125, 127])
        out.append(dict(base, id="token-transfer-%d-%s" % (t["chain"], t["address"][2:10].lower()),
                        selector="0xa9059cbb", method="transfer",
                        args=[addr("Recipient"), tok("Amount", t["decimals"], sym, SPEND_EXACT)],
                        value_role=NONE, title="Token transfer",
                        intent="Send {1} to {0}"))
        out.append(dict(base, id="token-approve-%d-%s" % (t["chain"], t["address"][2:10].lower()),
                        selector="0x095ea7b3", method="approve",
                        args=[addr("Spender"), tok("Allowance", t["decimals"], sym, ALLOWANCE)],
                        value_role=NONE, title="Token approval",
                        intent="Allow {0} to spend up to {1}; only approve apps you trust"))
    return out


def unsigned_bodies():
    """{id: {"kind": "flat", "body_hex": ...}} for tools/certify.ts."""
    replayed = [d for d in token_definitions() if d["contract"] in REPLAYED_TOKENS]
    return {d["id"]: {"kind": "flat", "body_hex": encode(d).hex()}
            for d in definitions() + replayed}


if __name__ == "__main__":
    import json
    import sys
    json.dump(unsigned_bodies(), open(sys.argv[1], "w"), indent=1)
