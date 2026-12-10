#!/usr/bin/env python3
"""Write the unsigned typed-data coverage definition drafts (JSON).

Each draft is an ERC-7730 display descriptor plus what the python-keepkey
compiler needs: the EIP-712 type set and domain template, or the function
signature. Nothing here is signed; signing is the owner's ceremony.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "definitions")

SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
ETHFLOW = "0xba3cb449bD2B4ADddBC894D8697F5170800EAdeC"
NATIVE_SENTINEL = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
ZERO = "0x0000000000000000000000000000000000000000"
# Chains where eth_getCode matches and settlement.domainSeparator() equals
# the EIP-712 domain separator computed from the domain below (MEASURED).
COW_CHAINS = [1, 10, 56, 100, 137, 8453, 42161, 43114, 59144, 9745, 57073,
              11155111]

DOMAIN_TYPES = [{"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"}]

ORDER_SIG = ("Order(address sellToken,address buyToken,address receiver,"
             "uint256 sellAmount,uint256 buyAmount,uint32 validTo,"
             "bytes32 appData,uint256 feeAmount,string kind,"
             "bool partiallyFillable,string sellTokenBalance,"
             "string buyTokenBalance)")
ORDER_TYPES = [
    ("sellToken", "address"), ("buyToken", "address"),
    ("receiver", "address"), ("sellAmount", "uint256"),
    ("buyAmount", "uint256"), ("validTo", "uint32"), ("appData", "bytes32"),
    ("feeAmount", "uint256"), ("kind", "string"),
    ("partiallyFillable", "bool"), ("sellTokenBalance", "string"),
    ("buyTokenBalance", "string")]


def members(pairs):
    return [{"name": n, "type": t} for n, t in pairs]


def write(name, doc):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w") as f:
        json.dump(doc, f, indent=1, sort_keys=False)
        f.write("\n")


def fmt(path, label, fmt_, params=None):
    field = {"path": path, "label": label, "format": fmt_}
    if params:
        field["params"] = params
    return field


# ---- row 0: GPv2 Order (EIP-712) -----------------------------------------
write("cow-gpv2-order.eip712.json", {
    "rows": [0],
    "kind": "eip712",
    "note": "Pay up to / Receive at least hold for both order kinds: a sell "
            "order pays exactly sellAmount and receives at least buyAmount; "
            "a buy order receives exactly buyAmount and pays at most "
            "sellAmount. Receiver 0x0 means the order owner (signer).",
    "domain": {"name": "Gnosis Protocol", "version": "v2",
               "verifyingContract": SETTLEMENT},
    "chains": COW_CHAINS,
    "typed_data": {"primaryType": "Order",
                   "types": {"EIP712Domain": DOMAIN_TYPES,
                             "Order": members(ORDER_TYPES)}},
    "descriptor": {"display": {"formats": {ORDER_SIG: {
        "intent": "CoW Swap order",
        "fields": [
            fmt("sellAmount", "Pay up to", "tokenAmount",
                {"tokenPath": "sellToken",
                 "nativeCurrencyAddress": [NATIVE_SENTINEL]}),
            fmt("buyAmount", "Receive at least", "tokenAmount",
                {"tokenPath": "buyToken",
                 "nativeCurrencyAddress": [NATIVE_SENTINEL]}),
            fmt("receiver", "Receiver (0x0 is you)", "addressName"),
            fmt("validTo", "Expires", "date", {"encoding": "timestamp"})]}}}},
})

# ---- row 1: OrderCancellations (EIP-712) ---------------------------------
CANCEL_SIG = "OrderCancellations(bytes[] orderUids)"
write("cow-gpv2-order-cancellations.eip712.json", {
    "rows": [1],
    "kind": "eip712",
    "note": "Each uid is 56 bytes: order digest (32), owner (20), validTo "
            "(4). The device shows each whole uid; the owner and validTo "
            "slices need a slice formatter the firmware does not have.",
    "domain": {"name": "Gnosis Protocol", "version": "v2",
               "verifyingContract": SETTLEMENT},
    "chains": COW_CHAINS,
    "typed_data": {"primaryType": "OrderCancellations",
                   "types": {"EIP712Domain": DOMAIN_TYPES,
                             "OrderCancellations": members(
                                 [("orderUids", "bytes[]")])}},
    "descriptor": {"display": {"formats": {CANCEL_SIG: {
        "intent": "Cancel CoW Swap orders (off-chain)",
        "fields": [fmt("orderUids.[]", "Order UID", "raw")]}}}},
})

# ---- rows 2, 3: GPv2Settlement calldata ----------------------------------
INVALIDATE = "invalidateOrder(bytes orderUid)"
PRESIGN = "setPreSignature(bytes orderUid,bool signed)"
write("cow-gpv2-settlement.calldata.json", {
    "rows": [2, 3],
    "kind": "calldata",
    "contract": SETTLEMENT,
    "chains": COW_CHAINS,
    "descriptor": {"metadata": {"enums": {"signed": {
        "0": "REVOKE the pre-signature: solvers can no longer settle it",
        "1": "AUTHORIZE solvers to settle this order"}}},
        "display": {"formats": {
            INVALIDATE: {
                "intent": "Cancel CoW Swap order (on-chain)",
                "fields": [fmt("orderUid", "Order UID", "raw")]},
            PRESIGN: {
                "intent": "Pre-sign CoW Swap order (on-chain)",
                "fields": [fmt("orderUid", "Order UID", "raw"),
                           fmt("signed", "Effect", "enum",
                               {"$ref": "$.metadata.enums.signed"})]}}}},
})

# ---- rows 5, 6: EthFlow calldata -----------------------------------------
ETHFLOW_ORDER = ("(address buyToken,address receiver,uint256 sellAmount,"
                 "uint256 buyAmount,bytes32 appData,uint256 feeAmount,"
                 "uint32 validTo,bool partiallyFillable,int64 quoteId)")
CREATE = "createOrder(%s order)" % ETHFLOW_ORDER
EF_INVALIDATE = "invalidateOrder(%s order)" % ETHFLOW_ORDER
write("cow-ethflow.calldata.json", {
    "rows": [5, 6],
    "kind": "calldata",
    "contract": ETHFLOW,
    "chains": COW_CHAINS,
    "descriptor": {"display": {"formats": {
        CREATE: {
            "intent": "CoW Swap: sell native coin",
            "fields": [
                fmt("@.value", "Sell (native coin)", "amount"),
                fmt("order.buyAmount", "Receive at least", "tokenAmount",
                    {"tokenPath": "order.buyToken",
                     "nativeCurrencyAddress": [NATIVE_SENTINEL]}),
                fmt("order.receiver", "Receiver", "addressName"),
                fmt("order.validTo", "Expires", "date",
                    {"encoding": "timestamp"}),
                fmt("order.feeAmount", "Fee amount", "raw"),
                fmt("order.partiallyFillable", "Partially fillable", "raw"),
                fmt("order.appData", "App data (hash)", "raw")]},
        EF_INVALIDATE: {
            "intent": "Cancel CoW Swap order and refund native coin",
            "fields": [
                fmt("order.sellAmount", "Refund up to", "amount"),
                fmt("order.buyAmount", "Order bought at least", "tokenAmount",
                    {"tokenPath": "order.buyToken",
                     "nativeCurrencyAddress": [NATIVE_SENTINEL]}),
                fmt("order.receiver", "Receiver", "addressName"),
                fmt("order.validTo", "Expires", "date",
                    {"encoding": "timestamp"})]}}}},
})

# ---- rows 116-120: Hyperliquid user-signed actions ------------------------
HL_DOMAIN = {"name": "HyperliquidSignTransaction", "version": "1",
             "verifyingContract": ZERO}
# signatureChainId is chosen by the dApp ("can be any chain"): the Python
# SDK always uses 0x66eee = 421614; 42161 is Arbitrum One.
HL_CHAINS = [421614, 42161]
HL = {
    "ApproveAgent": (116, [("hyperliquidChain", "string"),
                           ("agentAddress", "address"),
                           ("agentName", "string"), ("nonce", "uint64")]),
    "Withdraw": (117, [("hyperliquidChain", "string"),
                       ("destination", "string"), ("amount", "string"),
                       ("time", "uint64")]),
    "UsdSend": (118, [("hyperliquidChain", "string"),
                      ("destination", "string"), ("amount", "string"),
                      ("time", "uint64")]),
    "SpotSend": (119, [("hyperliquidChain", "string"),
                       ("destination", "string"), ("token", "string"),
                       ("amount", "string"), ("time", "uint64")]),
    "UsdClassTransfer": (120, [("hyperliquidChain", "string"),
                               ("amount", "string"), ("toPerp", "bool"),
                               ("nonce", "uint64")]),
}


def hl_sig(primary, pairs):
    return "HyperliquidTransaction:%s(%s)" % (
        primary, ",".join("%s %s" % (t, n) for n, t in pairs))


HL_FIELDS = {
    "ApproveAgent": ("Approve Hyperliquid trading agent", [
        fmt("hyperliquidChain", "Network", "raw"),
        fmt("agentAddress", "Agent may trade for you", "addressName"),
        fmt("agentName", "Agent name", "raw"),
        fmt("nonce", "Nonce", "raw")]),
    "Withdraw": ("Withdraw USDC from Hyperliquid", [
        fmt("hyperliquidChain", "Network", "raw"),
        fmt("destination", "Withdraw to", "raw"),
        fmt("amount", "USDC amount", "raw"),
        fmt("time", "Time", "raw")]),
    "UsdSend": ("Send USDC on Hyperliquid", [
        fmt("hyperliquidChain", "Network", "raw"),
        fmt("destination", "Send to", "raw"),
        fmt("amount", "USDC amount", "raw"),
        fmt("time", "Time", "raw")]),
    "SpotSend": ("Send spot token on Hyperliquid", [
        fmt("hyperliquidChain", "Network", "raw"),
        fmt("destination", "Send to", "raw"),
        fmt("token", "Token", "raw"),
        fmt("amount", "Amount", "raw"),
        fmt("time", "Time", "raw")]),
    "UsdClassTransfer": ("Move USDC between Hyperliquid spot and perps", [
        fmt("hyperliquidChain", "Network", "raw"),
        fmt("amount", "USDC amount", "raw"),
        fmt("toPerp", "Move to", "enum",
            {"$ref": "$.metadata.enums.toPerp"}),
        fmt("nonce", "Nonce", "raw")]),
}
for primary, (row, pairs) in HL.items():
    intent, fields = HL_FIELDS[primary]
    descriptor = {"display": {"formats": {hl_sig(primary, pairs): {
        "intent": intent, "fields": fields}}}}
    if primary == "UsdClassTransfer":
        descriptor["metadata"] = {"enums": {"toPerp": {
            "0": "Spot account", "1": "Perps account"}}}
    full = "HyperliquidTransaction:" + primary
    write("hyperliquid-%s.eip712.json" % primary.lower(), {
        "rows": [row],
        "kind": "eip712",
        "note": "destination/token/amount are STRINGS in the Hyperliquid "
                "types, so the device shows them as signed text; the "
                "signatureChainId is dApp-chosen, hence one program per "
                "chain.",
        "domain": HL_DOMAIN,
        "chains": HL_CHAINS,
        "typed_data": {"primaryType": full, "types": {
            "EIP712Domain": DOMAIN_TYPES, full: members(pairs)}},
        "descriptor": descriptor,
    })

# ---- row 137: Permit2 PermitBatch (not in the shipped catalog) -----------
PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
# Chains where the shipped catalog already carries Permit2 PermitSingle.
PERMIT2_CHAINS = [1, 10, 56, 100, 130, 137, 8453, 42161, 43114, 81457]
BATCH_SIG = ("PermitBatch(PermitDetails[] details,address spender,"
             "uint256 sigDeadline)PermitDetails(address token,uint160 "
             "amount,uint48 expiration,uint48 nonce)")
write("permit2-permitbatch.eip712.json", {
    "rows": [137],
    "kind": "eip712",
    "note": "PermitSingle (type hash f3841cd1...) and PermitTransferFrom "
            "(939c21a4...) are already shipped for these chains; PermitBatch "
            "(af1b0d30...) is not. Domain name Permit2, no version.",
    "domain": {"name": "Permit2", "verifyingContract": PERMIT2},
    "domain_has_version": False,
    "chains": PERMIT2_CHAINS,
    "typed_data": {"primaryType": "PermitBatch", "types": {
        "EIP712Domain": [d for d in DOMAIN_TYPES if d["name"] != "version"],
        "PermitDetails": members([("token", "address"), ("amount", "uint160"),
                                  ("expiration", "uint48"),
                                  ("nonce", "uint48")]),
        "PermitBatch": members([("details", "PermitDetails[]"),
                                ("spender", "address"),
                                ("sigDeadline", "uint256")])}},
    "descriptor": {"display": {"formats": {BATCH_SIG: {
        "intent": "Permit2 allowance",
        "fields": [
            fmt("spender", "Spender", "addressName"),
            {"path": "details.[]", "label": "Allow", "fields": [
                fmt("amount", "Amount", "tokenAmount",
                    {"tokenPath": "token",
                     "threshold": "0xffffffffffffffffffffffffffffffffffffffff",
                     "message": "Unlimited"}),
                fmt("expiration", "Allowance expires", "date",
                    {"encoding": "timestamp"}),
                fmt("nonce", "Nonce", "raw")]},
            fmt("sigDeadline", "Signature expires", "date",
                {"encoding": "timestamp"})]}}}},
})
