#!/usr/bin/env python3
"""Disposable-device QA for the 7.17.0 1Click signer. No broadcast or key export.

The default operation only compares the connected device with an image.
An explicit trial sends two public test addresses to 1Click, never a signature.
"""
import argparse
import hashlib
import http.client
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from Crypto.Signature import eddsa
from eth_utils import to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deps" / "python-keepkey"))
sys.path.insert(0, str(ROOT / "deps/python-keepkey/tests"))
from near_payments import EVM, payment, script_type
from keepkeylib import messages_pb2 as proto
from keepkeylib import tools
from keepkeylib.client import CallException, KeepKeyClient


COINS = {"btc": "Bitcoin", "bch": "BitcoinCash", "ltc": "Litecoin",
         "dash": "Dash", "doge": "Dogecoin", "zec": "Zcash"}
ALIAS = {"btc44": "btc", "btc49": "btc", "btc86": "btc", "ua": "zec",
         "usdcsol": "sol", "usdtton": "ton", "usdttrx": "trx"}
# Reuse only asset ids, sample amounts and paths. Never reuse a test address.
ROUTES = {}
for pair, sample in json.loads((ROOT / "deps/python-keepkey/tests/fixtures/near-swap-orders.json").read_text()).items():
    if pair.endswith("-fee"):
        continue
    source, dest = pair.split("-")[:2]
    terms = sample["terms"]
    ROUTES[source] = terms["originAsset"], sample["refund"], terms["amount"]
    if sample["payout"]:
        ROUTES.setdefault(dest, (terms["destinationAsset"], sample["payout"], None))
# Other native EVM routes in the 1Click catalogue use the same ETH account.
for chain, asset, amount in (
        ("abs", "nep141:abs.omdep.near", "0.01"),
        ("bera", "nep141:bera.omft.near", "50"),
        ("plasma", "nep141:plasma.omft.near", "200"),
        ("monad", None, "1000"), ("xlayer", None, "1"),
        ("adi", None, "10"), ("scroll", None, "0.01")):
    if asset is None:
        asset = f"nep245:v2_1.omni.hot.tg:{EVM[chain]}_11111111111111111111"
    ROUTES[chain] = asset, ROUTES["eth"][1], str(int(Decimal(amount) * 10**18))


def route(text):
    key = text.lower()
    return {"tron": "trx", "gnosis": "gno", "bsc": "bnb", "polygon": "pol"}.get(key, key)


MANAGER = "reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc"
MAX_JSON = 32768
HOST = "1click.chaindefuser.com"


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate field in provider reply")
        result[key] = value
    return result


def exchange(path, body=None):
    # A fixed TLS origin, no redirects, no automatic retries or wallet RPC.
    conn = http.client.HTTPSConnection(HOST, timeout=8)
    try:
        conn.request("GET" if body is None else "POST", path, body,
                     {"Content-Type": "application/json", "Cache-Control": "no-cache"})
        reply = conn.getresponse()
        require(reply.status == 200, "1Click returned HTTP %d" % reply.status)
        data = reply.read(MAX_JSON + 1)
        require(len(data) <= MAX_JSON, "Oversized provider reply")
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    finally:
        conn.close()


def address(client, asset):
    _, path, _ = ROUTES[asset]
    chain = ALIAS.get(asset, asset)
    if asset == "ua":
        return client.zcash_display_address(path).address
    if chain in COINS:
        return client.get_address(COINS[chain], path, show_display=True, script_type=script_type(path))
    if asset in EVM:
        return to_checksum_address(client.ethereum_get_address(path, show_display=True))
    method = {"sol": client.solana_get_address, "trx": client.tron_get_address,
              "ton": client.ton_get_address, "xrp": client.ripple_get_address}[chain]
    result = method(path, show_display=True)
    return result if isinstance(result, str) else result.address


def timestamp(value):
    require(re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", value),
            "Bad UTC timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def verify_quote(reply, order):
    """The flat subset of SDK 0.1.26 this runner supports. Stricter than the
    firmware, which also accepts a referral and a nonzero quote waiting time."""
    require(set(reply) - {"correlationId"} == {"quoteRequest", "quote", "timestamp", "signature"},
            "Unexpected provider envelope")
    request = dict(reply["quoteRequest"])
    require({"depositMode", "appFees", "confidentiality"} <= set(request), "Missing route details")
    defaults = dict(depositMode="SIMPLE", confidentiality="public", appFees=[],
                    insured=False, quoteWaitingTimeMs=0, referral=None,
                    virtualChainRecipient=None, virtualChainRefundRecipient=None)
    for field, expected in defaults.items():
        # Status omits some defaults and returns null for absent route options.
        require(canonical(request.pop(field, expected)) == canonical(expected),
                "Unsupported order options")
    require(canonical(request) == canonical(order), "Order or account changed")
    quote = reply["quote"]
    required = {"amountIn", "amountInFormatted", "amountInUsd", "amountOut",
                "amountOutFormatted", "amountOutUsd", "minAmountIn", "minAmountOut",
                "deadline", "timeWhenInactive", "depositAddress", "timeEstimate"}
    require(set(quote) - {"refundFee", "withdrawFee"} == required, "Unexpected quote fields")
    require(re.fullmatch(r"[A-Za-z0-9._:-]{1,255}", quote["depositAddress"]) and
            quote["depositAddress"] != order["refundTo"], "Invalid deposit address")
    for field in ("amountIn", "amountOut", "minAmountIn", "minAmountOut",
                  "refundFee", "withdrawFee"):
        value = quote.get(field, "0")
        require(re.fullmatch(r"0|[1-9][0-9]{0,77}", value),
                "Invalid quote amount")
    expected, minimum = int(quote["amountOut"]), int(quote["minAmountOut"])
    require(quote["minAmountIn"] == quote["amountIn"] == order["amount"] and
            0 < minimum <= expected and minimum >= expected * 99 // 100 and
            int(quote.get("refundFee", "0")) < int(order["amount"]), "Unexpected quote economics")
    require(timestamp(reply["timestamp"]) < timestamp(quote["timeWhenInactive"]) <=
            timestamp(quote["deadline"]), "Inconsistent signed times")
    # The response deadline replaces the request deadline only in the proof.
    projection = canonical(dict(request, **quote, timestamp=reply["timestamp"]))
    require(0 < len(projection) <= 1536, "Invalid projection size")
    require(re.fullmatch(r"ed25519:[1-9A-HJ-NP-Za-km-z]{64,88}", reply["signature"]),
            "Invalid manager signature format")
    signature = tools.b58decode(reply["signature"][8:], None)
    require(signature and "ed25519:" + tools.b58encode(signature) == reply["signature"],
            "Invalid manager signature encoding")
    require(len(signature) == 64, "Bad signature length")
    public = eddsa.import_public_key(tools.b58decode(MANAGER, 32))
    message = tools.b58encode(hashlib.sha256(projection).digest()).encode("ascii")
    try:
        eddsa.new(public, "rfc8032").verify(message, signature)
    except ValueError as error:
        raise Refused("1Click signature verification failed") from error
    return projection, signature


def require_fresh(order, reply, started):
    now = datetime.now(timezone.utc)
    issued = timestamp(reply["timestamp"])
    require(0 <= time.monotonic() - started < 600 and
            -5 <= (now - issued).total_seconds() < 600 and
            now < min(timestamp(order["deadline"]), timestamp(reply["quote"]["deadline"]),
                      timestamp(reply["quote"]["timeWhenInactive"])), "Quote has expired")


def check_pending(order, reply, proof, started):
    deposit = reply["quote"]["depositAddress"]
    status = exchange("/v0/status?depositAddress=" + deposit)
    require(status["status"] == "PENDING_DEPOSIT", "Order is no longer awaiting deposit")
    details = status["swapDetails"]
    require(details["depositedAmount"] in (None, "0") and
            details["originChainTxHashes"] == [] and details["nearTxHashes"] == [] and
            details["destinationChainTxHashes"] == [] and details["intentHashes"] == [],
            "Order already has activity")
    require(verify_quote(status["quoteResponse"], order) == proof, "Order proof changed")
    require_fresh(order, reply, started)


# The terminal reply of each single-step signer: its type and signature size
# (None: a DER signature, which XRP returns with its serialized transaction).
SIGNED = {"sol": ("SolanaSignedTx", 64), "ton": ("TonSignedTx", 64),
          "trx": ("TronSignedTx", 65), "xrp": ("RippleSignedTx", None)}


def is_der(sig):
    """A whole DER ECDSA signature: a SEQUENCE of exactly two INTEGERs."""
    if not 8 <= len(sig) <= 72 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        return False
    at = 2
    for _ in range(2):
        if at + 2 > len(sig) or sig[at] != 0x02 or not 1 <= sig[at + 1] <= 33:
            return False
        at += 2 + sig[at + 1]
    return at == len(sig)


def check_signature(source, result):
    """Only a complete terminal reply counts as a signing trial."""
    if source in EVM:
        require(type(result).__name__ == "EthereumTxRequest" and
                not result.HasField("data_length") and result.HasField("signature_v") and
                len(result.signature_r) == len(result.signature_s) == 32,
                "Missing EVM signature")
        return
    name, size = SIGNED[ALIAS.get(source, source)]
    require(type(result).__name__ == name and
            (len(result.signature) == size if size else is_der(result.signature)) and
            (name != "RippleSignedTx" or result.serialized_tx),
            "Missing signature")


def run_trial(client, source, dest):
    review_only = source in COINS or source == "usdtton"
    if not review_only:
        require(proto.Features.CAPABILITY_NEAR_SWAP_MATCHED in client.features.capabilities,
                "Signing requires 1Click matched-payment capability 39")
    origin, refund_path, amount = ROUTES[source]
    destination, payout_path, _ = ROUTES[dest]
    refund = address(client, source)
    payout = address(client, dest)
    print("Refund", refund, "   Payout", payout)
    print("This will share both addresses with", HOST, "for a live unfunded quote.")
    if input("If both match, type QUOTE to proceed > ") != "QUOTE":
        return
    started = time.monotonic()
    deadline = datetime.now(timezone.utc) + timedelta(minutes=15)
    order = dict(dry=False, swapType="EXACT_INPUT", slippageTolerance=100,
                 originAsset=origin, destinationAsset=destination, amount=amount,
                 depositType="ORIGIN_CHAIN", refundType="ORIGIN_CHAIN",
                 recipientType="DESTINATION_CHAIN", refundTo=refund, recipient=payout,
                 deadline=deadline.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
    reply = exchange("/v0/quote", canonical(order))
    proof = verify_quote(reply, order)
    quote = reply["quote"]
    print("Unfunded test only", quote["amountInFormatted"], origin, "to", quote["depositAddress"])
    print("Minimum", quote["minAmountOut"], "base units of", destination)
    check_pending(order, reply, proof, started)
    try:
        client.near_swap_order(*proof, payout_path, script_type(payout_path),
                               refund_path, script_type(refund_path))
        if review_only:
            print("PASS   Order reviewed only. Nothing was signed.")
            return
        print("Only approve if NEAR 1CLICK and the remaining signing details match.")
        check_pending(order, reply, proof, started)
        result = client.call(payment(source, refund_path, dict(order, **quote)))
        check_signature(source, result)
        del result
        print("PASS   Signature discarded. No funds or signed transaction sent.")
    finally:
        # Also drop a reviewed but unused order on a load-only check.
        client.init_device()


def check_image(features, image):
    require(image[:4] == b"KPKY" and len(image) == int.from_bytes(image[4:8], "little") + 256
            and image[8:11] == bytes(3) and image[64:256] == bytes(192)
            and b"NEAR 1CLICK" in image, "Expected a full unsigned 7.17.0 image")
    require(not features.bootloader_mode and
            (features.major_version, features.minor_version, features.patch_version) == (7, 17, 0)
            and proto.Features.CAPABILITY_NEAR_SWAP_ORDER in features.capabilities,
            "Missing 7.17.0 full firmware with 1Click capability 38")
    require(features.firmware_hash == hashlib.sha256(image).digest() and
            re.fullmatch(b"[0-9a-f]{40}", features.revision) and features.revision in image,
            "Device firmware does not match the selected image")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="the unsigned full 7.17.0 .bin used for the flash")
    parser.add_argument("--from", dest="source", type=route,
                        choices=sorted(k for k, v in ROUTES.items() if v[2]))
    parser.add_argument("--to", type=route, choices=sorted(ROUTES))
    args = parser.parse_args()
    if bool(args.source) != bool(args.to) or (args.source and ROUTES[args.source][0] == ROUTES[args.to][0]):
        parser.error("Choose two different assets with --from and --to")
    from keepkeylib.transport_webusb import WebUsbTransport
    image = args.image.read_bytes()
    devices = WebUsbTransport.enumerate()
    require(len(devices) == 1, "Close other wallet apps and connect exactly one test KeepKey")
    transport = WebUsbTransport(devices[0])
    try:
        client = KeepKeyClient(transport)
        check_image(client.features, image)
        print("PASS   Firmware hash and revision match. NEAR 1Click capability 38 is present.")
        if not args.source:
            return
        require(client.features.initialized, "Initialize a disposable test wallet first")
        print("Use only an unfunded, disposable test wallet. An approval creates a real signature.")
        print("No funds are needed. This program cannot broadcast. Never enter recovery words.")
        if input("Type TEST to display both addresses on your device > ") != "TEST":
            return
        run_trial(client, args.source, args.to)
    finally:
        transport.close()


if __name__ == "__main__":
    try:
        main()
    except Refused as error:
        sys.exit("Stopped. " + str(error))
    except CallException as error:
        sys.exit("Device refused the operation (code %s)." % error.args[0])
    except (KeyboardInterrupt, EOFError):
        sys.exit("Stopped. Cancel any outstanding device prompt.")
    except Exception as error:
        # Do not log provider data, addresses, wire payloads or signature bytes.
        sys.exit("Stopped on %s. Cancel any remaining prompt. No retry." % type(error).__name__)
