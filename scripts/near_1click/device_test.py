#!/usr/bin/env python3
"""Disposable-device QA for the 7.17.0 1Click signer. No broadcast or key export.

The default operation only compares the connected device with an image.
An explicit trial sends a public test address to 1Click, never a signature.
"""
import argparse
import hashlib
import http.client
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import rlp
from Crypto.Signature import eddsa
from eth_keys import keys
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deps" / "python-keepkey"))
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import tools, types_pb2 as types
from keepkeylib.client import CallException, KeepKeyClient


PATH = tools.parse_path("44'/60'/0'/0/0")
MANAGER = "reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
ASSETS = {"eth": "nep141:eth.omft.near", "usdt": "nep141:eth-" + USDT + ".omft.near"}
AMOUNTS = {"eth": 30000000000000000, "usdt": 40000000}
NONCE = 9007199254740991  # deliberately remote from an empty wallet's nonce
PRICE = 2000000000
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


def order_for(asset, account, deadline):
    out = "eth" if asset == "usdt" else "usdt"
    return dict(dry=False, swapType="EXACT_INPUT", slippageTolerance=100,
                originAsset=ASSETS[asset], destinationAsset=ASSETS[out],
                amount=str(AMOUNTS[asset]), depositType="ORIGIN_CHAIN",
                refundType="ORIGIN_CHAIN", recipientType="DESTINATION_CHAIN",
                refundTo=account, recipient=account, deadline=deadline)


def timestamp(value):
    require(re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", value),
            "Bad UTC timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def verify_quote(reply, order):
    """The exact flat subset of SDK 0.1.26 accepted by the firmware."""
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
    require(re.fullmatch("0x[0-9a-fA-F]{40}", quote["depositAddress"]) and
            quote["depositAddress"].lower() not in ("0x" + "0"*40, USDT, order["refundTo"].lower()),
            "Invalid deposit address")
    for field in ("amountIn", "amountOut", "minAmountIn", "minAmountOut",
                  "refundFee", "withdrawFee"):
        value = quote.get(field, "0")
        require(re.fullmatch(r"0|[1-9][0-9]{0,19}", value) and int(value) < 2**64,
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
    signature = tools.b58decode(reply["signature"][8:], 64)
    require(signature and "ed25519:" + tools.b58encode(signature) == reply["signature"],
            "Invalid manager signature encoding")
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
    require(0 <= time.monotonic() - started < 60 and
            -5 <= (now - issued).total_seconds() < 60 and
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


def be(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def payment(asset, deposit, legacy):
    amount = AMOUNTS[asset]
    to = bytes.fromhex(deposit[2:])
    token = asset == "usdt"
    tx = eth.EthereumSignTx(chain_id=1, type=0 if legacy else 2,
                            nonce=be(NONCE), gas_limit=be(80000 if token else 21000),
                            to=bytes.fromhex(USDT[2:]) if token else to,
                            value=b"" if token else be(amount))
    if token:
        tx.data_length = 68
        tx.data_initial_chunk = bytes.fromhex("a9059cbb") + bytes(12) + to + amount.to_bytes(32, "big")
    if legacy:
        tx.gas_price = be(PRICE)
    else:
        tx.max_fee_per_gas = be(PRICE)
        tx.max_priority_fee_per_gas = be(1000000000)
    return tx


def check_signature(tx, result, account):
    payload = [tx.gas_limit, tx.to, tx.value, tx.data_initial_chunk]
    if tx.type == 2:
        header = [b"\x01", tx.nonce, tx.max_priority_fee_per_gas, tx.max_fee_per_gas]
        digest = keccak(b"\x02" + rlp.encode(header + payload + [[]]))
        v = result.signature_v
    else:
        digest = keccak(rlp.encode([tx.nonce, tx.gas_price] + payload + [b"\x01", b"", b""]))
        v = result.signature_v - 37
    require(result.hash == digest, "Transaction hash mismatch")
    sig = keys.Signature(vrs=(v, int.from_bytes(result.signature_r, "big"),
                              int.from_bytes(result.signature_s, "big")))
    require(sig.recover_public_key_from_msg_hash(digest).to_checksum_address() == account,
            "Recovered signer mismatch")


def units(value, asset):
    if value is None:
        return "not quoted"
    places = 18 if asset == "eth" else 6
    digits = str(value).zfill(places + 1)
    text = (digits[:-places] + "." + digits[-places:]).rstrip("0").rstrip(".")
    return text + " " + asset.upper()


def review(client, tx, projection, signature, case):
    # A physical KeepKey has a single button. Exercise host cancellation at
    # the final prompt, before the device receives its last ButtonAck.
    codes = [types.ButtonRequest_ConfirmOutput] * 3 + [types.ButtonRequest_SignTx]
    if case in ("bad-proof", "bad-payment"):
        codes = []
    original = client.callback_ButtonRequest
    unexpected = False

    def button(msg):
        nonlocal unexpected
        if not codes or msg.code != codes.pop(0):
            unexpected = True
            return proto.Cancel()
        if case == "cancel" and not codes:
            return proto.Cancel()
        return original(msg)

    client.callback_ButtonRequest = button
    try:
        result = client.ethereum_sign_near_deposit(PATH, tx, projection, signature)
    except CallException as error:
        expected = {"cancel": types.Failure_ActionCancelled,
                    "bad-proof": types.Failure_SyntaxError, "bad-payment": types.Failure_SyntaxError}
        if not unexpected and not codes and case in expected and error.args[0] == expected[case]:
            return None
        raise
    finally:
        client.callback_ButtonRequest = original
    require(case == "sign" and not unexpected and not codes, "Unexpected signature or review")
    return result


def run_trial(client, asset, legacy, case, account):
    out = "usdt" if asset == "eth" else "eth"
    started = time.monotonic()
    deadline = datetime.now(timezone.utc) + timedelta(minutes=15)
    order = order_for(asset, account, deadline.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
    reply = exchange("/v0/quote", canonical(order))
    proof = verify_quote(reply, order)
    quote = reply["quote"]
    tx = payment(asset, quote["depositAddress"], legacy)
    print("Pay", units(order["amount"], asset), "   Minimum", units(quote["minAmountOut"], out))
    print("Payout and refund", account, "   m/44'/60'/0'/0/0")
    print("Withdraw", units(quote.get("withdrawFee"), out),
          "   Refund", units(quote.get("refundFee"), asset), "   Quoted", reply["timestamp"])
    print("Deposit", to_checksum_address(quote["depositAddress"]), "   Nonce", NONCE)
    print("Deadline", quote["deadline"], "   Inactive", quote["timeWhenInactive"])
    print("Maximum gas", units(int.from_bytes(tx.gas_limit, "big") * PRICE, "eth"))
    projection, signature = proof
    if case == "bad-proof":
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    elif case == "bad-payment":
        tx.value = b"\x01"
    if case in ("bad-proof", "bad-payment"):
        print("Expect refusal before review. Do not approve any transaction prompt.")
    elif case == "cancel":
        print("Tap through the first three pages. The host will cancel before the final hold.")
    else:
        print("Compare all four pages. Hold to sign only if they match. Finish within 60 seconds.")
    check_pending(order, reply, proof, started)
    result = review(client, tx, projection, signature, case)
    if result is None:
        print("PASS   The device refused the trial as expected.")
        return
    check_signature(tx, result, account)
    del result
    check_pending(order, reply, proof, started)
    print("PASS   Verified the exact payment and recovered the test account. Signature discarded.")


def check_image(features, image):
    require(image[:4] == b"KPKY" and len(image) == int.from_bytes(image[4:8], "little") + 256
            and image[8:11] == bytes(3) and image[64:256] == bytes(192)
            and b"NEAR 1CLICK / ETHEREUM" in image, "Expected a full unsigned 7.17.0 image")
    require(not features.bootloader_mode and
            (features.major_version, features.minor_version, features.patch_version) == (7, 17, 0)
            and proto.Features.CAPABILITY_NEAR_1CLICK_EVM_V1 in features.capabilities,
            "Missing 7.17.0 full firmware with 1Click capability 37")
    require(features.firmware_hash == hashlib.sha256(image).digest() and
            re.fullmatch(b"[0-9a-f]{40}", features.revision) and features.revision in image,
            "Device firmware does not match the selected image")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="the unsigned full 7.17.0 .bin used for the flash")
    parser.add_argument("--test", choices=ASSETS, help="input asset for an unfunded 1Click trial")
    parser.add_argument("--legacy", action="store_true", help="use EIP-155 instead of EIP-1559")
    parser.add_argument("--case", choices=("sign", "cancel", "bad-proof", "bad-payment"), default="sign")
    args = parser.parse_args()
    from keepkeylib.transport_webusb import WebUsbTransport
    image = args.image.read_bytes()
    devices = WebUsbTransport.enumerate()
    require(len(devices) == 1, "Close other wallet apps and connect exactly one test KeepKey")
    transport = WebUsbTransport(devices[0])
    try:
        client = KeepKeyClient(transport)
        check_image(client.features, image)
        print("PASS   Firmware hash and revision match. NEAR 1Click capability 37 is present.")
        if not args.test:
            return
        require(client.features.initialized, "Initialize a disposable test wallet first")
        print("Use only an unfunded, disposable test wallet. An approval creates a real signature.")
        print("No funds are needed. This program cannot broadcast. Never enter recovery words.")
        if input("Type TEST to display the test account on your device > ") != "TEST":
            return
        account = to_checksum_address(client.ethereum_get_address(PATH, show_display=True))
        print("Test account", account)
        print("This shares that address with", HOST, "for a real, unfunded quote and status checks.")
        print("Input", units(AMOUNTS[args.test], args.test), "   Ethereum mainnet   1% slippage")
        if input("If the address matches, type QUOTE to proceed > ") != "QUOTE":
            return
        run_trial(client, args.test, args.legacy, args.case, account)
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
