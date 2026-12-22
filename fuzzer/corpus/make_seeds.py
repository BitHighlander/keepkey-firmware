#!/usr/bin/env python3
"""Regenerate the parser seed corpora from the unit-test vectors.

    python3 fuzzer/corpus/make_seeds.py

Every seed is a vector the unit tests already use: real TRON and Solana
mainnet transactions, the hived-generated Hive goldens, and Hive operations
built the way unittests/firmware/hive.cpp builds them. One file per seed, named
after its source, in fuzzer/corpus/<parser>/.
"""

import json
import os
from pathlib import Path
import re
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTS = os.path.join(ROOT, "unittests", "firmware")
CORPUS = os.path.join(ROOT, "fuzzer", "corpus")


def write(parser, name, data):
    d = os.path.join(CORPUS, parser)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name + ".bin"), "wb") as f:
        f.write(bytes(data))


def c_hex(path, name):
    """The hex string literal (possibly split over lines) named `name`."""
    text = Path(TESTS, path).read_text()
    m = re.search(re.escape(name) + r'(?:\[\])?\s*=\s*((?:\s*"[0-9a-fA-F]*")+)\s*;', text)
    return bytes.fromhex("".join(re.findall(r'"([0-9a-fA-F]*)"', m.group(1))))


def c_hex_array(path, name):
    text = Path(TESTS, path).read_text()
    m = re.search(re.escape(name) + r"\[\]\s*=\s*\{(.*?)\};", text, re.S)
    return [bytes.fromhex(h) for h in re.findall(r'"([0-9a-fA-F]+)"', m.group(1))]


# --- Hive (unittests/firmware/hive.cpp builders) -----------------------------

def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return out


def hstr(s):
    s = s.encode()
    return varint(len(s)) + s


def asset(amount, precision, symbol):
    wire = {"HIVE": "STEEM", "HBD": "SBD"}.get(symbol, symbol).encode()
    return struct.pack("<qB", amount, precision) + wire.ljust(7, b"\0")


def wrap(*ops):
    tx = struct.pack("<HII", 12345, 67890, 1700000000) + varint(len(ops))
    for op in ops:
        tx += op
    return tx + varint(0)


def comment(parent_author, parent_permlink, author, permlink, title, body, meta):
    return (varint(1) + hstr(parent_author) + hstr(parent_permlink) + hstr(author)
            + hstr(permlink) + hstr(title) + hstr(body) + hstr(meta))


def comment_options(author, permlink, beneficiaries):
    op = (varint(19) + hstr(author) + hstr(permlink) + asset(1000000, 3, "HBD")
          + struct.pack("<H", 10000) + b"\x01\x01")
    if not beneficiaries:
        return op + varint(0)
    op += varint(1) + varint(0) + varint(len(beneficiaries))
    for name, weight in beneficiaries:
        op += hstr(name) + struct.pack("<H", weight)
    return op


def custom_json(active, posting, cid, body):
    op = varint(18) + varint(len(active))
    for a in active:
        op += hstr(a)
    op += varint(len(posting))
    for a in posting:
        op += hstr(a)
    return op + hstr(cid) + hstr(body)


def hive_seeds():
    p = "hive_parseOperations"
    write(p, "hived_limit_order_create", bytes.fromhex(
        "3412efbeadde40aaff5f010505616c6963652a000000dc05000000000000035354"
        "45454d00009001000000000000035342440000000001b0f5536500"))
    write(p, "hived_claim_reward_balance", bytes.fromhex(
        "00000000000040aaff5f012705616c696365e8030000000000000353544545"
        "4d0000d0070000000000000353424400000000c0c62d0000000000065645535453"
        "000000"))
    write(p, "vote", wrap(varint(0) + hstr("alice") + hstr("bob")
                          + hstr("a-post") + struct.pack("<h", -2500)))
    write(p, "comment_reply", wrap(comment(
        "parent-author", "parent-permlink", "reply-author", "reply-permlink",
        "Reply title", "Complete reply body", '{"tags":["keepkey"]}')))
    write(p, "comment_top_level", wrap(comment(
        "", "hive-100", "alice", "my-post", "", "Body", "{}")))
    write(p, "comment_with_options", wrap(
        comment("", "hive-100", "alice", "my-post", "Title", "Body", "{}"),
        comment_options("alice", "my-post", [("aaron", 1000), ("zoe", 500)])))
    write(p, "custom_json_posting", wrap(custom_json(
        [], ["alice"], "follow", '["follow",{"follower":"alice"}]')))
    write(p, "custom_json_active", wrap(custom_json(
        ["alice", "bob"], [], "ssc-mainnet-hive", '{"contractName":"tokens"}')))
    write(p, "power_up", wrap(varint(3) + hstr("alice") + hstr("bob")
                              + asset(1000, 3, "HIVE")))
    write(p, "power_down", wrap(varint(4) + hstr("alice")
                                + asset(1000000, 6, "VESTS")))
    write(p, "limit_order_cancel", wrap(varint(6) + hstr("alice")
                                        + struct.pack("<I", 7)))
    write(p, "convert", wrap(varint(8) + hstr("alice") + struct.pack("<I", 1)
                             + asset(5000, 3, "HBD")))
    write(p, "savings_deposit", wrap(varint(32) + hstr("alice") + hstr("bob")
                                     + asset(1000, 3, "HBD") + hstr("memo")))
    write(p, "savings_withdraw", wrap(varint(33) + hstr("alice")
                                      + struct.pack("<I", 9) + hstr("bob")
                                      + asset(1000, 3, "HIVE") + hstr("")))
    write(p, "delegate", wrap(varint(40) + hstr("alice") + hstr("bob")
                              + asset(2000000, 6, "VESTS")))
    write(p, "account_update2_profile", wrap(
        varint(43) + hstr("alice") + b"\0\0\0\0" + hstr('{"profile":{}}')
        + hstr('{"profile":{"name":"A"}}') + varint(0)))
    write(p, "four_ops", wrap(
        varint(0) + hstr("alice") + hstr("bob") + hstr("p1") + struct.pack("<h", 100),
        varint(0) + hstr("alice") + hstr("carol") + hstr("p2") + struct.pack("<h", 100),
        varint(0) + hstr("alice") + hstr("dave") + hstr("p3") + struct.pack("<h", 100),
        varint(0) + hstr("alice") + hstr("erin") + hstr("p4") + struct.pack("<h", 100)))


# --- TRON (unittests/firmware/tron_vectors.json: real mainnet raw_data) ------

def pb_key(field, wire):
    return varint(field << 3 | wire)


def pb_bytes(field, data):
    return pb_key(field, 2) + varint(len(data)) + bytes(data)


def pb_varint(field, v):
    return pb_key(field, 0) + varint(v)


def tron_raw(contract_type, type_url, value, memo, fee_limit):
    """Transaction.raw as unittests/firmware/tron.cpp rawTx() frames it."""
    any_ = pb_bytes(1, type_url.encode()) + pb_bytes(2, value)
    contract = pb_varint(1, contract_type) + pb_bytes(2, any_)
    raw = (pb_bytes(1, b"\xab\xcd") + pb_bytes(4, b"\x5a" * 8)
           + pb_varint(8, 1750000000000))
    if memo:
        raw += pb_bytes(10, memo)
    raw += pb_bytes(11, contract) + pb_varint(14, 1749999000000)
    if fee_limit:
        raw += pb_varint(18, fee_limit)
    return raw


def tron_seeds():
    vectors = json.loads(Path(TESTS, "tron_vectors.json").read_text())["vectors"]
    for v in vectors:
        write("tron_parseRawTx", v["name"], bytes.fromhex(v["raw_data_hex"]))
    owner, to = b"\x41" + b"\x11" * 20, b"\x41" + b"\x22" * 20
    url = "type.googleapis.com/protocol."
    write("tron_parseRawTx", "transfer_with_memo", tron_raw(
        1, url + "TransferContract",
        pb_bytes(1, owner) + pb_bytes(2, to) + pb_varint(3, 1), b"W" * 113 + b"Z", 0))
    calldata = (bytes.fromhex("a9059cbb") + b"\0" * 12 + to[1:]
                + (1000000).to_bytes(32, "big"))
    write("tron_parseRawTx", "trc20_transfer_with_memo", tron_raw(
        31, url + "TriggerSmartContract",
        pb_bytes(1, owner) + pb_bytes(2, b"\x41" + b"\x33" * 20) + pb_bytes(4, calldata),
        b"invoice 42", 15000000))


# --- Solana (real mainnet messages and the unit tests' synthetic shapes) -----

def v0_transfer(program, to, loaded):
    raw = bytearray([0x80, 1, 0, 1, 3])
    for fill in (0x11, 0x22, 0x00, 0xBB):
        raw += bytes([fill]) * 32
    raw += bytes([1, program, 2, 0, to, 12, 2, 0, 0, 0, 0x00, 0xCA, 0x9A, 0x3B, 0, 0, 0, 0])
    if loaded < 0:
        return raw + b"\0"
    return raw + b"\x01" + b"\x55" * 32 + bytes([loaded] + list(range(loaded))) + b"\0"


def solana_seeds():
    p = "solana_inspectTx"
    # jupiter_sol_usdc_v0.bin and pyusd_token2022_transfer.bin are the captured
    # mainnet messages themselves: CMake configures solana_real_vectors.h from
    # them, so they are read here, never rewritten.
    jupiter = Path(CORPUS, p, "jupiter_sol_usdc_v0.bin").read_bytes()
    write(p, "soltoshi_join", c_hex("solana.cpp", "kSoltoshiJoinMessageHex"))
    write(p, "pumpswap_sell_v0", c_hex("solana.cpp", "kPumpSellMessageHex"))
    write(p, "pumpswap_buy8_v0", c_hex("solana.cpp", "kPumpBuy8MessageHex"))
    write(p, "pumpswap_buy9_v0", c_hex("solana.cpp", "kPumpBuy9MessageHex"))
    legacy = bytearray([1, 0, 1, 3])
    for fill in (0x11, 0x22, 0x00, 0xBB):
        legacy += bytes([fill]) * 32
    legacy += bytes([1, 2, 2, 0, 1, 12, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
    write(p, "legacy_system_transfer", legacy)
    write(p, "unsigned_legacy_system_transfer", b"\0" + legacy)
    write(p, "v0_transfer_no_lookup", v0_transfer(2, 1, -1))
    write(p, "v0_transfer_lookup_operand", v0_transfer(2, 3, 1))

    p = "solana_inspectTxWithHostLut"
    loaded = c_hex_array("solana_real_vectors.h.in", "kJupiterSolUsdcLoaded")
    write(p, "jupiter_sol_usdc_v0", bytes([len(loaded)]) + b"".join(loaded) + jupiter)
    write(p, "v0_transfer_to_host_key", b"\x01" + b"\x66" * 32 + v0_transfer(2, 3, 1))


if __name__ == "__main__":
    hive_seeds()
    tron_seeds()
    solana_seeds()
