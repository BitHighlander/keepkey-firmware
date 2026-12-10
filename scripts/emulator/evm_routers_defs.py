"""Flat 0x07 Universal Router decoder entries for the evm-routers group.

UNSIGNED bodies (the issuer signs them; the replays wrap them under the public
TEST root of keepkey-vault's unit tests). Layout, as the firmware parses it
(lib/firmware/signed_metadata.c, version 0x07):
  version(1)=7 | chain(4 BE) | router(20) | selector(4)=0x3593564c |
  name(2 BE len + text) | decoder(1)=1 | title(1 len + text) |
  token count(1) { address(20) | decimals(1) | symbol(1 len + text) } |
  classification(1)=1 | timestamp(4)=0 | key id(1)=0x80 (the delegate)

The tokens an entry names are the only symbols the review prints beyond the
firmware's own token table; any other token is shown as raw units and a full
address, never a guessed ticker."""
import struct

DELEGATE_KEY_ID = 0x80
EXECUTE = bytes.fromhex("3593564c")
# execute(bytes,bytes[]): the same router, no deadline. Apps send it too (the
# real Zora sell, row 79); each router gets an entry for it, id suffix -nd.
EXECUTE_NO_DEADLINE = bytes.fromhex("24856bc3")

# (id, chain, router, title) -- router sources verified at sourcify; see
# definitions/README.md for the per-address on-chain check.
ROUTERS = [
    ("ur-aerodrome-8453", 8453, "caf22ce31298cf2bf1d152862f80216478ad7c67", "Aerodrome"),
    ("ur-uniswap-v212-8453", 8453, "d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40", "Uniswap"),
    ("ur-uniswap-v20-8453", 8453, "6ff5693b99212da76ad316178a184ab56d299b43", "Uniswap"),
    ("ur-uniswap-v20-137", 137, "1095692a6237d83c6a72f3f5efedb9a670c49223", "Uniswap"),
    ("ur-uniswap-v211-137", 137, "8b844f885672f333bc0042cb669255f93a4c1e6b", "Uniswap"),
    ("ur-uniswap-v212-137", 137, "dc264714f68d84cf29bc605589405e78bdbe7c9f", "Uniswap"),
    ("ur-uniswap-v20-56", 56, "1906c1d672b88cd1b9ac7593301ca990f94eae07", "Uniswap"),
    ("ur-uniswap-v211-56", 56, "8b844f885672f333bc0042cb669255f93a4c1e6b", "Uniswap"),
    ("ur-uniswap-v212-56", 56, "dc264714f68d84cf29bc605589405e78bdbe7c9f", "Uniswap"),
    ("ur-uniswap-v211-43114", 43114, "8b844f885672f333bc0042cb669255f93a4c1e6b", "Uniswap"),
    ("ur-uniswap-v212-43114", 43114, "661e93cca42afacb172121ef892830ca3b70f08d", "Uniswap"),
]
ROUTERS += [(i + "-nd", c, r, t) for i, c, r, t in ROUTERS]


def selector(id_):
    return EXECUTE_NO_DEADLINE if id_.endswith("-nd") else EXECUTE


def deadline_id(id_):
    """The execute(...,uint256) entry an -nd entry mirrors (named tokens)."""
    return id_[:-3] if id_.endswith("-nd") else id_


def decoder_body(chain, router_hex, title, tokens=(), sel=EXECUTE):
    b = bytes([7]) + struct.pack(">I", chain) + bytes.fromhex(router_hex) + sel
    b += struct.pack(">H", 7) + b"execute" + bytes([1])
    b += bytes([len(title)]) + title.encode()
    b += bytes([len(tokens)])
    for address_hex, decimals, symbol in tokens:
        b += bytes.fromhex(address_hex) + bytes([decimals, len(symbol)]) + symbol.encode()
    return b + bytes([1]) + struct.pack(">I", 0) + bytes([DELEGATE_KEY_ID])


def unsigned_bodies(named_tokens):
    """{id: {kind: flat, body_hex}}; named_tokens maps id -> token tuples."""
    return {i: {"kind": "flat", "body_hex": decoder_body(
                c, r, t, named_tokens.get(deadline_id(i), ()), selector(i)).hex()}
            for i, c, r, t in ROUTERS}
