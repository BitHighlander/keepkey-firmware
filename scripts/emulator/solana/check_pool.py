"""Offline cross-check of the compact fixture's Raydium CPMM addresses.

Two successful mainnet Titan routes in the 2026-12-03 Solana replay corpus
(sample.txt lines 876 and 877) preserve only the first 16 characters of
each public transaction signature. The signed message SHA-256 values are

4yfEKzFo3PeiZF42  2dc78a883b28fa888bd35995301868ede3544672fbef17e08908fb587bb74b6a
4Vgb8qwVzApbejuZ  816b0697b0ec6c78141c844fea6ac654a60d0dc851834bbfe957e08c92b3b051

In both captures, instruction 2 includes the same six addresses. The hash
below covers concatenated raw keys at resolved indices 43, 44, 5, 6, 7, 8
in that order. These routed samples corroborate the pool addresses only.
Neither exercises the direct three-instruction compact transaction.
"""
import ast
from hashlib import sha256
from pathlib import Path
import unittest

from base58 import b58decode, b58encode


CPMM = b58decode("CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C")
USDC = b58decode("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
WSOL = b58decode("So11111111111111111111111111111111111111112")
ROUTED_ADDRESSES_SHA256 = "94b94bb3ca34844815d8d59de6cbf3995dcc2feccc0c1c2c2a1a7a7ddeb30435"


def pda(*seeds):
    """Choose the first bump whose SHA-256 cannot decompress as Ed25519."""
    prime = 2**255 - 19
    d = -121665 * pow(121666, prime - 2, prime) % prime
    for bump in range(255, -1, -1):
        raw = b"".join(seeds) + bytes([bump]) + CPMM + b"ProgramDerivedAddress"
        key = sha256(raw).digest()
        y = int.from_bytes(key, "little") & (2**255 - 1)
        # x² = (y² - 1)/(d y² + 1). Multiplication by the denominator's
        # square preserves whether x² is a quadratic residue.
        product = (y*y - 1) * (d*y*y + 1) % prime
        if pow(product, (prime - 1) // 2, prime) == prime - 1:
            return key
    raise AssertionError("No off-curve address")


def pool_keys():
    config = pda(b"amm_config", (16).to_bytes(2, "big"))
    pool = pda(b"pool", config, *sorted((WSOL, USDC)))
    return {
        "AUTHORITY": pda(b"vault_and_lp_mint_auth_seed"),
        "CONFIG": config,
        "POOL": pool,
        "USDC_VAULT": pda(b"pool_vault", pool, USDC),
        "WSOL_VAULT": pda(b"pool_vault", pool, WSOL),
        "OBSERVATION": pda(b"observation", pool),
    }


class PoolTest(unittest.TestCase):
    def test_routed_keys(self):
        digest = sha256(b"".join(pool_keys().values())).hexdigest()
        self.assertEqual(digest, ROUTED_ADDRESSES_SHA256)

    def test_compact_fixture(self):
        # Parse literals without importing the emulator test or running it.
        fixture = Path(__file__).with_name("test_compact.py")
        expected = pool_keys()
        found = {}
        for node in ast.parse(fixture.read_text(encoding="utf-8")).body:
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in expected:
                    self.assertNotIn(target.id, found)
                    self.assertEqual(node.value.func.value.id, "V")
                    self.assertEqual(node.value.func.attr, "b58decode")
                    arg, = node.value.args
                    found[target.id] = ast.literal_eval(arg)
        self.assertEqual(found, {k: b58encode(v).decode() for k, v in expected.items()})


if __name__ == "__main__":
    unittest.main()
