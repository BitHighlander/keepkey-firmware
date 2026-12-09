"""Offline checks of the drafted definitions: limits the device enforces."""
import re
import unittest

import evm_tokens_simple_defs as d


class Defs(unittest.TestCase):
    def all(self):
        return d.definitions() + d.token_definitions()

    def test_ids_unique(self):
        ids = [x["id"] for x in self.all()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_v5_limits(self):
        for x in self.all():
            if x.get("version") == 2:
                continue
            self.assertLessEqual(len(x["title"]), 20, x["id"])
            self.assertLessEqual(len(x["intent"]), 96, x["id"])
            self.assertIsNone(re.search(r"\d", re.sub(r"\{\d+\}|\{v\}", "", x["intent"])), x["id"])

    def test_addresses_are_whole(self):
        for x in self.all():
            self.assertRegex(x["contract"], r"^0x[0-9a-f]{40}$", x["id"])
            self.assertRegex(x["selector"], r"^0x[0-9a-f]{8}$", x["id"])

    def test_body_starts_with_version_and_chain(self):
        for x in self.all():
            b = d.encode(x)
            self.assertEqual(b[0], 2 if x.get("version") == 2 else 5)
            self.assertEqual(int.from_bytes(b[1:5], "big"), x["chain"])


if __name__ == "__main__":
    unittest.main()
