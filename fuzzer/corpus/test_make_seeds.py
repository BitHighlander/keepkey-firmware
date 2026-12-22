"""make_seeds.py runs from a clean checkout and reproduces the committed corpus.

    python3 -B -m unittest discover -s fuzzer/corpus -p test_make_seeds.py -v
"""

import filecmp
import os
import shutil
import tempfile
import unittest

import make_seeds


class MakeSeedsTest(unittest.TestCase):
    def test_regenerates_committed_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "corpus")
            shutil.copytree(make_seeds.CORPUS, out)
            saved = make_seeds.CORPUS
            make_seeds.CORPUS = out
            try:
                make_seeds.hive_seeds()
                make_seeds.tron_seeds()
                make_seeds.solana_seeds()
            finally:
                make_seeds.CORPUS = saved
            for parser in sorted(os.listdir(out)):
                a, b = os.path.join(saved, parser), os.path.join(out, parser)
                if not os.path.isdir(a):
                    continue
                self.assertEqual(sorted(os.listdir(a)), sorted(os.listdir(b)), parser)
                _, mismatch, errors = filecmp.cmpfiles(a, b, os.listdir(a), shallow=False)
                self.assertEqual(mismatch + errors, [], parser)


if __name__ == "__main__":
    unittest.main()
