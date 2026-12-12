"""Build a fixed-stride BIP39 translation unit from the pinned crypto sources.

Only change the word-list declaration, references and the two sentinel iterators.
The mnemonic, checksum, derivation and constant-time search code stays upstream.
Reject unexpected source layouts so a repin requires reviewing the adaptation.
"""
import hashlib
import re
import sys
from pathlib import Path


# SHA-256 of 2,048 ordered English words, each zero-padded to nine bytes.
PADDED_SHA256 = "4fed145c0dc53007f17f9f86fd447abf09bf0476c4d1f618ed7f4c6f5654c5c5"


def table(english):
    plain, padded = english.split("#else\n")
    words = re.findall(r'^"([a-z]{1,8})",$', plain, re.MULTILINE)
    data = b"".join(word.encode("ascii").ljust(9, b"\0") for word in words)
    if len(words) != 2048 or hashlib.sha256(data).hexdigest() != PADDED_SHA256:
        raise ValueError("Review changes to the BIP39 English dictionary")
    # Verify the pinned source's padded branch byte for byte too.
    expected = "".join('"' + word + r"\0" * (8 - len(word)) + '",\n'
                       for word in words)
    if padded != expected + "#endif\n0,\n};\n":
        raise ValueError("Unexpected BIP39 padded word rows or sentinel")
    return (
        '#include "keepkey/firmware/bip39_words.h"\n'
        '_Static_assert(BIP39_WORDS == 2048 && BIP39_MAX_WORD_LEN == 8,\n'
        '               "Unexpected BIP39 word dimensions");\n'
        'const char kk_bip39_words[BIP39_WORDS][BIP39_MAX_WORD_LEN + 1] = {\n'
        + expected + "};"
    )


def generate(crypto):
    source = (crypto / "bip39.c").read_text(encoding="utf-8")
    english = (crypto / "bip39_english.c").read_text(encoding="utf-8")
    header = '#include "bip39_english.h"'
    loop = "for (const char *const *w = wordlist; *w != 0; w++)"
    if source.count(header) != 1 or source.count(loop) != 2:
        raise ValueError("Review changes to the BIP39 word-list consumers")
    source = source.replace(loop,
        "for (const char (*w)[BIP39_MAX_WORD_LEN + 1] = kk_bip39_words;\n"
        "       w != kk_bip39_words + BIP39_WORDS; w++)")
    source = source.replace("wordlist[", "kk_bip39_words[")
    if re.search(r"\bwordlist\b", source) or source.count("kk_bip39_words[") != 4:
        raise ValueError("Unexpected BIP39 word-list references")
    return source.replace(header, table(english))


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(generate(Path(sys.argv[1])), encoding="utf-8")
