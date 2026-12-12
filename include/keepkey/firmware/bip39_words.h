#ifndef KEEPKEY_FIRMWARE_BIP39_WORDS_H
#define KEEPKEY_FIRMWARE_BIP39_WORDS_H

#include "trezor/crypto/bip39.h"

/* Every row is readable through its ninth byte, including short words.
 * Use a distinct symbol so stale users of the old pointer table fail to link.
 * The mnemonic_* API remains unchanged. */
extern const char kk_bip39_words[BIP39_WORDS][BIP39_MAX_WORD_LEN + 1];

#endif
