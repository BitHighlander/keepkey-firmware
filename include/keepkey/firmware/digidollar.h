#ifndef KEEPKEY_FIRMWARE_DIGIDOLLAR_H
#define KEEPKEY_FIRMWARE_DIGIDOLLAR_H

#include "trezor/crypto/bip32.h"
#include "trezor/crypto/ecdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* DigiDollar mainnet address ("DD...", 52 characters): Base58Check (double
 * SHA-256) of the version bytes 52 85 followed by a 32-byte x-only key, as
 * DigiByte Core v9.26.5 encodes it (src/base58.cpp). */
#if BITCOIN_ONLY
static inline bool dd_encode_address(const uint8_t key[32], char* out,
                                     size_t out_size) {
  (void)key;
  (void)out;
  (void)out_size;
  return false;
}
static inline bool dd_address_from_node(const HDNode* node,
                                        char out[MAX_ADDR_SIZE]) {
  (void)node;
  (void)out;
  return false;
}
#else
bool dd_encode_address(const uint8_t key[32], char* out, size_t out_size);
/* The key is the BIP-86 output key of the node, the same witness program as
 * its dgb1p address, never the internal key. */
bool dd_address_from_node(const HDNode* node, char out[MAX_ADDR_SIZE]);
#endif

#endif
