/* DigiDollar (DigiByte) receive addresses. Mainnet only. */
#include "keepkey/firmware/digidollar.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/bip340.h"
#include "trezor/crypto/secp256k1.h"

#include <string.h>

bool dd_encode_address(const uint8_t key[32], char* out, size_t out_size) {
  uint8_t raw[34] = {0x52, 0x85};
  memcpy(raw + 2, key, 32);
  return base58_encode_check(raw, sizeof(raw), HASHER_SHA2D, out,
                             (int)out_size) > 0;
}

bool dd_address_from_node(const HDNode* node, char out[MAX_ADDR_SIZE]) {
  uint8_t key[32];
  return bip340_tweak_pubkey(&secp256k1, node->public_key + 1,
                             /*merkle_root=*/NULL, key) == 0 &&
         dd_encode_address(key, out, MAX_ADDR_SIZE);
}
