/*
 * This file is part of the KeepKey project.
 *
 * Uniswap V3 packed path: token(20) (param(3) token(20))+, read as the
 * V3 Path library reads it (decodeFirstPool: tokenA, then the 3-byte fee,
 * then tokenB; skipToken advances 23 bytes).
 */

#include "keepkey/firmware/uniswap_v3_path.h"

#include <stdio.h>
#include <string.h>

#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/signed_metadata.h"
#include "trezor/crypto/address.h"

#define V3_TOKEN 20u
#define V3_HOP 23u /* param(3) + token(20) */

bool uniswap_v3_path_valid(const uint8_t* path, size_t length) {
  return path && length >= V3_TOKEN + V3_HOP &&
         (length - V3_TOKEN) % V3_HOP == 0;
}

bool uniswap_v3_path_token(const uint8_t* path, size_t length, bool last,
                           uint8_t token[20]) {
  if (!uniswap_v3_path_valid(path, length) || !token) return false;
  memcpy(token, path + (last ? length - V3_TOKEN : 0), V3_TOKEN);
  return true;
}

/* "TICKER\n0x<address>" or "unknown token\n0x<address>". */
static bool append_token(const uint8_t* token, uint64_t chain_id, char* out,
                         size_t size, size_t* used) {
  const char* name = "unknown token";
  if (chain_id <= UINT32_MAX) {
    const TokenType* known = tokenByChainAddress((uint32_t)chain_id, token);
    if (known && known != UnknownToken && known->ticker) {
      name = known->ticker;
      while (*name == ' ') name++;
    } else {
      uint8_t decimals;
      const char* symbol;
      if (signed_metadata_token_identity(chain_id, token, &decimals, &symbol))
        name = symbol;
    }
  }
  char checksummed[41];
  ethereum_address_checksum(token, checksummed, false, 0);
  const int n =
      snprintf(out + *used, size - *used, "%s\n0x%s", name, checksummed);
  if (n <= 0 || (size_t)n >= size - *used) return false;
  *used += (size_t)n;
  return true;
}

bool uniswap_v3_path_format(const uint8_t* path, size_t length,
                            uint64_t chain_id, char* output,
                            size_t output_size) {
  if (!output || output_size == 0) return false;
  output[0] = '\0';
  if (!uniswap_v3_path_valid(path, length)) return false;
  size_t used = 0;
  bool ok = append_token(path, chain_id, output, output_size, &used);
  for (size_t at = V3_TOKEN; ok && at < length; at += V3_HOP) {
    /* The 3-byte parameter as an int24: a V3 fee (uint24) never sets the
     * top bit (the factory caps fees at 1,000,000). */
    int32_t param =
        ((int32_t)path[at] << 16) | ((int32_t)path[at + 1] << 8) | path[at + 2];
    if (param & 0x800000) param -= 0x1000000;
    const int n =
        snprintf(output + used, output_size - used, "\nvia %ld\n", (long)param);
    ok = n > 0 && (size_t)n < output_size - used;
    if (ok) used += (size_t)n;
    ok =
        ok && append_token(path + at + 3, chain_id, output, output_size, &used);
  }
  if (!ok) output[0] = '\0';
  return ok;
}
