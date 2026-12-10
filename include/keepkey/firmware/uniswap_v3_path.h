/*
 * This file is part of the KeepKey project.
 *
 * Uniswap V3 packed path (and the forks that keep its layout, such as
 * Aerodrome Slipstream): token(20) then, per hop, a 3-byte pool parameter
 * (V3: fee in hundredths of a bip; Slipstream: int24 tick spacing) and the
 * next token(20). Pure parsing and text: no UI, no state.
 */

#ifndef KEEPKEY_FIRMWARE_UNISWAP_V3_PATH_H
#define KEEPKEY_FIRMWARE_UNISWAP_V3_PATH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* At least one hop: 20 + 23k bytes, k >= 1. */
bool uniswap_v3_path_valid(const uint8_t* path, size_t length);

/* The path's first (`last` false) or last token. False for an invalid
 * path. */
bool uniswap_v3_path_token(const uint8_t* path, size_t length, bool last,
                           uint8_t token[20]);

/* Every token and every hop's pool parameter, in path order, one per line:
 * a token as the firmware's ticker for it on `chain_id` (or "unknown token")
 * and its whole checksummed address, a hop as "via " and the parameter as
 * a signed decimal (a V3 fee is never negative; a tick spacing may be).
 * Nothing is shortened. False, leaving "", for an invalid path or a buffer
 * too small. */
bool uniswap_v3_path_format(const uint8_t* path, size_t length,
                            uint64_t chain_id, char* output,
                            size_t output_size);

#endif
