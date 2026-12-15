/*
 * This file is part of the KEEPKEY project.
 *
 * Copyright (C) 2020 Shapeshift
 *
 * This library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdlib.h>
#include <string.h>

#include "keepkey/board/layout.h"
#include "keepkey/board/util.h"
#include "keepkey/firmware/txin_check.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/sha2.h"

static uint8_t
    txin_current_digest[SHA256_DIGEST_LENGTH]; /* current tx txins digest */

// these values help give a hint if malware is changing segwit txids in an
// attempt to create false txs
static uint8_t txin_last_digest[SHA256_DIGEST_LENGTH]; /* last tx digest */
static uint8_t last_payment[SHA256_DIGEST_LENGTH];
static uint8_t pending_payment[SHA256_DIGEST_LENGTH];
static bool pending;
static SHA256_CTX txin_hash_ctx;

// Reset only the in-progress digest, preserving the prior transaction used by
// the duplicate-output warning.
void txin_dgst_reset_current(void) {
  pending = false;
  memzero(pending_payment, sizeof(pending_payment));
  memzero(txin_current_digest, SHA256_DIGEST_LENGTH);
  sha256_Init(&txin_hash_ctx);
}

// initialize the txin digest machine
void txin_dgst_initialize(void) {
  memzero(txin_last_digest, SHA256_DIGEST_LENGTH);
  memzero(last_payment, sizeof(last_payment));
  txin_dgst_reset_current();
  return;
}

// hash in a txin
void txin_dgst_addto(const uint8_t* data, size_t len) {
  sha256_Update(&txin_hash_ctx, data, len);
  return;
}

// finalize txin digest
void txin_dgst_final(void) {
  // Every output compares the same transaction inputs. Finalize a copy so
  // later outputs do not hash an empty or already-finalized context.
  SHA256_CTX snapshot = txin_hash_ctx;
  sha256_Final(&snapshot, txin_current_digest);
  return;
}

bool txin_dgst_compare(const uint8_t* key) {
  return memcmp(key, last_payment, sizeof(last_payment)) == 0 &&
         memcmp(txin_current_digest, txin_last_digest, SHA256_DIGEST_LENGTH) !=
             0;
}

// return string pointers to digests
void txin_dgst_getstrs(char* prev, char* cur, size_t len) {
  if (len != DIGEST_STR_LEN) {
    return;
  }
  data2hex(txin_current_digest, SHA256_DIGEST_LENGTH, cur);
  kk_strlwr(cur);
  data2hex(txin_last_digest, SHA256_DIGEST_LENGTH, prev);
  kk_strlwr(prev);
  return;
}

// Save the comparison key without changing this transaction's input hash.
void txin_dgst_save(const uint8_t* key, bool internal) {
  // Keep the first internal transfer only until an external payment arrives.
  if (internal && pending) return;
  memcpy(pending_payment, key, sizeof(pending_payment));
  pending = true;
}

void txin_dgst_commit(void) {
  if (!pending) return;
  pending = false;
  memcpy(txin_last_digest, txin_current_digest, SHA256_DIGEST_LENGTH);
  memcpy(last_payment, pending_payment, sizeof(last_payment));
}
