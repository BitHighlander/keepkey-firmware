/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2024 KeepKey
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

#include "keepkey/firmware/ton.h"

#include "trezor/crypto/ed25519-donna/ed25519.h"
#include "trezor/crypto/hasher.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/sha2.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* TON is not in coins.def, so bip32_node_to_string() cannot name it. Label
 * the standard m/44'/607'/a'/0'/0'/0' path; any other shape, or a workchain
 * other than the basechain, returns false so the caller shows the raw path.
 * A testnet address says so, because the label is what tells the user which
 * network the address belongs to. */
bool ton_pathLabel(char* out, size_t len, const uint32_t* address_n,
                   size_t address_n_count, bool testnet, int32_t workchain) {
  if (!out || len == 0 || !address_n || address_n_count != 6) return false;
  if (workchain != 0) return false;
  if (address_n[0] != (0x80000000 | 44) || address_n[1] != (0x80000000 | 607))
    return false;
  if ((address_n[2] & 0x80000000) == 0) return false;
  for (size_t i = 3; i < 6; i++) {
    if (address_n[i] != 0x80000000) return false;
  }

  int n = snprintf(out, len, "TON %sAccount #%" PRIu32,
                   testnet ? "Testnet " : "", address_n[2] & 0x7fffffff);
  if (n < 0 || (size_t)n >= len) {
    out[0] = '\0';
    return false;
  }
  return true;
}

// Base64 URL-safe alphabet (RFC 4648)
static const char base64_url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * Encode data to Base64 URL-safe format (without padding)
 */
static bool base64_url_encode(const uint8_t* data, size_t data_len, char* out,
                              size_t out_len) {
  size_t required_len = ((data_len + 2) / 3) * 4;
  if (out_len < required_len + 1) {
    return false;
  }

  size_t i = 0, j = 0;
  while (i < data_len) {
    uint32_t octet_a = data[i++];
    uint32_t octet_b = i < data_len ? data[i++] : 0;
    uint32_t octet_c = i < data_len ? data[i++] : 0;

    uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

    out[j++] = base64_url_alphabet[(triple >> 18) & 0x3F];
    out[j++] = base64_url_alphabet[(triple >> 12) & 0x3F];
    out[j++] = base64_url_alphabet[(triple >> 6) & 0x3F];
    out[j++] = base64_url_alphabet[triple & 0x3F];
  }

  // Remove padding for URL-safe variant
  size_t padding = (3 - (data_len % 3)) % 3;
  j -= padding;
  out[j] = '\0';

  return true;
}

/**
 * Compute CRC16-XMODEM checksum for TON address
 */
static uint16_t ton_crc16(const uint8_t* data, size_t len) {
  uint16_t crc = 0;

  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (int j = 0; j < 8; j++) {
      if (crc & 0x8000) {
        crc = (crc << 1) ^ 0x1021;
      } else {
        crc <<= 1;
      }
    }
  }

  return crc;
}

// Well-known v4r2 wallet contract code cell hash (constant)
// Source: https://github.com/ton-blockchain/wallet-contract (WalletV4R2)
static const uint8_t V4R2_CODE_HASH[32] = {
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7,
    0xe0, 0xd6, 0x2c, 0x81, 0x7d, 0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5,
    0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0};
// Code cell depth in the cell tree
#define V4R2_CODE_DEPTH 7
// Standard v4r2 wallet_id for mainnet workchain 0
#define V4R2_WALLET_ID 698983191u  // 0x29A9A317

/**
 * Compute the v4r2 data cell representation hash.
 * Data cell layout: seqno(32b=0) + wallet_id(32b) + pubkey(256b) +
 * plugins(1b=0) Total: 321 bits, d1=0x00 (no refs), d2=0x51
 * (floor(321/8)+ceil(321/8)=40+41=81) Augmented data: 40 full bytes + 0x40
 * (plugin=0, completion=1, pad=000000)
 */
static void ton_data_cell_hash(const uint8_t* public_key, uint8_t* out) {
  // repr = d1(1) + d2(1) + augmented_data(41) = 43 bytes
  uint8_t repr[43];
  repr[0] = 0x00;  // d1: no refs
  repr[1] = 0x51;  // d2: 81 decimal

  // seqno = 0 (4 bytes)
  memset(repr + 2, 0, 4);

  // wallet_id = 698983191 = 0x29A9A317 (4 bytes big-endian)
  repr[6] = (V4R2_WALLET_ID >> 24) & 0xFF;
  repr[7] = (V4R2_WALLET_ID >> 16) & 0xFF;
  repr[8] = (V4R2_WALLET_ID >> 8) & 0xFF;
  repr[9] = (V4R2_WALLET_ID) & 0xFF;

  // public key (32 bytes)
  memcpy(repr + 10, public_key, 32);

  // plugins = 0 (1 bit) + completion tag (1 bit) + padding (6 bits) = 0x40
  repr[42] = 0x40;

  sha256_Raw(repr, 43, out);
}

/**
 * Compute the v4r2 StateInit representation hash.
 * StateInit: split_depth(0) + special(0) + code(1,ref) + data(1,ref) +
 * library(0) Total: 5 bits, d1=0x02 (2 refs), d2=0x01 Augmented: 00110 + 100 =
 * 0x34 repr = d1 + d2 + data + depth(code) + depth(data) + hash(code) +
 * hash(data)
 */
static void ton_stateinit_hash(const uint8_t* public_key, uint8_t* out) {
  uint8_t data_hash[32];
  ton_data_cell_hash(public_key, data_hash);

  // repr = d1(1) + d2(1) + augmented(1) + code_depth(2) + data_depth(2) +
  //        code_hash(32) + data_hash(32) = 71 bytes
  uint8_t repr[71];
  repr[0] = 0x02;  // d1: 2 refs
  repr[1] = 0x01;  // d2: 1
  repr[2] = 0x34;  // augmented: 00110100

  // code cell depth = 7 (2 bytes big-endian)
  repr[3] = 0x00;
  repr[4] = V4R2_CODE_DEPTH;

  // data cell depth = 0 (no refs)
  repr[5] = 0x00;
  repr[6] = 0x00;

  // code cell hash (32 bytes)
  memcpy(repr + 7, V4R2_CODE_HASH, 32);

  // data cell hash (32 bytes)
  memcpy(repr + 39, data_hash, 32);

  sha256_Raw(repr, 71, out);
  memzero(data_hash, sizeof(data_hash));
}

/**
 * Generate TON v4r2 wallet address from Ed25519 public key.
 * Address = base64url(tag || workchain || sha256(StateInit) || crc16)
 * where StateInit = code_cell(v4r2) + data_cell(seqno=0, walletId, pubkey)
 */
bool ton_get_address(const ed25519_public_key public_key, bool bounceable,
                     bool testnet, int32_t workchain, char* address,
                     size_t address_len, char* raw_address,
                     size_t raw_address_len) {
  if (address_len < TON_ADDRESS_MAX_LEN ||
      raw_address_len < TON_RAW_ADDRESS_MAX_LEN) {
    return false;
  }

  // Compute the v4r2 StateInit representation hash — this IS the address hash
  uint8_t hash[32];
  ton_stateinit_hash(public_key, hash);

  // Construct address data: [tag][workchain][hash][crc16]
  uint8_t addr_data[36];
  uint8_t tag = bounceable ? 0x11 : 0x51;
  if (testnet) tag |= 0x80;

  addr_data[0] = tag;
  addr_data[1] = (uint8_t)workchain;
  memcpy(addr_data + 2, hash, 32);

  // Compute CRC16 checksum
  uint16_t crc = ton_crc16(addr_data, 34);
  addr_data[34] = (crc >> 8) & 0xFF;
  addr_data[35] = crc & 0xFF;

  // Encode to Base64 URL-safe
  if (!base64_url_encode(addr_data, 36, address, address_len)) {
    memzero(hash, sizeof(hash));
    memzero(addr_data, sizeof(addr_data));
    return false;
  }

  // Generate raw address format: workchain:hash_hex
  char hash_hex[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hash_hex + (i * 2), 3, "%02x", hash[i]);
  }
  snprintf(raw_address, raw_address_len, "%ld:%s", (long)workchain, hash_hex);

  // Clean up sensitive data
  memzero(hash, sizeof(hash));
  memzero(addr_data, sizeof(addr_data));

  return true;
}

/**
 * Format TON amount (nanoTON) for display
 * 1 TON = 1,000,000,000 nanoTON
 */
void ton_formatAmount(char* buf, size_t len, uint64_t amount) {
  bignum256 val;
  bn_read_uint64(amount, &val);
  if (!bn_format(&val, NULL, " TON", TON_DECIMALS, 0, false, buf, len)) {
    strlcpy(buf, "AMOUNT TOO LARGE TO DISPLAY", len);
  }
}

/**
 * Sign a TON transaction with Ed25519
 */
bool ton_signTx(const HDNode* node, const TonSignTx* msg, TonSignedTx* resp) {
  if (!node || !msg || !resp) {
    return false;
  }

  // Verify we have raw transaction data
  if (!msg->has_raw_tx || msg->raw_tx.size == 0) {
    return false;
  }

  // Ed25519 sign the transaction
  ed25519_signature signature;
  ed25519_sign(msg->raw_tx.bytes, msg->raw_tx.size, node->private_key,
               signature);

  // Copy signature to response (64 bytes)
  resp->has_signature = true;
  resp->signature.size = 64;
  memcpy(resp->signature.bytes, signature, 64);

  // Zero out the signature buffer for security
  memzero(signature, sizeof(signature));

  return true;
}

/* Ordinary level-zero cells only. The supported transfer has at most one
 * reference per cell and a bounded (120-byte) comment; no exotic cells,
 * plugins, arbitrary send modes, extra currencies or recipient StateInit are
 * inferred. */
typedef struct {
  uint8_t data[128];
  size_t bits;
} TonBits;

static void ton_bits(TonBits* cell, uint64_t value, unsigned bits) {
  for (unsigned i = bits; i > 0; i--) {
    if ((value >> (i - 1)) & 1)
      cell->data[cell->bits / 8] |= (uint8_t)(0x80 >> (cell->bits % 8));
    cell->bits++;
  }
}

/* Text comment: a zero 32-bit opcode, then the bytes. Nothing if empty. */
static void ton_comment(TonBits* cell, const char* memo, size_t len) {
  if (!len) return;
  cell->bits += 32;
  for (size_t i = 0; i < len; i++) ton_bits(cell, (uint8_t)memo[i], 8);
}

static void ton_cell_hash(const TonBits* cell, const uint8_t* ref,
                          uint16_t ref_depth, uint8_t out[32]) {
  uint8_t repr[164] = {0};
  const size_t bytes = (cell->bits + 7) / 8;
  repr[0] = ref ? 1 : 0;
  repr[1] = (uint8_t)(cell->bits / 8 + bytes);
  memcpy(repr + 2, cell->data, bytes);
  if (cell->bits % 8) repr[1 + bytes] |= (uint8_t)(0x80 >> (cell->bits % 8));
  size_t len = 2 + bytes;
  if (ref) {
    repr[len++] = (uint8_t)(ref_depth >> 8);
    repr[len++] = (uint8_t)ref_depth;
    memcpy(repr + len, ref, 32);
    len += 32;
  }
  sha256_Raw(repr, len, out);
}

static bool ton_decode_recipient(const char* address, uint8_t raw[36]) {
  if (strlen(address) != 48) return false;
  for (size_t i = 0; i < 12; i++) {
    uint32_t word = 0;
    for (size_t j = 0; j < 4; j++) {
      char c = address[i * 4 + j];
      if (c == '+') c = '-';
      if (c == '/') c = '_';
      const char* p = strchr(base64_url_alphabet, c);
      if (!p) return false;
      word = (word << 6) | (uint32_t)(p - base64_url_alphabet);
    }
    raw[i * 3] = (uint8_t)(word >> 16);
    raw[i * 3 + 1] = (uint8_t)(word >> 8);
    raw[i * 3 + 2] = (uint8_t)word;
  }
  /* Testnet-friendly addresses are not eligible for this mainnet adapter. */
  return (raw[0] == 0x11 || raw[0] == 0x51) &&
         (raw[1] == 0 || raw[1] == 0xff) &&
         ton_crc16(raw, 34) == ((uint16_t)raw[34] << 8 | raw[35]);
}

bool ton_verify_transfer(const TonSignTx* msg) {
  uint8_t address[36];
  if (!msg || !msg->has_raw_tx || msg->raw_tx.size != 32 ||
      !msg->has_to_address || !msg->has_amount || !msg->has_expire_at ||
      !msg->has_seqno || !ton_decode_recipient(msg->to_address, address))
    return false;
  int32_t workchain = address[1] == 0xff ? -1 : 0;
  if (msg->has_workchain && msg->workchain != workchain) return false;
  const size_t memo_len = msg->has_memo ? strlen(msg->memo) : 0;
  if (memo_len > 120) return false;
  /* The text review cannot safely render control bytes or invisible Unicode. */
  for (size_t i = 0; i < memo_len; i++)
    if ((uint8_t)msg->memo[i] < 0x20 || (uint8_t)msg->memo[i] > 0x7e)
      return false;

  TonBits internal = {{0}, 0};
  /* int_msg_info$0, ihr_disabled, bounce, bounced=0, src addr_none$00,
   * dest addr_std$10 without anycast; then workchain and account. */
  ton_bits(&internal, (2u | (!msg->has_bounce || msg->bounce)) << 6 | 4, 9);
  for (size_t i = 1; i < 34; i++) ton_bits(&internal, address[i], 8);
  unsigned amount_bytes = 0;
  for (uint64_t n = msg->amount; n; n >>= 8) amount_bytes++;
  ton_bits(&internal, amount_bytes, 4); /* grams: VarUInteger 16 */
  ton_bits(&internal, msg->amount, amount_bytes * 8);
  /* Zero bits: no other currencies (1), IHR and forward fees (4 + 4),
   * created_lt (64), created_at (32), no StateInit (1). */
  internal.bits += 106;
  const size_t body_bits = memo_len ? 32 + 8 * memo_len : 0;
  const bool body_ref = internal.bits + 1 + body_bits > 1023;
  ton_bits(&internal, body_ref, 1);
  uint8_t body_hash[32], internal_hash[32], hash[32];
  if (body_ref) {
    TonBits body = {{0}, 0};
    ton_comment(&body, msg->memo, memo_len);
    ton_cell_hash(&body, NULL, 0, body_hash);
  } else {
    ton_comment(&internal, msg->memo, memo_len);
  }
  ton_cell_hash(&internal, body_ref ? body_hash : NULL, 0, internal_hash);
  /* The signed WalletV4R2 cell: wallet_id, valid_until, seqno, op 0 and send
   * mode 3 (pay gas separately, ignore action errors). The sender's
   * StateInit (is_deploy) travels in the unsigned external message, so it is
   * not part of this hash. */
  TonBits wallet = {{0}, 0};
  ton_bits(&wallet, (uint64_t)V4R2_WALLET_ID << 32 | msg->expire_at, 64);
  ton_bits(&wallet, (uint64_t)msg->seqno << 16 | 3, 48);
  ton_cell_hash(&wallet, internal_hash, body_ref ? 1 : 0, hash);
  return memcmp(hash, msg->raw_tx.bytes, 32) == 0;
}

bool ton_contact_address(const char* address, char out[70]) {
  uint8_t raw[36];
  if (!address || !out || !ton_decode_recipient(address, raw)) return false;
  int len = snprintf(out, 70, "%d:", raw[1] == 0xff ? -1 : 0);
  for (size_t i = 0; i < 32; i++)
    snprintf(out + len + 2 * i, 3, "%02x", raw[i + 2]);
  return true;
}

/**
 * Sign an arbitrary message with raw Ed25519.
 *
 * NOTE: this is a bare Ed25519 signature over message bytes, with NO
 * domain separation. A signed "message" is indistinguishable from a
 * signed transaction over the wire — TON Connect's `ton_proof` envelope
 * (with its own prefix + workchain + address binding) is the proper
 * domain-separated path and should be added as a separate proto+handler
 * before this primitive is exposed without an AdvancedMode gate.
 *
 * Caller must have populated node->public_key via hdnode_fill_public_key.
 */
bool ton_message_sign(const HDNode* node, const TonSignMessage* msg,
                      TonMessageSignature* resp) {
  if (!node || !msg || !resp) {
    return false;
  }

  ed25519_signature signature;
  ed25519_sign(msg->message.bytes, msg->message.size, node->private_key,
               signature);

  resp->has_public_key = true;
  resp->public_key.size = 32;
  memcpy(resp->public_key.bytes, &node->public_key[1], 32);

  resp->has_signature = true;
  resp->signature.size = 64;
  memcpy(resp->signature.bytes, signature, 64);

  memzero(signature, sizeof(signature));
  return true;
}
