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

#include "keepkey/firmware/tron.h"

#include "keepkey/crypto/curves.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/bignum.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha3.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define TRON_ADDRESS_PREFIX 0x41  // Mainnet addresses start with 'T'

/* TRON is not in coins.def, so bip32_node_to_string() cannot name it. Label
 * the standard m/44'/195'/a'/0/0 path the way the coin table labels
 * Ethereum accounts. Any other shape, including a non-zero address index,
 * returns false so the caller shows the raw path: the address screen has a
 * single title row, so an "Address #i" second line would overlap the
 * address, and a non-standard derivation must keep showing its path. */
bool tron_pathLabel(char* out, size_t len, const uint32_t* address_n,
                    size_t address_n_count) {
  if (!out || len == 0 || !address_n || address_n_count != 5) return false;
  if (address_n[0] != (0x80000000 | 44) || address_n[1] != (0x80000000 | 195))
    return false;
  if ((address_n[2] & 0x80000000) == 0) return false;
  if (address_n[3] != 0 || address_n[4] != 0) return false;

  int n =
      snprintf(out, len, "TRON Account #%" PRIu32, address_n[2] & 0x7fffffff);
  if (n < 0 || (size_t)n >= len) {
    out[0] = '\0';
    return false;
  }
  return true;
}

/**
 * Generate TRON address from secp256k1 public key
 * TRON uses Keccak256(uncompressed_pubkey) and takes last 20 bytes,
 * then prepends 0x41 and Base58Check encodes it
 */
bool tron_getAddress(const uint8_t public_key[33], char* address,
                     size_t address_len) {
  if (address_len < TRON_ADDRESS_MAX_LEN) {
    return false;
  }

  uint8_t uncompressed_pubkey[65];
  uint8_t hash[32];
  uint8_t addr_bytes[21];

  // Uncompress the public key
  if (!ecdsa_uncompress_pubkey(&secp256k1, public_key, uncompressed_pubkey)) {
    return false;
  }

  // Keccak256 hash of uncompressed public key (skip first 0x04 byte)
  keccak_256(uncompressed_pubkey + 1, 64, hash);

  // Take last 20 bytes of hash and prepend TRON prefix byte
  addr_bytes[0] = TRON_ADDRESS_PREFIX;
  memcpy(addr_bytes + 1, hash + 12, 20);

  // Base58Check encode with double SHA256
  if (!base58_encode_check(addr_bytes, 21, HASHER_SHA2D, address,
                           address_len)) {
    return false;
  }

  // Clean up sensitive data
  memzero(uncompressed_pubkey, sizeof(uncompressed_pubkey));
  memzero(hash, sizeof(hash));

  return true;
}

/**
 * Format TRON amount (SUN) for display
 * 1 TRX = 1,000,000 SUN
 */
void tron_formatAmount(char* buf, size_t len, uint64_t amount) {
  bignum256 val;
  bn_read_uint64(amount, &val);
  if (!bn_format(&val, NULL, " TRX", TRON_DECIMALS, 0, false, buf, len)) {
    strlcpy(buf, "AMOUNT TOO LARGE TO DISPLAY", len);
  }
}

bool tron_addressFromBytes(const uint8_t addr[TRON_RAW_ADDRESS_SIZE], char* out,
                           size_t out_len) {
  return base58_encode_check(addr, TRON_RAW_ADDRESS_SIZE, HASHER_SHA2D, out,
                             out_len);
}

static const TronToken TRON_TOKENS[] = {
#define X(CONTRACT, SYMBOL, DECIMALS) {CONTRACT, SYMBOL, DECIMALS},
#include "keepkey/firmware/tron_tokens.def"
#undef X
};

const TronToken* tron_knownToken(
    const uint8_t contract[TRON_RAW_ADDRESS_SIZE]) {
  for (size_t i = 0; i < sizeof(TRON_TOKENS) / sizeof(TRON_TOKENS[0]); i++) {
    if (memcmp(TRON_TOKENS[i].contract, contract, TRON_RAW_ADDRESS_SIZE) == 0)
      return &TRON_TOKENS[i];
  }
  return NULL;
}

bool tron_formatTrc20Amount(const uint8_t amount_be[32], const TronToken* token,
                            char* buf, size_t len) {
  char suffix[12];
  if (token) snprintf(suffix, sizeof(suffix), " %s", token->symbol);
  bignum256 val;
  bn_read_be(amount_be, &val);
  return bn_format(&val, NULL, token ? suffix : NULL,
                   token ? token->decimals : 0, 0, false, buf, len);
}

/* raw_data parser: the device signs sha256(raw_data), so display comes from
 * these bytes. Fail-closed: anything not understood is TRON_TX_UNVERIFIED. */

/* TRON protocol.Transaction.raw field numbers */
#define TRON_RAW_REF_BLOCK_BYTES 1
#define TRON_RAW_REF_BLOCK_NUM 3
#define TRON_RAW_REF_BLOCK_HASH 4
#define TRON_RAW_EXPIRATION 8
#define TRON_RAW_DATA 10 /* memo */
#define TRON_RAW_CONTRACT 11
#define TRON_RAW_TIMESTAMP 14
#define TRON_RAW_FEE_LIMIT 18

/* protocol.Transaction.Contract */
#define TRON_CONTRACT_TYPE 1
#define TRON_CONTRACT_PARAMETER 2

/* google.protobuf.Any */
#define TRON_ANY_TYPE_URL 1
#define TRON_ANY_VALUE 2

/* protocol.Transaction.Contract.ContractType enum values */
#define TRON_CT_TRANSFER_CONTRACT 1
#define TRON_CT_VOTE_WITNESS_CONTRACT 4
#define TRON_CT_TRIGGER_SMART_CONTRACT 31
#define TRON_CT_FREEZE_BALANCE_V2_CONTRACT 54
#define TRON_CT_UNFREEZE_BALANCE_V2_CONTRACT 55

/* TRC-20 transfer(address,uint256) and approve(address,uint256) selectors */
static const uint8_t TRC20_TRANSFER_SELECTOR[4] = {0xa9, 0x05, 0x9c, 0xbb};
static const uint8_t TRC20_APPROVE_SELECTOR[4] = {0x09, 0x5e, 0xa7, 0xb3};

static bool pb_read_varint(const uint8_t* buf, size_t len, size_t* pos,
                           uint64_t* out) {
  uint64_t val = 0;
  for (unsigned shift = 0; shift < 64; shift += 7) {
    if (*pos >= len) return false;
    uint8_t b = buf[(*pos)++];
    uint8_t payload = b & 0x7f;
    if (shift == 63 && payload > 1) {
      /* 10th byte may only set bit 63; reject rather than truncate. */
      return false;
    }
    val |= (uint64_t)payload << shift;
    if (!(b & 0x80)) {
      *out = val;
      return true;
    }
  }
  return false; /* varint too long / overflows 64 bits */
}

static bool pb_read_key(const uint8_t* buf, size_t len, size_t* pos,
                        uint32_t* field, uint8_t* wire) {
  uint64_t key;
  if (!pb_read_varint(buf, len, pos, &key)) return false;
  *wire = (uint8_t)(key & 0x7);
  if ((key >> 3) > UINT32_MAX) return false;
  *field = (uint32_t)(key >> 3);
  return *field != 0;
}

static bool pb_read_bytes(const uint8_t* buf, size_t len, size_t* pos,
                          const uint8_t** out, size_t* out_len) {
  uint64_t blen;
  if (!pb_read_varint(buf, len, pos, &blen)) return false;
  if (blen > len - *pos) return false;
  *out = buf + *pos;
  *out_len = (size_t)blen;
  *pos += (size_t)blen;
  return true;
}

static bool pb_skip(const uint8_t* buf, size_t len, size_t* pos, uint8_t wire) {
  uint64_t dummy;
  const uint8_t* bp;
  size_t bl;
  switch (wire) {
    case 0: /* varint */
      return pb_read_varint(buf, len, pos, &dummy);
    case 1: /* fixed64 */
      if (len - *pos < 8) return false;
      *pos += 8;
      return true;
    case 2: /* length-delimited */
      return pb_read_bytes(buf, len, pos, &bp, &bl);
    case 5: /* fixed32 */
      if (len - *pos < 4) return false;
      *pos += 4;
      return true;
    default:
      return false;
  }
}

static bool tron_isRawAddress(const uint8_t* p, size_t len) {
  return len == TRON_RAW_ADDRESS_SIZE && p[0] == TRON_ADDRESS_PREFIX;
}

/* One raw 0x41-prefixed address field; a repeat or a bad address refuses. */
static bool tron_readAddress(const uint8_t* buf, size_t len, size_t* pos,
                             uint8_t out[TRON_RAW_ADDRESS_SIZE], bool* seen) {
  const uint8_t* bp;
  size_t bl;
  if (*seen || !pb_read_bytes(buf, len, pos, &bp, &bl) ||
      bl != TRON_RAW_ADDRESS_SIZE || bp[0] != TRON_ADDRESS_PREFIX) {
    return false;
  }
  memcpy(out, bp, TRON_RAW_ADDRESS_SIZE);
  *seen = true;
  return true;
}

/* Parse protocol.TransferContract { owner_address=1, to_address=2, amount=3 }
 */
static bool tron_parseTransferContract(const uint8_t* buf, size_t len,
                                       TronParsedTx* out) {
  size_t pos = 0;
  bool has_owner = false, has_to = false, has_amount = false;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return false;
    uint64_t v;
    if (field == 1 && wire == 2) {
      if (!tron_readAddress(buf, len, &pos, out->owner, &has_owner))
        return false;
    } else if (field == 2 && wire == 2) {
      if (!tron_readAddress(buf, len, &pos, out->to, &has_to)) return false;
    } else if (field == 3 && wire == 0) {
      if (!pb_read_varint(buf, len, &pos, &v) || has_amount) return false;
      if (v > INT64_MAX) return false;
      out->amount = v;
      has_amount = true;
    } else {
      /* Unknown field in a value-moving payload: refuse to summarize. */
      return false;
    }
  }
  return has_owner && has_to && has_amount;
}

/* Parse protocol.FreezeBalanceV2Contract / UnfreezeBalanceV2Contract
 * { owner_address=1, frozen_balance|unfreeze_balance=2, resource=3 }.
 * proto3 omits resource when it is BANDWIDTH (0). */
static bool tron_parseStakeContract(const uint8_t* buf, size_t len,
                                    TronParsedTx* out) {
  size_t pos = 0;
  bool has_owner = false, has_amount = false, has_resource = false;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return false;
    uint64_t v;
    if (field == 1 && wire == 2) {
      if (!tron_readAddress(buf, len, &pos, out->owner, &has_owner))
        return false;
    } else if (field == 2 && wire == 0) {
      if (!pb_read_varint(buf, len, &pos, &v) || has_amount) return false;
      if (v == 0 || v > INT64_MAX) return false;
      out->amount = v;
      has_amount = true;
    } else if (field == 3 && wire == 0) {
      if (!pb_read_varint(buf, len, &pos, &v) || has_resource) return false;
      if (v > TRON_RESOURCE_TRON_POWER) return false;
      out->resource = (uint8_t)v;
      has_resource = true;
    } else {
      return false;
    }
  }
  return has_owner && has_amount;
}

/* Parse VoteWitnessContract.Vote { vote_address=1, vote_count=2 }. */
static bool tron_parseVote(const uint8_t* buf, size_t len,
                           uint8_t address[TRON_RAW_ADDRESS_SIZE],
                           uint64_t* count) {
  size_t pos = 0;
  bool has_address = false, has_count = false;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return false;
    const uint8_t* bp;
    size_t bl;
    if (field == 1 && wire == 2) {
      if (!pb_read_bytes(buf, len, &pos, &bp, &bl)) return false;
      if (!tron_isRawAddress(bp, bl) || has_address) return false;
      memcpy(address, bp, TRON_RAW_ADDRESS_SIZE);
      has_address = true;
    } else if (field == 2 && wire == 0) {
      if (!pb_read_varint(buf, len, &pos, count) || has_count) return false;
      if (*count == 0 || *count > INT64_MAX) return false;
      has_count = true;
    } else {
      return false;
    }
  }
  return has_address && has_count;
}

/* Walk VoteWitnessContract { owner_address=1, votes=2 (repeated) }. With
 * want < TRON_MAX_VOTES, stop at vote `want` and return it; otherwise
 * check every field and record the owner and the vote count. The unused
 * `support` field (3) is refused like any other. */
static bool tron_walkVotes(const uint8_t* buf, size_t len, uint8_t want,
                           TronParsedTx* out,
                           uint8_t address[TRON_RAW_ADDRESS_SIZE],
                           uint64_t* count) {
  size_t pos = 0;
  uint8_t votes = 0;
  bool has_owner = false;
  uint8_t vote_address[TRON_RAW_ADDRESS_SIZE];
  uint64_t vote_count;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return false;
    const uint8_t* bp;
    size_t bl;
    if (wire != 2 || !pb_read_bytes(buf, len, &pos, &bp, &bl)) return false;
    if (field == 1) {
      if (!tron_isRawAddress(bp, bl) || has_owner) return false;
      if (out) memcpy(out->owner, bp, TRON_RAW_ADDRESS_SIZE);
      has_owner = true;
    } else if (field == 2) {
      if (votes == TRON_MAX_VOTES ||
          !tron_parseVote(bp, bl, vote_address, &vote_count))
        return false;
      if (votes++ == want) {
        memcpy(address, vote_address, TRON_RAW_ADDRESS_SIZE);
        *count = vote_count;
        return true;
      }
    } else {
      return false;
    }
  }
  if (!out || !has_owner || votes == 0) return false;
  out->votes = buf;
  out->votes_len = (uint16_t)len;
  out->vote_count = votes;
  return true;
}

bool tron_voteAt(const TronParsedTx* tx, uint8_t index,
                 uint8_t address[TRON_RAW_ADDRESS_SIZE], uint64_t* count) {
  return tx->type == TRON_TX_VOTE_WITNESS && index < tx->vote_count &&
         tron_walkVotes(tx->votes, tx->votes_len, index, NULL, address, count);
}

/* Parse protocol.TriggerSmartContract:
 *   owner_address=1, contract_address=2, call_value=3, data=4,
 *   call_token_value=5, token_id=6
 * Only a plain TRC-20 transfer(address,uint256) or approve(address,uint256)
 * with zero call_value and no TRC-10 tokens attached is considered
 * verified. */
static TronTxType tron_parseTriggerSmartContract(const uint8_t* buf, size_t len,
                                                 TronParsedTx* out) {
  size_t pos = 0;
  bool has_owner = false, has_contract = false, has_data = false;
  const uint8_t* data = NULL;
  size_t data_len = 0;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return TRON_TX_UNVERIFIED;
    const uint8_t* bp;
    size_t bl;
    uint64_t v;
    if (field == 1 && wire == 2) {
      if (!pb_read_bytes(buf, len, &pos, &bp, &bl)) return TRON_TX_UNVERIFIED;
      if (!tron_isRawAddress(bp, bl) || has_owner) return TRON_TX_UNVERIFIED;
      memcpy(out->owner, bp, TRON_RAW_ADDRESS_SIZE);
      has_owner = true;
    } else if (field == 2 && wire == 2) {
      if (!pb_read_bytes(buf, len, &pos, &bp, &bl)) return TRON_TX_UNVERIFIED;
      if (!tron_isRawAddress(bp, bl) || has_contract) return TRON_TX_UNVERIFIED;
      memcpy(out->contract, bp, TRON_RAW_ADDRESS_SIZE);
      has_contract = true;
    } else if (field == 3 && wire == 0) {
      /* call_value: transfer() is non-payable; attached TRX is refused. */
      if (!pb_read_varint(buf, len, &pos, &v)) return TRON_TX_UNVERIFIED;
      if (v != 0) return TRON_TX_UNVERIFIED;
    } else if (field == 4 && wire == 2) {
      if (!pb_read_bytes(buf, len, &pos, &data, &data_len) || has_data)
        return TRON_TX_UNVERIFIED;
      has_data = true;
    } else {
      /* token_id / call_token_value / anything else: refuse. */
      return TRON_TX_UNVERIFIED;
    }
  }
  if (!has_owner || !has_contract || !has_data) return TRON_TX_UNVERIFIED;

  /* data must be exactly selector + address word + amount word */
  if (data_len != 4 + 32 + 32) return TRON_TX_UNVERIFIED;
  TronTxType type;
  if (memcmp(data, TRC20_TRANSFER_SELECTOR, 4) == 0) {
    type = TRON_TX_TRC20_TRANSFER;
  } else if (memcmp(data, TRC20_APPROVE_SELECTOR, 4) == 0) {
    type = TRON_TX_TRC20_APPROVE;
  } else {
    return TRON_TX_UNVERIFIED;
  }

  /* TVM reads the low 160 bits; tooling may put 0x41 at byte 11. */
  const uint8_t* word = data + 4;
  for (int i = 0; i < 11; i++) {
    if (word[i] != 0) return TRON_TX_UNVERIFIED;
  }
  if (word[11] != 0 && word[11] != TRON_ADDRESS_PREFIX)
    return TRON_TX_UNVERIFIED;

  out->to[0] = TRON_ADDRESS_PREFIX;
  memcpy(out->to + 1, word + 12, 20);
  memcpy(out->trc20_amount, data + 4 + 32, 32);
  return type;
}

/* Parse Contract { type=1, parameter=2 (Any) }; enum type and the Any
 * type_url must agree, otherwise refuse. */
static TronTxType tron_parseContract(const uint8_t* buf, size_t len,
                                     TronParsedTx* out) {
  size_t pos = 0;
  uint64_t ctype = 0;
  bool has_type = false;
  const uint8_t* value = NULL;
  size_t value_len = 0;
  const uint8_t* type_url = NULL;
  size_t type_url_len = 0;

  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return TRON_TX_UNVERIFIED;
    if (field == TRON_CONTRACT_TYPE && wire == 0) {
      if (!pb_read_varint(buf, len, &pos, &ctype) || has_type)
        return TRON_TX_UNVERIFIED;
      has_type = true;
    } else if (field == TRON_CONTRACT_PARAMETER && wire == 2) {
      const uint8_t* any;
      size_t any_len;
      if (!pb_read_bytes(buf, len, &pos, &any, &any_len) || value)
        return TRON_TX_UNVERIFIED;
      size_t apos = 0;
      while (apos < any_len) {
        uint32_t afield;
        uint8_t awire;
        if (!pb_read_key(any, any_len, &apos, &afield, &awire))
          return TRON_TX_UNVERIFIED;
        if (afield == TRON_ANY_TYPE_URL && awire == 2) {
          if (type_url ||
              !pb_read_bytes(any, any_len, &apos, &type_url, &type_url_len))
            return TRON_TX_UNVERIFIED;
        } else if (afield == TRON_ANY_VALUE && awire == 2) {
          if (value || !pb_read_bytes(any, any_len, &apos, &value, &value_len))
            return TRON_TX_UNVERIFIED;
        } else {
          return TRON_TX_UNVERIFIED;
        }
      }
      if (!value) return TRON_TX_UNVERIFIED;
    } else {
      /* Permission_id (multisig), provider, ContractName, unknown: refuse. */
      return TRON_TX_UNVERIFIED;
    }
  }
  if (!has_type || !value || !type_url) return TRON_TX_UNVERIFIED;

  /* type_url ends with "/protocol.<Name>"; require agreement with enum */
  const char* expect_suffix;
  switch (ctype) {
    case TRON_CT_TRANSFER_CONTRACT:
      expect_suffix = "/protocol.TransferContract";
      break;
    case TRON_CT_VOTE_WITNESS_CONTRACT:
      expect_suffix = "/protocol.VoteWitnessContract";
      break;
    case TRON_CT_TRIGGER_SMART_CONTRACT:
      expect_suffix = "/protocol.TriggerSmartContract";
      break;
    case TRON_CT_FREEZE_BALANCE_V2_CONTRACT:
      expect_suffix = "/protocol.FreezeBalanceV2Contract";
      break;
    case TRON_CT_UNFREEZE_BALANCE_V2_CONTRACT:
      expect_suffix = "/protocol.UnfreezeBalanceV2Contract";
      break;
    default:
      return TRON_TX_UNVERIFIED;
  }
  size_t suffix_len = strlen(expect_suffix);
  if (type_url_len < suffix_len || memcmp(type_url + type_url_len - suffix_len,
                                          expect_suffix, suffix_len) != 0) {
    return TRON_TX_UNVERIFIED;
  }

  switch (ctype) {
    case TRON_CT_TRANSFER_CONTRACT:
      return tron_parseTransferContract(value, value_len, out)
                 ? TRON_TX_TRANSFER
                 : TRON_TX_UNVERIFIED;
    case TRON_CT_VOTE_WITNESS_CONTRACT:
      return tron_walkVotes(value, value_len, TRON_MAX_VOTES, out, NULL, NULL)
                 ? TRON_TX_VOTE_WITNESS
                 : TRON_TX_UNVERIFIED;
    case TRON_CT_FREEZE_BALANCE_V2_CONTRACT:
      return tron_parseStakeContract(value, value_len, out)
                 ? TRON_TX_FREEZE_V2
                 : TRON_TX_UNVERIFIED;
    case TRON_CT_UNFREEZE_BALANCE_V2_CONTRACT:
      return tron_parseStakeContract(value, value_len, out)
                 ? TRON_TX_UNFREEZE_V2
                 : TRON_TX_UNVERIFIED;
    default:
      return tron_parseTriggerSmartContract(value, value_len, out);
  }
}

TronTxType tron_parseRawTx(const uint8_t* raw, size_t len, TronParsedTx* out) {
  memset(out, 0, sizeof(*out));
  if (!raw || len == 0) return TRON_TX_UNVERIFIED;

  size_t pos = 0;
  const uint8_t* contract = NULL;
  size_t contract_len = 0;

  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(raw, len, &pos, &field, &wire)) goto unverified;
    switch (field) {
      case TRON_RAW_REF_BLOCK_BYTES:
      case TRON_RAW_REF_BLOCK_HASH:
        if (wire != 2 || !pb_skip(raw, len, &pos, wire)) goto unverified;
        break;
      case TRON_RAW_REF_BLOCK_NUM:
      case TRON_RAW_EXPIRATION:
      case TRON_RAW_TIMESTAMP:
        if (wire != 0 || !pb_skip(raw, len, &pos, wire)) goto unverified;
        break;
      case TRON_RAW_DATA: {
        const uint8_t* bp;
        size_t bl;
        if (wire != 2 || out->memo ||
            !pb_read_bytes(raw, len, &pos, &bp, &bl) || bl > UINT16_MAX)
          goto unverified;
        out->memo = bp;
        out->memo_len = (uint16_t)bl;
        break;
      }
      case TRON_RAW_CONTRACT:
        /* exactly one contract may be displayed truthfully */
        if (wire != 2 || contract ||
            !pb_read_bytes(raw, len, &pos, &contract, &contract_len))
          goto unverified;
        break;
      case TRON_RAW_FEE_LIMIT: {
        uint64_t v;
        if (wire != 0 || out->has_fee_limit ||
            !pb_read_varint(raw, len, &pos, &v) || v > INT64_MAX)
          goto unverified;
        out->fee_limit = v;
        out->has_fee_limit = true;
        break;
      }
      default:
        /* auths, scripts, future fields: can change meaning — refuse. */
        goto unverified;
    }
  }

  if (!contract) goto unverified;
  out->type = tron_parseContract(contract, contract_len, out);
  if (out->type == TRON_TX_UNVERIFIED) goto unverified;
  return out->type;

unverified:
  /* Preserve nothing from a failed parse except the classification. */
  memset(out, 0, sizeof(*out));
  out->type = TRON_TX_UNVERIFIED;
  return TRON_TX_UNVERIFIED;
}

/* 1: `want` occurs once, with wire type `want_wire`, its value at *at.
 * 0: absent. -1: the message does not parse, or the field is repeated or has
 * another wire type (protobuf would take the last copy, or ignore it). */
static int pb_find(const uint8_t* buf, size_t len, uint32_t want,
                   uint8_t want_wire, size_t* at) {
  size_t pos = 0;
  int found = 0;
  while (pos < len) {
    uint32_t field;
    uint8_t wire;
    if (!pb_read_key(buf, len, &pos, &field, &wire)) return -1;
    if (field == want) {
      if (found || wire != want_wire) return -1;
      found = 1;
      *at = pos;
    }
    if (!pb_skip(buf, len, &pos, wire)) return -1;
  }
  return found;
}

#define TRON_CONTRACT_PERMISSION_ID 5
/* Contract types by the field of their owner_address (java-tron protos):
 * field 2 for TransferAssetContract (2), AccountUpdateContract (10) and
 * SetAccountIdContract (19); field 1 for every other type that has one.
 * CustomContract (20) and GetContract (32) have no message and
 * ShieldedTransferContract (51) no owner_address; they and unknown types are
 * refused rather than guessed. */
#define TRON_OWNER_FIELD2_TYPES 0x80404ULL
#define TRON_OWNER_FIELD1_TYPES 0xff37e02c007fb7bULL

bool tron_parseEnvelope(const uint8_t* raw, size_t len, uint64_t* expiration,
                        uint8_t owner[TRON_RAW_ADDRESS_SIZE],
                        uint64_t* permission_id) {
  size_t at = 0, cl, al, vl, ol;
  const uint8_t *c, *any, *v, *o;
  uint64_t type;
  if (pb_find(raw, len, TRON_RAW_EXPIRATION, 0, &at) != 1 ||
      !pb_read_varint(raw, len, &at, expiration) || *expiration > INT64_MAX ||
      pb_find(raw, len, TRON_RAW_CONTRACT, 2, &at) != 1 ||
      !pb_read_bytes(raw, len, &at, &c, &cl) ||
      pb_find(c, cl, TRON_CONTRACT_PARAMETER, 2, &at) != 1 ||
      !pb_read_bytes(c, cl, &at, &any, &al) ||
      pb_find(any, al, TRON_ANY_VALUE, 2, &at) != 1 ||
      !pb_read_bytes(any, al, &at, &v, &vl)) {
    return false;
  }
  const int found = pb_find(c, cl, TRON_CONTRACT_TYPE, 0, &at);
  if (!found) {
    static const char name[] = "/protocol.AccountCreateContract";
    if (pb_find(any, al, TRON_ANY_TYPE_URL, 2, &at) != 1 ||
        !pb_read_bytes(any, al, &at, &o, &ol) || ol < strlen(name) ||
        memcmp(o + ol - strlen(name), name, strlen(name)))
      return false;
    type = 0;
  } else if (found < 0 || !pb_read_varint(c, cl, &at, &type))
    return false;
  const uint64_t bit = type < 64 ? 1ULL << type : 0;
  const uint32_t owner_field = (bit & TRON_OWNER_FIELD2_TYPES)   ? 2
                               : (bit & TRON_OWNER_FIELD1_TYPES) ? 1
                                                                 : 0;
  if (!owner_field || pb_find(v, vl, owner_field, 2, &at) != 1 ||
      !pb_read_bytes(v, vl, &at, &o, &ol) || !tron_isRawAddress(o, ol)) {
    return false;
  }
  memcpy(owner, o, TRON_RAW_ADDRESS_SIZE);
  *permission_id = 0;
  switch (pb_find(c, cl, TRON_CONTRACT_PERMISSION_ID, 0, &at)) {
    case 0:
      return true;
    case 1:
      return pb_read_varint(c, cl, &at, permission_id);
    default:
      return false;
  }
}

/* An absent varint is 0; a repeated or malformed one fails. */
static bool pb_optional_varint(const uint8_t* buf, size_t len, uint32_t want,
                               uint64_t* out) {
  size_t at = 0;
  *out = 0;
  const int found = pb_find(buf, len, want, 0, &at);
  return found == 0 || (found == 1 && pb_read_varint(buf, len, &at, out) &&
                        *out <= INT64_MAX);
}

bool tron_parseUnverifiedCall(const uint8_t* raw, size_t len,
                              TronUnverifiedCall* out) {
  size_t at = 0, cl, al, vl, bl;
  const uint8_t *c, *any, *v, *b;
  uint64_t type;
  memset(out, 0, sizeof(*out));
  if (pb_find(raw, len, TRON_RAW_CONTRACT, 2, &at) != 1 ||
      !pb_read_bytes(raw, len, &at, &c, &cl) ||
      pb_find(c, cl, TRON_CONTRACT_TYPE, 0, &at) != 1 ||
      !pb_read_varint(c, cl, &at, &type) ||
      type != TRON_CT_TRIGGER_SMART_CONTRACT ||
      pb_find(c, cl, TRON_CONTRACT_PARAMETER, 2, &at) != 1 ||
      !pb_read_bytes(c, cl, &at, &any, &al) ||
      pb_find(any, al, TRON_ANY_VALUE, 2, &at) != 1 ||
      !pb_read_bytes(any, al, &at, &v, &vl) || pb_find(v, vl, 2, 2, &at) != 1 ||
      !pb_read_bytes(v, vl, &at, &b, &bl) || !tron_isRawAddress(b, bl)) {
    return false;
  }
  memcpy(out->contract, b, TRON_RAW_ADDRESS_SIZE);
  const int data = pb_find(v, vl, 4, 2, &at);
  if (data < 0 ||
      (data == 1 && !pb_read_bytes(v, vl, &at, &out->data, &out->data_len))) {
    return false;
  }
  return pb_optional_varint(v, vl, 3, &out->call_value) &&
         pb_optional_varint(v, vl, 5, &out->token_value) &&
         pb_optional_varint(v, vl, 6, &out->token_id) &&
         pb_optional_varint(raw, len, TRON_RAW_FEE_LIMIT, &out->fee_limit);
}

/**
 * Sign a TRON transaction with secp256k1
 */
bool tron_signTx(const HDNode* node, const TronSignTx* msg,
                 TronSignedTx* resp) {
  if (!node || !msg || !resp) {
    return false;
  }

  // Verify we have raw transaction data
  if (!msg->has_raw_data || msg->raw_data.size == 0) {
    return false;
  }

  // Get the curve for secp256k1
  const curve_info* curve = get_curve_by_name(SECP256K1_NAME);
  if (!curve) {
    return false;
  }

  // Hash the transaction with SHA256
  uint8_t hash[32];
  sha256_Raw(msg->raw_data.bytes, msg->raw_data.size, hash);

  // Sign with secp256k1 (recoverable signature: 65 bytes including recovery
  // ID)
  uint8_t sig[65];
  uint8_t pby;

  if (ecdsa_sign_digest(&secp256k1, node->private_key, hash, sig, &pby, NULL) !=
      0) {
    memzero(hash, sizeof(hash));
    return false;
  }

  // Convert to recoverable signature format (r + s + recovery_id)
  // The recovery ID allows recovering the public key from the signature
  sig[64] = pby;

  // Copy signature to response (65 bytes)
  resp->has_signature = true;
  resp->signature.size = 65;
  memcpy(resp->signature.bytes, sig, 65);

  // Clean up sensitive data
  memzero(hash, sizeof(hash));
  memzero(sig, sizeof(sig));

  return true;
}

static int tron_is_canonic(uint8_t v, uint8_t signature[64]) {
  // Match ethereum_is_canonic: accept only recovery IDs 0 and 1 (reject
  // 2 and 3). Mirrors verifier expectations across the TRON/EVM ecosystem.
  // Returning non-zero means "canonical, accept"; ecdsa_sign_digest retries
  // when this returns 0, so a permanent 0 here causes signing to fail.
  (void)signature;
  return (v & 2) == 0;
}

/**
 * Compute the TIP-191 personal_sign hash:
 *   keccak256("\x19TRON Signed Message:\n" || ASCII(len) || message)
 *
 * Mirrors ethereum_message_hash() — only the prefix differs.
 */
static void tron_message_hash(const uint8_t* message, size_t message_len,
                              uint8_t hash[32]) {
  struct SHA3_CTX ctx;
  uint8_t c;

  sha3_256_Init(&ctx);
  sha3_Update(&ctx, (const uint8_t*)"\x19" "TRON Signed Message:\n", 22);
  if (message_len >= 1000000000) {
    c = '0' + message_len / 1000000000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 100000000) {
    c = '0' + message_len / 100000000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 10000000) {
    c = '0' + message_len / 10000000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 1000000) {
    c = '0' + message_len / 1000000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 100000) {
    c = '0' + message_len / 100000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 10000) {
    c = '0' + message_len / 10000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 1000) {
    c = '0' + message_len / 1000 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 100) {
    c = '0' + message_len / 100 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  if (message_len >= 10) {
    c = '0' + message_len / 10 % 10;
    sha3_Update(&ctx, &c, 1);
  }
  c = '0' + message_len % 10;
  sha3_Update(&ctx, &c, 1);
  sha3_Update(&ctx, message, message_len);
  keccak_Final(&ctx, hash);
}

/**
 * Sign an arbitrary message under TIP-191 personal_sign.
 * Output signature is 65 bytes (r || s || v) where v = 27 + recovery_id.
 */
bool tron_message_sign(const HDNode* node, const TronSignMessage* msg,
                       TronMessageSignature* resp) {
  if (!node || !msg || !resp) {
    return false;
  }

  // Caller must have populated node->public_key (hdnode_fill_public_key).
  char address[TRON_ADDRESS_MAX_LEN];
  if (!tron_getAddress(node->public_key, address, sizeof(address))) {
    return false;
  }

  uint8_t hash[32];
  tron_message_hash(msg->message.bytes, msg->message.size, hash);

  uint8_t v;
  if (ecdsa_sign_digest(&secp256k1, node->private_key, hash,
                        resp->signature.bytes, &v, tron_is_canonic) != 0) {
    memzero(hash, sizeof(hash));
    return false;
  }

  resp->signature.bytes[64] = 27 + v;
  resp->signature.size = 65;
  resp->has_signature = true;

  strlcpy(resp->address, address, sizeof(resp->address));
  resp->has_address = true;

  memzero(hash, sizeof(hash));
  return true;
}

/**
 * Verify a TIP-191 signature against the claimed Base58Check TRON address.
 * Returns 0 on success, non-zero on malformed input or signature mismatch.
 */
int tron_message_verify(const TronVerifyMessage* msg) {
  if (!msg || msg->signature.size != 65) {
    return 1;
  }

  uint8_t pubkey[65];
  uint8_t hash[32];

  tron_message_hash(msg->message.bytes, msg->message.size, hash);

  uint8_t v = msg->signature.bytes[64];
  if (v >= 27) {
    v -= 27;
  }
  if (v >= 2 || ecdsa_recover_pub_from_sig(
                    &secp256k1, pubkey, msg->signature.bytes, hash, v) != 0) {
    memzero(hash, sizeof(hash));
    return 2;
  }

  uint8_t addr_hash[32];
  keccak_256(pubkey + 1, 64, addr_hash);

  uint8_t addr_bytes[21];
  addr_bytes[0] = TRON_ADDRESS_PREFIX;
  memcpy(addr_bytes + 1, addr_hash + 12, 20);

  char recovered_addr[TRON_ADDRESS_MAX_LEN];
  if (!base58_encode_check(addr_bytes, 21, HASHER_SHA2D, recovered_addr,
                           sizeof(recovered_addr))) {
    memzero(hash, sizeof(hash));
    memzero(addr_hash, sizeof(addr_hash));
    return 2;
  }

  int rv = (strcmp(recovered_addr, msg->address) != 0) ? 2 : 0;

  memzero(hash, sizeof(hash));
  memzero(addr_hash, sizeof(addr_hash));
  return rv;
}

/**
 * Compute the TIP-712 typed-data digest:
 *   keccak256("\x19\x01" || domain_separator_hash || message_hash)
 *
 * If the typed-data primaryType is the EIP712Domain itself, message_hash
 * is empty/absent and the digest folds in only the domain separator.
 *
 * Mirrors ethereum_typed_hash() — TIP-712 uses the same '\x19\x01' prefix
 * as EIP-712.
 */
static void tron_typed_hash(const uint8_t domain_separator_hash[32],
                            const uint8_t message_hash[32],
                            bool has_message_hash, uint8_t hash[32]) {
  struct SHA3_CTX ctx = {0};
  sha3_256_Init(&ctx);
  sha3_Update(&ctx, (const uint8_t*)"\x19\x01", 2);
  sha3_Update(&ctx, domain_separator_hash, 32);
  if (has_message_hash) {
    sha3_Update(&ctx, message_hash, 32);
  }
  keccak_Final(&ctx, hash);
}

bool tron_typed_hash_policy_allows(bool advanced_mode) { return advanced_mode; }

/**
 * Sign a TIP-712 typed-data digest. Host pre-computes the domain
 * separator hash and message hash per the TIP-712 spec; the device just
 * signs the assembled digest with secp256k1 + recovery id.
 *
 * Reuses tron_is_canonic from the TIP-191 path — both impose the same
 * v-in-{0,1} canonicality required by EVM-style verifiers.
 *
 * Caller must have populated node->public_key (hdnode_fill_public_key).
 */
bool tron_typed_hash_sign(const HDNode* node, const TronSignTypedHash* msg,
                          TronTypedDataSignature* resp) {
  if (!node || !msg || !resp) {
    return false;
  }
  if (msg->domain_separator_hash.size != 32 ||
      (msg->has_message_hash && msg->message_hash.size != 32)) {
    return false;
  }

  char address[TRON_ADDRESS_MAX_LEN];
  if (!tron_getAddress(node->public_key, address, sizeof(address))) {
    return false;
  }

  uint8_t hash[32] = {0};
  tron_typed_hash(msg->domain_separator_hash.bytes, msg->message_hash.bytes,
                  msg->has_message_hash, hash);

  uint8_t v = 0;
  if (ecdsa_sign_digest(&secp256k1, node->private_key, hash,
                        resp->signature.bytes, &v, tron_is_canonic) != 0) {
    memzero(hash, sizeof(hash));
    return false;
  }

  resp->signature.bytes[64] = 27 + v;
  resp->signature.size = 65;
  strlcpy(resp->address, address, sizeof(resp->address));

  memzero(hash, sizeof(hash));
  return true;
}
