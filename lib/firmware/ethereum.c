/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2022 markrypto <cryptoakorn@gmail.com>
 * Copyright (C) 2016 Alex Beregszaszi <alex@rtfs.hu>
 * Copyright (C) 2016 Pavol Rusnak <stick@satoshilabs.com>
 * Copyright (C) 2016 Jochen Hoenicke <hoenicke@gmail.com>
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

#include "keepkey/firmware/ethereum.h"

#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/util.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/crypto.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/home_sm.h"
#include "keepkey/firmware/eip712.h"
#include "keepkey/firmware/eip712_stream.h"
#include "keepkey/firmware/safe_review.h"
#include "keepkey/firmware/ethereum_contracts.h"
#include "keepkey/firmware/erc7730_workflow.h"
#include "keepkey/firmware/ethereum_contracts/makerdao.h"
#include "keepkey/firmware/ethereum_contracts/thortx.h"
#include "keepkey/firmware/signed_metadata.h"
#include "keepkey/firmware/contact_book.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/firmware/thorchain.h"
#include "keepkey/firmware/tiny-json.h"
#include "keepkey/firmware/transaction.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha3.h"

#include <stdio.h>

#define _(X) (X)

bool ethereum_typed_hash_policy_allows(bool advanced_mode) {
  return advanced_mode;
}

/* The device-driven stream validates, renders and hashes each leaf from the
 * same byte buffer. It is not blind signing and therefore does not inherit the
 * AdvancedMode requirement of the precomputed-hash endpoint. */
bool ethereum_streamed_eip712_enabled(void) { return true; }

/* Exact match, never a prefix. The legacy test was
 *   strncmp(primeType, "EIP712Domain", strlen(primeType))
 * whose length came from the HOST-supplied string, so every prefix -- "" and
 * "EIP" included -- compared equal and took the domain-only branch, emitting a
 * signature with no message hash for typed data the user was shown. */
bool ethereum_eip712_is_domain_primary_type(const char* primary_type) {
  return primary_type && strcmp(primary_type, "EIP712Domain") == 0;
}

/* The EIP-155 legacy recovery id is v + 2 * chain_id + 35, computed below in
 * a uint32_t, where v is 0 or 1. The bound is the largest chain id whose
 * WORST case still fits:
 *
 *     2 * 2147483629 + 35 + 1 == 4294967294   <= UINT32_MAX, fits
 *     2 * 2147483630 + 35 + 1 == 4294967296   wraps to 0
 *
 * The old bound of 2147483630 sat exactly on that wrap: with v == 0 it lands
 * on UINT32_MAX, and with v == 1 it reports a recovery id of 0 for a signature
 * the device really made. A verifier recovers the wrong address from that, so
 * the signature is silently unverifiable rather than refused. */
_Static_assert(ETHEREUM_MAX_CHAIN_ID == (UINT32_MAX - 36u) / 2u,
               "EIP-155 chain ID bound must match the recovery ID width");

#define ETHEREUM_TX_TYPE_LEGACY 0UL
#define ETHEREUM_TX_TYPE_EIP_2930 1UL
#define ETHEREUM_TX_TYPE_EIP_1559 2UL

#if ETHEREUM_CONFIRM_BODY_SIZE != BODY_CHAR_MAX
#error "Ethereum confirmation capacity must match the confirmation renderer"
#endif

static bool ethereum_signing = false;
static uint32_t data_total, data_left;
/* Arbitrary calldata can arrive over several EthereumTxAck messages.  Keep a
 * second Keccak state for the user-visible commitment: the transaction hash
 * state also includes RLP fields and therefore cannot identify calldata by
 * itself. */
static bool data_hash_pending = false;
static bool native_safe_call;
static struct SHA3_CTX data_keccak_ctx;
/* A certified Uniswap call past the first chunk, or a Safe `operation` word
 * read as it streams, is reviewed at the calldata's last byte. The fee screen
 * is the final confirm, so it waits here until then. */
static bool fee_confirm_deferred = false;
/* AdvancedMode, a Safe exec whose `operation` word was not wholly in the
 * first chunk: read as the rest streams in, warned of before signing. */
static bool safe_op_pending = false, safe_op_nonzero = false;
static char deferred_fee_title[24];
static char deferred_fee_body[ETHEREUM_CONFIRM_BODY_SIZE];
static EthereumTxRequest msg_tx_request;
static CONFIDENTIAL uint8_t privkey[32];
static uint32_t chain_id;
static uint32_t wanchain_tx_type;  // Wanchain only
static uint32_t
    ethereum_tx_type;  // Ethereum tx type (0=Legacy, 1=EIP-2930, 2=EIP-1559)
struct SHA3_CTX keccak_ctx;

bool ethereum_chainIdIsValid(const EthereumSignTx* msg) {
  return msg && msg->has_chain_id && msg->chain_id >= 1 &&
         msg->chain_id <= ETHEREUM_MAX_CHAIN_ID;
}

/* Classification can run before signing_init canonicalizes the RLP value. */
static bool ethereum_valueIsZero(const EthereumSignTx* msg) {
  if (!msg->has_value) return true;
  for (size_t i = 0; i < msg->value.size; ++i) {
    if (msg->value.bytes[i] != 0) return false;
  }
  return true;
}

/* transfer(address,uint256) selector followed by the address padding. */
static const uint8_t transfer_prefix[16] = {0xa9, 0x05, 0x9c, 0xbb};

bool ethereum_isStandardERC20Transfer(const EthereumSignTx* msg) {
  if (msg->has_to && msg->to.size == 20 && ethereum_valueIsZero(msg) &&
      msg->data_initial_chunk.size == 68 &&
      memcmp(msg->data_initial_chunk.bytes, transfer_prefix,
             sizeof(transfer_prefix)) == 0) {
    return true;
  }
  return false;
}

const char* ethereum_network_name(uint64_t chain) {
  static const struct {
    uint32_t chain_id;
    const char* name;
  } chains[] = {{1, "Ethereum"}, {10, "Optimism"},    {56, "BNB Chain"},
                {100, "Gnosis"}, {130, "Unichain"},   {137, "Polygon"},
                {8453, "Base"},  {42161, "Arbitrum"}, {43114, "Avalanche"}};
  for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++)
    if (chains[i].chain_id == chain) return chains[i].name;
  return NULL;
}

/* The chain id is signed, and the amount screens cannot tell chains apart:
 * Ethereum, Optimism, Unichain, Base and Arbitrum all read "ETH", and every
 * chain without an entry reads "Wei". So the last screen's title names the
 * chain.
 * Mainnet, and a legacy transaction with no chain id, keep "Transaction". */
void ethereum_transactionTitle(const EthereumSignTx* msg, char* title,
                               size_t title_len) {
  if (!msg->has_chain_id || msg->chain_id == 0 || msg->chain_id == 1) {
    strlcpy(title, "Transaction", title_len);
    return;
  }
  const char* name = ethereum_network_name(msg->chain_id);
  if (name) {
    snprintf(title, title_len, "Tx on %s", name);
    return;
  }
  snprintf(title, title_len, "Tx on chain %" PRIu32, msg->chain_id);
}

static bool ethereum_isERC20ApproveCall(const EthereumSignTx* msg) {
  if (msg->has_to && msg->to.size == 20 && msg->data_initial_chunk.size >= 68 &&
      memcmp(msg->data_initial_chunk.bytes,
             "\x09\x5e\xa7\xb3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
             16) == 0) {
    return true;
  }
  return false;
}

/* approve(spender, amount), increaseAllowance(spender, amount) and
 * d73dd623 increaseApproval(spender, amount) share a layout and each can grant
 * everything, so the allowance policy covers all three. len < 4 matches a
 * selector prefix; only the first 4 bytes are ever compared. */
bool ethereum_isAllowanceSelector(const uint8_t* data, size_t len) {
  if (len > 4) len = 4;
  return memcmp(data, "\x09\x5e\xa7\xb3", len) == 0 ||
         memcmp(data, "\x39\x50\x93\x51", len) == 0 ||
         memcmp(data, "\xd7\x3d\xd6\x23", len) == 0;
}

/* Both ABI words present, and nothing in the spender word's high bytes. */
static bool ethereum_allowanceIsWellFormed(const EthereumSignTx* msg) {
  if (msg->data_initial_chunk.size < 68) return false;
  for (size_t i = 4; i < 16; ++i)
    if (msg->data_initial_chunk.bytes[i] != 0) return false;
  return true;
}

bool ethereum_allowanceAmountIsUnlimited(const uint8_t amount[32]) {
  return (amount[0] & 0x80) != 0;
}

static bool ethereum_allowanceIsUnlimited(const EthereumSignTx* msg) {
  return ethereum_allowanceAmountIsUnlimited(msg->data_initial_chunk.bytes +
                                             36);
}

/* An unlimited approve signs only after this warning, with the full spender
 * and the token named by symbol, or by contract when the table lacks it.
 * `safe`: the approval runs as a Safe, so the funds are the Safe's. */
bool ethereum_confirmUnlimitedApproval(uint32_t cid,
                                       const uint8_t* spender_address,
                                       const uint8_t* token_address,
                                       bool safe) {
  char spender[43] = "0x";
  ethereum_address_checksum(spender_address, spender + 2, false, cid);
  char asset[43] = "0x";
  const TokenType* token = tokenByChainAddress(cid, token_address);
  if (token != UnknownToken) {
    strlcpy(asset, token->ticker + 1, sizeof(asset));
  } else {
    ethereum_address_checksum(token_address, asset + 2, false, cid);
  }
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "UNLIMITED approval", "Allow %s to spend ALL %s %s", spender,
                 safe ? "the Safe's" : "your", asset);
}

bool ethereum_isStandardERC20Approve(const EthereumSignTx* msg) {
  return ethereum_valueIsZero(msg) && msg->data_initial_chunk.size == 68 &&
         ethereum_isERC20ApproveCall(msg);
}

bool ethereum_getStandardERC20Recipient(const EthereumSignTx* msg,
                                        char* address, size_t len) {
  if (len < 2 * 20 + 1) return false;

  data2hex(msg->data_initial_chunk.bytes + 16, 20, address);
  return true;
}

bool ethereum_getStandardERC20Coin(const EthereumSignTx* msg, CoinType* coin) {
  const CoinInfo* found =
      coinByChainAddress(msg->has_chain_id ? msg->chain_id : 1, msg->to.bytes);
  if (found) {
    coinToProto(coin, found);
    return true;
  }

  const TokenType* token =
      tokenByChainAddress(msg->has_chain_id ? msg->chain_id : 1, msg->to.bytes);
  if (token == UnknownToken) return false;

  coinFromToken(coin, token);
  return true;
}

void bn_from_bytes(const uint8_t* value, size_t value_len, bignum256* val) {
  uint8_t pad_val[32];
  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - value_len), value, value_len);
  bn_read_be(pad_val, val);
  memzero(pad_val, sizeof(pad_val));
}

bool ethereumFormatTransferAmount(const EthereumSignTx* msg, char* buf,
                                  int buflen) {
  if (!msg || !buf || buflen <= 0 || !ethereum_chainIdIsValid(msg)) {
    return false;
  }

  const uint8_t* value_bytes;
  size_t value_size;
  const TokenType* token;

  /* ethereumFormatAmount() keys the " WAN" ticker off the module's
   * wanchain_tx_type, which ethereum_signing_init() sets -- and on the
   * transfer path that has not run yet. Set it from THIS message, or a
   * previous Wanchain transaction's type names the asset on this one's amount
   * screen. signing_init() assigns the same value again later. */
  wanchain_tx_type =
      (msg->has_tx_type && (msg->tx_type == 1 || msg->tx_type == 6))
          ? msg->tx_type
          : 0;

  if (ethereum_isStandardERC20Transfer(msg)) {
    value_bytes = msg->data_initial_chunk.bytes + 4 + 32;
    value_size = 32;
    token = tokenByChainAddress(msg->chain_id, msg->to.bytes);
    if (token == UnknownToken) return false;
  } else {
    value_bytes = msg->value.bytes;
    value_size = msg->value.size;
    token = NULL;
  }

  bignum256 value;
  bn_from_bytes(value_bytes, value_size, &value);
  return ethereumFormatAmount(&value, token, msg->chain_id, buf, buflen);
}

bool ethereumFormatUnknownTokenReview(const EthereumSignTx* msg, char* buf,
                                      size_t buflen) {
  if (msg == NULL || buf == NULL || buflen == 0 || !msg->has_to ||
      msg->to.size != 20 || msg->data_initial_chunk.size != 68 ||
      (!ethereum_isStandardERC20Transfer(msg) &&
       !ethereum_isStandardERC20Approve(msg))) {
    return false;
  }

  char contract[43] = "0x";
  char counterparty[43] = "0x";
  ethereum_address_checksum(msg->to.bytes, contract + 2, false, msg->chain_id);
  ethereum_address_checksum(msg->data_initial_chunk.bytes + 16,
                            counterparty + 2, false, msg->chain_id);

  const bool approve = ethereum_isStandardERC20Approve(msg);
  bignum256 raw_value;
  bn_from_bytes(msg->data_initial_chunk.bytes + 36, 32, &raw_value);
  char amount[96];
  if (bn_format(&raw_value, NULL, approve ? NULL : " base units", 0, 0, false,
                amount, sizeof(amount)) == 0) {
    return false;
  }

  /* ERC-721 approve(to, tokenId) shares this selector, so the number is shown
   * whole even when, as an amount, it reads UNLIMITED. */
  const int written =
      approve
          ? snprintf(buf, buflen,
                     "Unknown token contract %s\nAllow %s %samount or token "
                     "ID: %s?",
                     contract, counterparty,
                     ethereum_allowanceIsUnlimited(msg) ? "UNLIMITED " : "",
                     amount)
          : snprintf(buf, buflen, "Unknown token contract %s\nSend %s to %s?",
                     contract, amount, counterparty);
  return written >= 0 && (size_t)written < buflen;
}

/* Standard token calls besides transfer() and approve(). The screen states
 * every argument, so they need no AdvancedMode. Only the exact ABI length,
 * clean address words and no native value; anything else stays blind. */
bool ethereumFormatTokenCallReview(const EthereumSignTx* msg, char* buf,
                                   size_t buflen, const char** title) {
  static const uint8_t zero[31] = {0};
  if (!msg || !buf || !title) return false;
  const uint8_t* data = msg->data_initial_chunk.bytes;
  const size_t len = msg->data_initial_chunk.size;
  if (!msg->has_to || msg->to.size != 20 || !ethereum_valueIsZero(msg) ||
      (len != 68 && len != 100) || memcmp(data + 4, zero, 12) != 0)
    return false;

  const bool operator_call = memcmp(data, "\xa2\x2c\xb4\x65", 4) == 0;
  const bool increase = memcmp(data, "\x39\x50\x93\x51", 4) == 0;
  const bool decrease = memcmp(data, "\xa4\x57\xc2\xd7", 4) == 0;
  const bool from_to = memcmp(data, "\x23\xb8\x72\xdd", 4) == 0;
  const bool safe_nft = memcmp(data, "\x42\x84\x2e\x0e", 4) == 0;
  if (len == 68 ? !(operator_call || increase || decrease)
                : (!(from_to || safe_nft) || memcmp(data + 36, zero, 12) != 0))
    return false;

  char contract[43] = "0x";
  char first[43] = "0x";
  ethereum_address_checksum(msg->to.bytes, contract + 2, false, msg->chain_id);
  ethereum_address_checksum(data + 16, first + 2, false, msg->chain_id);

  int written;
  if (operator_call) {
    if (memcmp(data + 36, zero, 31) != 0 || data[67] > 1) return false;
    *title = data[67] ? "Approve ALL" : "Revoke approval";
    written = snprintf(buf, buflen,
                       data[67] ? "Contract %s\nAllow %s to move ALL your NFTs "
                                  "and tokens in it?"
                                : "Contract %s\nRemove collection-wide "
                                  "approval for %s?",
                       contract, first);
  } else {
    bignum256 number;
    bn_read_be(data + len - 32, &number);
    char amount[80];
    if (increase && ethereum_allowanceAmountIsUnlimited(data + 36)) {
      strlcpy(amount, "UNLIMITED", sizeof(amount));
    } else if (bn_format(&number, NULL, NULL, 0, 0, false, amount,
                         sizeof(amount)) == 0) {
      return false;
    }
    if (len == 68) {
      *title = increase ? "Raise allowance" : "Lower allowance";
      written =
          snprintf(buf, buflen, "Contract %s\nSpender %s\n%s by base units: %s",
                   contract, first, increase ? "Raise" : "Lower", amount);
    } else {
      char second[43] = "0x";
      ethereum_address_checksum(data + 48, second + 2, false, msg->chain_id);
      *title = safe_nft ? "NFT transfer" : "Token transfer";
      written = snprintf(
          buf, buflen, "Contract %s\nFrom %s\nTo %s\n%s: %s", contract, first,
          second, safe_nft ? "Token ID" : "Base units or token ID", amount);
    }
  }
  return written >= 0 && (size_t)written < buflen;
}

static inline void hash_data(const uint8_t* buf, size_t size) {
  sha3_Update(&keccak_ctx, buf, size);
}

/*
 * Push an RLP encoded length to the hash buffer.
 */
static void hash_rlp_length(uint32_t length, uint8_t firstbyte) {
  uint8_t buf[4];
  if (length == 1 && firstbyte <= 0x7f) {
    /* empty length header */
  } else if (length <= 55) {
    buf[0] = 0x80 + length;
    hash_data(buf, 1);
  } else if (length <= 0xff) {
    buf[0] = 0xb7 + 1;
    buf[1] = length;
    hash_data(buf, 2);
  } else if (length <= 0xffff) {
    buf[0] = 0xb7 + 2;
    buf[1] = length >> 8;
    buf[2] = length & 0xff;
    hash_data(buf, 3);
  } else {
    buf[0] = 0xb7 + 3;
    buf[1] = length >> 16;
    buf[2] = length >> 8;
    buf[3] = length & 0xff;
    hash_data(buf, 4);
  }
}

/*
 * Push an RLP encoded list length to the hash buffer.
 */
static void hash_rlp_list_length(uint32_t length) {
  uint8_t buf[4];
  if (length <= 55) {
    buf[0] = 0xc0 + length;
    hash_data(buf, 1);
  } else if (length <= 0xff) {
    buf[0] = 0xf7 + 1;
    buf[1] = length;
    hash_data(buf, 2);
  } else if (length <= 0xffff) {
    buf[0] = 0xf7 + 2;
    buf[1] = length >> 8;
    buf[2] = length & 0xff;
    hash_data(buf, 3);
  } else {
    buf[0] = 0xf7 + 3;
    buf[1] = length >> 16;
    buf[2] = length >> 8;
    buf[3] = length & 0xff;
    hash_data(buf, 4);
  }
}

/*
 * Push an RLP encoded length field and data to the hash buffer.
 */
static void hash_rlp_field(const uint8_t* buf, size_t size) {
  hash_rlp_length(size, size ? buf[0] : 0);
  hash_data(buf, size);
}

/*
 * Push an RLP encoded number to the hash buffer.
 * Ethereum yellow paper says to convert to big endian and strip leading zeros.
 */
static void hash_rlp_number(uint32_t number) {
  if (!number) {
    return;
  }
  uint8_t data[4];
  data[0] = (number >> 24) & 0xff;
  data[1] = (number >> 16) & 0xff;
  data[2] = (number >> 8) & 0xff;
  data[3] = (number) & 0xff;
  int offset = 0;
  while (!data[offset]) {
    offset++;
  }
  hash_rlp_field(data + offset, 4 - offset);
}

/* Strip leading zero bytes before RLP-encoding an integer field.
 * Per the Ethereum yellow paper, integer fields (nonce, gas, value, etc.)
 * must not have leading zeros. Addresses are NOT integers and must not use
 * this function. */
static void hash_rlp_bytes_stripped(const uint8_t* buf, size_t size) {
  size_t offset = 0;
  while (offset < size && buf[offset] == 0) offset++;
  if (offset == size) {
    hash_rlp_field(buf, 0);
  } else {
    hash_rlp_field(buf + offset, size - offset);
  }
}

/*
 * Calculate the number of bytes needed for an RLP length header.
 * NOTE: supports up to 16MB of data (how unlikely...)
 * FIXME: improve
 */
static int rlp_calculate_length(int length, uint8_t firstbyte) {
  if (length == 1 && firstbyte <= 0x7f) {
    return 1;
  } else if (length <= 55) {
    return 1 + length;
  } else if (length <= 0xff) {
    return 2 + length;
  } else if (length <= 0xffff) {
    return 3 + length;
  } else {
    return 4 + length;
  }
}

/* Length of an RLP-encoded integer field AFTER stripping leading zero bytes.
 * MUST mirror hash_rlp_bytes_stripped(): the Stage-1 list-length header
 * (hash_rlp_list_length) and the Stage-2 bytes actually hashed have to agree,
 * or the keccak pre-image is malformed and the signature recovers to a garbage
 * address (looks like a "random signer" / dropped tx). Any integer field whose
 * big-endian form has a leading zero byte hits this. */
static int rlp_calculate_length_stripped(const uint8_t* buf, size_t size) {
  size_t offset = 0;
  while (offset < size && buf[offset] == 0) offset++;
  if (offset == size) {
    return rlp_calculate_length(0, 0);
  }
  return rlp_calculate_length(size - offset, buf[offset]);
}

static int rlp_calculate_number_length(uint32_t number) {
  if (number <= 0x7f) {
    return 1;
  } else if (number <= 0xff) {
    return 2;
  } else if (number <= 0xffff) {
    return 3;
  } else if (number <= 0xffffff) {
    return 4;
  } else {
    return 5;
  }
}

static void send_request_chunk(void) {
  // The previous chunk was validated and accepted before requesting more.
  note_workflow_progress();
  layoutProgress(_("Signing"), (data_total - data_left) * 1000 / data_total);
  msg_tx_request.has_data_length = true;
  msg_tx_request.data_length = data_left <= 1024 ? data_left : 1024;
  if (!msg_write(MessageType_MessageType_EthereumTxRequest, &msg_tx_request))
    ethereum_signing_abort();
}

static int ethereum_is_canonic(uint8_t v, uint8_t signature[64]) {
  (void)signature;
  return (v & 2) == 0;
}

static void send_signature(void) {
  uint8_t hash[32], sig[64];
  uint8_t v;
  layoutProgress(_("Signing"), 1000);

  const Erc7730Workflow* const erc7730 = erc7730_workflow_state();
  if (erc7730->phase != ERC7730_WORKFLOW_IDLE &&
      !erc7730_workflow_complete(erc7730)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    "ERC-7730 calldata verification incomplete");
    ethereum_signing_abort();
    return;
  }

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_LEGACY) {
    /* legacy eip-155 replay protection */
    if (chain_id) {
      /* hash v=chain_id, r=0, s=0 */
      hash_rlp_number(chain_id);
      hash_rlp_length(0, 0);
      hash_rlp_length(0, 0);
    }
  }

  keccak_Final(&keccak_ctx, hash);

  /* Insight clear-signing binding. Approved decoded screens either replace the
   * raw-data confirmation (certified describer) or are shown on top of it
   * (runtime metadata is additive). Either way, when the user approved such
   * screens, the actual signed digest MUST equal the tx hash the metadata
   * committed to. This is the first point that digest exists, so the check
   * reuses it rather than re-deriving the RLP pre-image. Fail closed -- never
   * sign what the approved decoded screens did not cover. */
  if (!signed_metadata_enforce(hash)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    "Metadata does not match signed transaction");
    ethereum_signing_abort();
    memzero(hash, sizeof(hash));
    return;
  }

  if (ecdsa_sign_digest(&secp256k1, privkey, hash, sig, &v,
                        ethereum_is_canonic) != 0) {
    fsm_sendFailure(FailureType_Failure_Other, "Signing failed");
    ethereum_signing_abort();
    return;
  }

  memzero(privkey, sizeof(privkey));

  /* Send back the result */
  msg_tx_request.has_data_length = false;

  msg_tx_request.has_signature_v = true;
  if (chain_id > ETHEREUM_MAX_CHAIN_ID ||
      ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    msg_tx_request.signature_v = v;
  } else if (chain_id) {
    msg_tx_request.signature_v = v + 2 * chain_id + 35;
  } else {
    msg_tx_request.signature_v = v + 27;
  }

  msg_tx_request.has_signature_r = true;
  msg_tx_request.signature_r.size = 32;
  memcpy(msg_tx_request.signature_r.bytes, sig, 32);

  msg_tx_request.has_signature_s = true;
  msg_tx_request.signature_s.size = 32;
  memcpy(msg_tx_request.signature_s.bytes, sig + 32, 32);

  // KeepKey custom (for the KeepKey Client)
  msg_tx_request.has_hash = true;
  msg_tx_request.hash.size = sizeof(msg_tx_request.hash.bytes);
  memcpy(msg_tx_request.hash.bytes, hash, msg_tx_request.hash.size);
  msg_tx_request.has_signature_der = true;
  msg_tx_request.signature_der.size =
      ecdsa_sig_to_der(sig, msg_tx_request.signature_der.bytes);

  msg_write(MessageType_MessageType_EthereumTxRequest, &msg_tx_request);

  ethereum_signing_abort();
}

/* For EIP-1559 the empty access list (`0xC0`) closes the RLP body and MUST
 * be the last byte fed to keccak before signing. Hashing it earlier — e.g.
 * right after `data_initial_chunk` in `ethereum_signing_init` — would
 * sandwich it between data chunks whenever `data_total > 1024`, producing a
 * non-canonical pre-image whose signature recovers to a wrong-but-
 * deterministic address (looks like a "malformed sig" / dropped tx).
 * Call this helper from every `send_signature()` call site instead.
 */
static void finalize_eip1559_and_send_signature(void) {
  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    uint8_t datbuf[1] = {0xC0}; /* empty access list (0-length list) */
    hash_data(datbuf, sizeof(datbuf));
  }
  send_signature();
}

/* Format a 256 bit number (amount in wei) into a human readable format
 * using standard ethereum units.
 * The buffer must be at least 28 bytes so the overflow sentinel always fits.
 */
bool ethereumFormatAmount(const bignum256* amnt, const TokenType* token,
                          uint32_t cid, char* buf, int buflen) {
  bignum256 bn1e9;
  bn_read_uint32(1000000000, &bn1e9);
  const char* suffix = NULL;
  int decimals = 18;
  if (token == UnknownToken) {
    strlcpy(buf, "Unknown token value", buflen);
    return true;
  } else if (token != NULL) {
    suffix = token->ticker;
    decimals = token->decimals;
  } else if (bn_is_less(amnt, &bn1e9)) {
    suffix = " Wei";
    decimals = 0;
  } else {
    if (wanchain_tx_type == 1 || wanchain_tx_type == 6) {
      suffix = " WAN";
    } else {
      // constants from trezor-common/defs/ethereum/networks.json
      switch (cid) {
        case 1:
          suffix = " ETH";
          break;  // Ethereum
        case 2:
          suffix = " EXP";
          break;  // Expanse
        case 8:
          suffix = " UBQ";
          break;  // UBIQ
        case 10:
          suffix = " ETH";
          break;  // Optimism
        case 20:
          suffix = " EOSC";
          break;  // EOS Classic
        case 28:
          suffix = " ETSC";
          break;  // Ethereum Social
        case 30:
          suffix = " RBTC";
          break;  // Rootstock
        case 40:
          suffix = " TLOS";
          break;  // Telos
        case 56:
          suffix = " BNB";
          break;  // BNB Chain
        case 61:
          suffix = " ETC";
          break;  // Ethereum Classic
        case 64:
          suffix = " ELLA";
          break;  // Ellaism
        case 100:
          suffix = " xDAI";
          break;  //  Gnosis Chain
        case 130:
          suffix = " ETH";
          break;  // Unichain
        case 137:
          suffix = " POL";
          break;  //  Polygon Mainnet
        case 8453:
          suffix = " ETH";
          break;  // Base
        case 42161:
          suffix = " ETH";
          break;  // Arbitrum One
        case 43114:
          suffix = " AVAX";
          break;  //  Avalanche C-Chain
      }

      /* No case matched: this chain's native asset has no name here.
       *
       * Falling through with suffix == NULL made bn_format() render a bare
       * 18-decimal number -- "Send 0.05 to 0xABC" -- which names no asset and
       * no network, on a screen that is the whole basis for the signature.
       * Both the value and the gas fee go through this function with
       * token == NULL, so an unmapped chain got two unlabelled numbers.
       *
       * Adding more cases does not fix this; the fallback has to stop being
       * silent. Refusing is not right either: every caller treats false as a
       * hard refusal, so a chain merely missing from this list -- a new L2,
       * say -- would become unsignable, including its gas.
       *
       * So state exactly what is known. Wei is the base unit of every EVM
       * chain regardless of what its native asset is called, so the amount
       * stays exact and carries a correct unit; what is dropped is the claim
       * to know the asset's name. This is the same rendering sub-gwei amounts
       * already get a few lines above. */
      if (!suffix) {
        suffix = " Wei";
        decimals = 0;
      }
    }
  }
  /* bn_format() BLANKS the buffer and returns 0 when the value does not fit:
   * BN_FORMAT_ADD_OUTPUT_CHAR does memset(output, 0, output_length) on
   * overflow. Ignoring the return therefore renders an EMPTY amount on the
   * confirmation screen, and an empty string is the one rendering a user
   * cannot read as wrong -- they approve a transfer whose value was never
   * shown. A 256-bit value at 18 decimals needs ~80 characters, so this is
   * reachable with an ordinary large-amount transfer, not a corner case.
   *
   * Never leave the caller a blank amount. Say the value could not be shown,
   * so the screen is refusable rather than silently empty. */
  if (bn_format(amnt, NULL, suffix, decimals, 0, false, buf, buflen) == 0) {
    strlcpy(buf, _("AMOUNT TOO LARGE TO DISPLAY"), buflen);
    return false;
  }
  return true;
}

bool ethereumFormatNativeAmount(const bignum256* amnt, uint32_t cid, char* buf,
                                int buflen) {
  /* ERC-7730 values name the chain's own asset. ethereumFormatAmount() keys
   * " WAN" off the module's wanchain_tx_type, which may still hold a previous
   * Wanchain transaction's type; never let that name this amount. */
  const uint32_t saved = wanchain_tx_type;
  wanchain_tx_type = 0;
  const bool ok = ethereumFormatAmount(amnt, NULL, cid, buf, buflen);
  wanchain_tx_type = saved;
  return ok;
}

static bool layoutEthereumConfirmTx(const uint8_t* to, uint32_t to_len,
                                    const uint8_t* value, uint32_t value_len,
                                    const TokenType* token, char* out_str,
                                    size_t out_str_len, bool approve,
                                    bool* contact) {
  bignum256 val;
  uint8_t pad_val[32];
  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - value_len), value, value_len);
  bn_read_be(pad_val, &val);

  /* 256-bit at 18 decimals is 60 integer digits + '.' + 18 fractional + a
   * suffix, so 32 bytes silently blanked the amount for ordinary large
   * transfers. Size it so the formatter cannot overflow at all; the guard in
   * ethereumFormatAmount() remains as the backstop. */
  char amount[96];
  if (token == NULL) {
    if (bn_is_zero(&val)) {
      strcpy(amount, _("request"));
    } else {
      if (!ethereumFormatAmount(&val, NULL, chain_id, amount, sizeof(amount)))
        return false;
    }
  } else {
    if (!ethereumFormatAmount(&val, token, chain_id, amount, sizeof(amount)))
      return false;
  }

  char addr[43] = "0x";
  if (to_len) {
    ethereum_address_checksum(to, addr + 2, false, chain_id);
  }

  bool approve_all =
      approve && value_len == 32 &&
      memcmp(value, "\xff\xff\xff\xff\xff\xff\xff\xff", 8) == 0 &&
      memcmp(value + 8, "\xff\xff\xff\xff\xff\xff\xff\xff", 8) == 0 &&
      memcmp(value + 16, "\xff\xff\xff\xff\xff\xff\xff\xff", 8) == 0 &&
      memcmp(value + 24, "\xff\xff\xff\xff\xff\xff\xff\xff", 8) == 0;

  const char* address = addr;
  if (contact && *contact) {
    char network[20];
    snprintf(network, sizeof(network), "eip155:%lu", (unsigned long)chain_id);
    *contact =
        !approve && to_len == 20 &&
        contact_book_match(network, CONTACT_BOOK_DEST_EVM_ADDRESS, to, 20);
  }
  if (contact && *contact) {
    address = contact_book_label();
  } else if (to_len && makerdao_isOasisDEXAddress(to, chain_id)) {
    address = "OasisDEX";
  }

  int cx;
  if (approve && bn_is_zero(&val) && token) {
    cx = snprintf(out_str, out_str_len, "Remove ability for %s to withdraw %s?",
                  address, token->ticker + 1);
  } else if (approve_all) {
    cx = snprintf(out_str, out_str_len,
                  "Unlock full %s balance for withdrawal by %s?",
                  token->ticker + 1, address);
  } else if (approve) {
    cx = snprintf(out_str, out_str_len, "Approve withdrawal of up to %s by %s?",
                  amount, address);
  } else {
    cx = snprintf(out_str, out_str_len, "Send %s to %s", amount,
                  to_len ? address : "new contract?");
  }

  if (out_str_len <= (size_t)cx) {
    /*error detected. Clear the buffer */
    memset(out_str, 0, out_str_len);
    return false;
  }
  return true;
}

static bool confirm_ethereum_data_hash(void) {
  uint8_t digest[32];
  char hex_digest[65];

  keccak_Final(&data_keccak_ctx, digest);
  data2hex(digest, sizeof(digest), hex_digest);
  data_hash_pending = false;

  /* The hash is ASCII hex so a user can compare it directly with a host-side
   * Keccak-256.  confirm_bytes() guarantees that all 64 characters are shown
   * even if a future font/layout change makes them span multiple screens. */
  const bool approved = confirm_bytes(
      ButtonRequestType_ButtonRequest_ConfirmOutput, "Ethereum Data Hash",
      (const uint8_t*)hex_digest, sizeof(hex_digest) - 1);
  memzero(digest, sizeof(digest));
  memzero(hex_digest, sizeof(hex_digest));
  return approved;
}

static void formatEthereumFee(bignum256* fee, const uint8_t* gas_price,
                              const uint8_t gas_price_len) {
  uint8_t pad_val[32];

  bn_zero(fee);
  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - gas_price_len), gas_price, gas_price_len);
  bn_read_be(pad_val, fee);
}

static void formatEthereumFeeEIP1559(bignum256* fee,
                                     const uint8_t* max_fee_per_gas,
                                     const uint8_t max_fee_per_gas_len) {
  bignum256 max_fee;
  uint8_t pad_val[32];

  bn_zero(fee);

  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - max_fee_per_gas_len), max_fee_per_gas,
         max_fee_per_gas_len);
  bn_read_be(pad_val, &max_fee);

  bn_add(fee, &max_fee);
}

static bool layoutEthereumFee(const EthereumSignTx* msg, const char* what,
                              bool name_to, char* out_str, size_t out_str_len) {
  bignum256 val, gas;
  /* Sized like the Send screen's amount: a value that screen showed and the
   * user approved must not be refused here for being long. */
  char gas_value[96];
  char tx_value[96];
  uint8_t pad_val[32];

  memzero(gas_value, sizeof(gas_value));
  memzero(tx_value, sizeof(tx_value));

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    formatEthereumFeeEIP1559(&val, msg->max_fee_per_gas.bytes,
                             msg->max_fee_per_gas.size);
  } else {
    formatEthereumFee(&val, msg->gas_price.bytes, msg->gas_price.size);
  }

  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - msg->gas_limit.size), msg->gas_limit.bytes,
         msg->gas_limit.size);
  bn_read_be(pad_val, &gas);
  bn_multiply(&val, &gas, &secp256k1.prime);
  if (!ethereumFormatAmount(&gas, NULL, chain_id, gas_value, sizeof(gas_value)))
    return false;

  memset(pad_val, 0, sizeof(pad_val));
  memcpy(pad_val + (32 - msg->value.size), msg->value.bytes, msg->value.size);
  bn_read_be(pad_val, &val);

  if (bn_is_zero(&val)) {
    strcpy(tx_value, what);
  } else {
    if (!ethereumFormatAmount(&val, NULL, chain_id, tx_value, sizeof(tx_value)))
      return false;
  }

  /* The Send screen was skipped: its destination is named here. */
  char to[48] = "";
  if (name_to && msg->to.size == 20) {
    strcpy(to, " to 0x");
    ethereum_address_checksum(msg->to.bytes, to + 6, false, chain_id);
  }

  if ((uint32_t)snprintf(
          out_str, out_str_len,
          _("Send %s%s from your wallet, paying up to %s for gas?"), tx_value,
          to, gas_value) >= out_str_len) {
    /*error detected.  Clear the buffer */
    memset(out_str, 0, out_str_len);
    return false;
  }
  return true;
}

/*
 * RLP fields: (legacy)
 * - nonce (0 .. 32)
 * - gas_price (0 .. 32)
 * - gas_limit (0 .. 32)
 * - to (0, 20)
 * - value (0 .. 32)
 * - data (0 ..)
 */

static bool ethereum_signing_check(const EthereumSignTx* msg) {
  if (!msg->has_gas_limit) {
    return false;
  }

  if (!(msg->has_gas_price || msg->has_max_fee_per_gas)) {
    return false;
  }

  if (msg->to.size != 20 && msg->to.size != 0) {
    /* Address has wrong length */
    return false;
  }

  // sending transaction to address 0 (contract creation) without a data field
  if (msg->to.size == 0 && (!msg->has_data_length || msg->data_length == 0)) {
    return false;
  }

  // Sanity-bound the fee field that this tx type actually uses, so the
  // on-screen fee (fee_per_gas * gas_limit) cannot overflow into the modular
  // bn_multiply and display a wrong value. EIP-1559 uses max_fee_per_gas;
  // legacy uses gas_price (which is 0 for EIP-1559 and vice versa).
  size_t fee_per_gas_size = msg->has_max_fee_per_gas ? msg->max_fee_per_gas.size
                                                     : msg->gas_price.size;
  if (fee_per_gas_size + msg->gas_limit.size > 30) {
    return false;
  }

  return true;
}

static bool ethereum_warnUnlimitedOrAbort(const EthereumSignTx* msg) {
  if (ethereum_confirmUnlimitedApproval(msg->has_chain_id ? msg->chain_id : 0,
                                        msg->data_initial_chunk.bytes + 16,
                                        msg->to.bytes, false)) {
    return true;
  }
  fsm_sendFailure(FailureType_Failure_ActionCancelled,
                  "Signing cancelled by user");
  ethereum_signing_abort();
  return false;
}

/* Once, right after the first screen that showed the full address: its
 * vouched name and who vouched for it. The address screens stay as in 7.16,
 * so a name can never push part of the address onto another page. */
_Static_assert(sizeof("Recipient: \nnamed by \ncertified by KeepKey") +
                       METADATA_NAME_MAX + METADATA_NAME_BY_LEN - 1 <=
                   BODY_CHAR_MAX,
               "A vouched name and who vouched for it must fit one body");
static bool ethereum_vouchedOrAbort(bool* due, bool spender, const char* name,
                                    const char* by) {
  if (!*due) return true;
  *due = false;
  if (confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
              "KeepKey ClearSign", "%s: %s\nnamed by %s\ncertified by KeepKey",
              spender ? "Spender" : "Recipient", name, by)) {
    return true;
  }
  fsm_sendFailure(FailureType_Failure_ActionCancelled,
                  "Signing cancelled by user");
  ethereum_signing_abort();
  return false;
}

/* Every byte is in. A fee screen held for a review is the final confirm. */
static void confirm_deferred_fee_and_sign(void) {
  if (fee_confirm_deferred) {
    fee_confirm_deferred = false;
    if (!confirm(ButtonRequestType_ButtonRequest_SignTx, deferred_fee_title,
                 "%s", deferred_fee_body)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      ethereum_signing_abort();
      return;
    }
  }
  finalize_eip1559_and_send_signature();
}

/* Calldata the first chunk must carry, with AdvancedMode off, when the
 * device cannot decode it: the selector and four words, through a Safe exec's
 * `operation`. AdvancedMode, or a root-signed ERC-7730 review of the same
 * bytes, needs only the selector. */
#define ETHEREUM_UNVERIFIED_PREFIX 132u

/* execTransaction and the module and Roles execs: `operation` is argument 3.
 * Nonzero runs the callee's code as the Safe (the Bybit drain). Asked whether
 * AdvancedMode is on or off. */
static bool confirm_delegatecall(void) {
  return confirm(ButtonRequestType_ButtonRequest_Other, "DELEGATECALL",
                 "Runs other code as your Safe. It can take everything the "
                 "Safe holds.");
}

/* A first chunk that stops short of `operation`'s end arms safe_op_pending: the
 * bytes of the word are read as the chunks enter the transaction hash, and a
 * nonzero word is warned of at the calldata's last byte, before the hash and
 * fee screens. */
static bool ethereum_confirmDelegatecall(const EthereumSignTx* msg) {
  static const uint8_t zero[32] = {0};
  const uint8_t* data = msg->data_initial_chunk.bytes;
  if (msg->to.size != 20 || msg->data_initial_chunk.size < 4 ||
      !erc7730_safe_exec_selector(data))
    return true;
  if (msg->data_initial_chunk.size < ETHEREUM_UNVERIFIED_PREFIX) {
    safe_op_pending = data_total >= ETHEREUM_UNVERIFIED_PREFIX;
    return true;
  }
  return !memcmp(data + 100, zero, 32) || confirm_delegatecall();
}

/* What the device can truthfully say about calldata it cannot decode. */
static bool ethereum_confirmUnverified(const EthereumSignTx* msg) {
  char to[43] = "New contract";
  char selector[11] = "unknown";
  char value[96];
  if (msg->to.size == 20) {
    to[0] = '0';
    to[1] = 'x';
    ethereum_address_checksum(msg->to.bytes, to + 2, false, chain_id);
  }
  if (msg->data_initial_chunk.size >= 4) {
    data2hex(msg->data_initial_chunk.bytes, 4, selector + 2);
    selector[0] = '0';
    selector[1] = 'x';
  }
  bignum256 amount;
  bn_from_bytes(msg->value.bytes, msg->value.size, &amount);
  return ethereumFormatAmount(&amount, NULL, chain_id, value, sizeof(value)) &&
         confirm_unverified_tx() &&
         confirm(ButtonRequestType_ButtonRequest_Other, "Unverified Call",
                 "To %s", to) &&
         confirm(ButtonRequestType_ButtonRequest_Other, "Unverified Call",
                 "%s%s\nData %lu bytes\nValue %s",
                 msg->to.size ? "Selector " : "Init code",
                 msg->to.size ? selector : "", (unsigned long)data_total,
                 value);
}

/* Both the initial chunk and every EthereumTxAck take this path. The
 * transaction digest and native reader see exactly the same bytes. */
static void signing_chunk(const uint8_t* bytes, size_t size) {
  hash_data(bytes, size);
  if (data_hash_pending) sha3_Update(&data_keccak_ctx, bytes, size);
  for (uint32_t i = 0, at = data_total - data_left; safe_op_pending && i < size;
       i++, at++)
    if (at >= 100 && at < ETHEREUM_UNVERIFIED_PREFIX && bytes[i])
      safe_op_nonzero = true;
  data_left -= size;

  Erc7730Workflow* erc7730 = erc7730_workflow_state();
  if (erc7730->phase == ERC7730_WORKFLOW_CALLDATA && data_left == 0 &&
      erc7730_workflow_calldata_finish(erc7730) != ERC7730_ABI_OK) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("ERC-7730 calldata does not match definition"));
    ethereum_signing_abort();
    return;
  }
  if ((native_safe_call && !eip712_safe_call_feed(bytes, size, !data_left)) ||
      (!data_left &&
       ((safe_op_pending && safe_op_nonzero && !confirm_delegatecall()) ||
        (data_hash_pending && !confirm_ethereum_data_hash())))) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    "Signing cancelled by user");
    ethereum_signing_abort();
    return;
  }
  if (data_left)
    send_request_chunk();
  else
    confirm_deferred_fee_and_sign();
}

void ethereum_signing_init(EthereumSignTx* msg, const HDNode* node,
                           bool needs_confirm) {
  char confirm_body_message[ETHEREUM_CONFIRM_BODY_SIZE] = {0};

  ethereum_signing = true;
  data_hash_pending = false;
  fee_confirm_deferred = false;
  safe_op_pending = safe_op_nonzero = false;
  memzero(&data_keccak_ctx, sizeof(data_keccak_ctx));
  sha3_256_Init(&keccak_ctx);

  memset(&msg_tx_request, 0, sizeof(EthereumTxRequest));
  /* set fields to 0, to avoid conditions later */
  if (!msg->has_value) msg->value.size = 0;
  if (!msg->has_data_initial_chunk) msg->data_initial_chunk.size = 0;
  if (!msg->has_to) msg->to.size = 0;
  if (!msg->has_nonce) msg->nonce.size = 0;

  // RLP treats an all-zero integer as zero regardless of its wire length.
  // Canonicalize before contract and generic classifiers inspect this value.
  if (msg->value.size > 0) {
    bool all_zero = true;
    for (size_t i = 0; i < msg->value.size; ++i) {
      all_zero &= msg->value.bytes[i] == 0;
    }
    if (all_zero) msg->value.size = 0;
  }

  /* eip-155 chain id
   *
   * An absent chain_id is not "some other chain", it is no chain. The bounds
   * check below used to live inside `if (msg->has_chain_id)`, so a host that
   * simply omitted the field landed on chain_id == 0 — the exact value the
   * `< 1` reject exists to forbid — and got there without tripping it.
   *
   * Two things then go wrong at once, and the second is what makes it a
   * signing bug rather than a compatibility wart:
   *
   *   - send_signature() appends the EIP-155 fields to the keccak preimage
   *     only `if (chain_id)`, and falls back to signature_v = v + 27. The
   *     device emits a pre-EIP-155 signature: not a payment on one chain, but
   *     a bearer authorization valid on every EVM chain where this address is
   *     funded at this nonce.
   *   - ethereumFormatAmount() switches on the chain id to pick a ticker.
   *     cid 0 matches no case, so suffix stays NULL and bn_format() renders a
   *     bare number. No screen in the flow names a network, so the user
   *     approves "Send 0.05 to 0xABC" and cannot see either omission.
   *
   * So reject it for every transaction type, the way the EIP-1559 path below
   * already does for itself. Every chain this firmware supports has a chain
   * id >= 1; a host omitting the field is malformed, not legacy.
   */
  chain_id = msg->has_chain_id ? msg->chain_id : 0;
  if (!ethereum_chainIdIsValid(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Chain Id out of bounds"));
    ethereum_signing_abort();
    return;
  }

  /* Wanchain txtype */
  if (msg->has_tx_type) {
    if (msg->tx_type == 1 || msg->tx_type == 6) {
      wanchain_tx_type = msg->tx_type;
    } else {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Txtype out of bounds"));
      ethereum_signing_abort();
      return;
    }
  } else {
    wanchain_tx_type = 0;
  }

  /* Ethereum tx type */
  if (msg->has_type) {
    if (msg->type == 0 || msg->type == 2) {
      ethereum_tx_type = msg->type;
    } else {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Ethereum tx type out of bounds"));
      ethereum_signing_abort();
      return;
    }
  } else {
    ethereum_tx_type = ETHEREUM_TX_TYPE_LEGACY;
  }

  /* The typed prefix (0x02) and access list are emitted based on
   * ethereum_tx_type, while the fee fields are selected by has_max_fee_per_gas.
   * If those two disagree, Stage 1 (rlp_length) and Stage 2 (hashed bytes)
   * describe different field lists and the signature recovers to a wrong
   * address. Enforce a consistent shape up front. */
  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    if (chain_id == 0) {
      /* chain_id is the mandatory first RLP field of an EIP-1559 tx; absent
       * chain_id is counted (1 byte) in Stage 1 but hash_rlp_number(0) hashes
       * nothing in Stage 2. */
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("EIP-1559 transactions require chain_id"));
      ethereum_signing_abort();
      return;
    }
    if (!msg->has_max_fee_per_gas) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("EIP-1559 transactions require max_fee_per_gas"));
      ethereum_signing_abort();
      return;
    }
  } else if (msg->has_max_fee_per_gas) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("max_fee_per_gas requires an EIP-1559 (type 2) tx"));
    ethereum_signing_abort();
    return;
  }

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_LEGACY && !msg->has_gas_price) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Legacy transactions require gas_price"));
    ethereum_signing_abort();
    return;
  }

  if (msg->has_data_length && msg->data_length > 0) {
    if (!msg->has_data_initial_chunk || msg->data_initial_chunk.size == 0) {
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Data length provided, but no initial chunk"));
      ethereum_signing_abort();
      return;
    }
    /* Our encoding only supports transactions up to 2^24 bytes.  To
     * prevent exceeding the limit we use a stricter limit on data length.
     */
    if (msg->data_length > 16000000) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Data length exceeds limit"));
      ethereum_signing_abort();
      return;
    }
    data_total = msg->data_length;
  } else {
    data_total = 0;
  }
  if (msg->data_initial_chunk.size > data_total) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Invalid size of initial chunk"));
    ethereum_signing_abort();
    return;
  }

  const TokenType* token = NULL;

  // safety checks
  if (!ethereum_signing_check(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Safety check failed"));
    ethereum_signing_abort();
    return;
  }

  /* 7.17: a KeepKey-certified 0x06 name for exactly this approval's spender,
   * or this transfer's recipient, on this chain is shown on one screen of its
   * own after the first screen with the full address. It changes nothing that
   * is signed; anything else reads as before. */
  char party_name[METADATA_NAME_MAX + 1] = "";
  char named_by[METADATA_NAME_BY_LEN] = "";
  const uint8_t* party = NULL;
  if (wanchain_tx_type == 0 && msg->to.size == 20 &&
      erc7730_workflow_state()->phase == ERC7730_WORKFLOW_IDLE) {
    if (data_total == 0) {
      party = msg->to.bytes;
    } else if (msg->data_initial_chunk.size >= 68 &&
               (ethereum_isAllowanceSelector(msg->data_initial_chunk.bytes,
                                             4) ||
                ethereum_isStandardERC20Transfer(msg))) {
      party = msg->data_initial_chunk.bytes + 16;
    }
  }
  if (!party ||
      !signed_metadata_name_for(chain_id, party, party_name, named_by)) {
    party = NULL;
  }
  bool vouch_due = party != NULL;

  // Keep the selector and both ABI words available to the allowance policy.
  // Otherwise a host could split an approval prefix across streamed chunks.
  // A certified ERC-7730 review streams them instead: it ran this policy on
  // the words its first pass hashed, and this pass must match that digest.
  const bool allowance_checked =
      erc7730_workflow_allowance_checked(erc7730_workflow_state());
  const size_t selector_bytes =
      msg->data_initial_chunk.size < 4 ? msg->data_initial_chunk.size : 4;
  /* The order compares both words of a plain transfer. A split, padded, dirty
   * or payable one must not take a payment down the raw-call path. */
  if (data_total && msg->to.size == 20 && contact_book_is_evm_order(chain_id) &&
      !memcmp(msg->data_initial_chunk.bytes, transfer_prefix, selector_bytes) &&
      !(data_total == 68 && ethereum_isStandardERC20Transfer(msg))) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Data arrived in a shape the device will not sign"));
    ethereum_signing_abort();
    return;
  }
  if (msg->has_to && msg->to.size == 20 && data_total >= 4 &&
      !allowance_checked && msg->data_initial_chunk.size < 68 &&
      ethereum_isAllowanceSelector(msg->data_initial_chunk.bytes,
                                   selector_bytes)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Approval requires at least 68 initial bytes"));
    ethereum_signing_abort();
    return;
  }

  // Match the selector alone. Pre-0.8 Solidity masks the spender word's high
  // bytes, so a dirty spender word still grants the allowance on chain.
  bool unlimited_deferred = false;
  if (msg->has_to && msg->to.size == 20 && data_total >= 68 &&
      !allowance_checked &&
      ethereum_isAllowanceSelector(msg->data_initial_chunk.bytes, 4)) {
    if (!ethereum_allowanceIsWellFormed(msg)) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Malformed ERC20 approval"));
      ethereum_signing_abort();
      return;
    }
    // Native value cannot exempt a payable token from this warning. It comes
    // before any contract, metadata or generic screen, so none can mask it,
    // except a certified review (SRS-7.16 R-7.4): its summary states the
    // amount as UNLIMITED <symbol>, so the warning waits for that review and
    // is shown only if the review does not run.
    if (ethereum_allowanceIsUnlimited(msg)) {
      unlimited_deferred =
          signed_metadata_certified_states_allowance(msg, chain_id);
      if (!unlimited_deferred &&
          (!ethereum_warnUnlimitedOrAbort(msg) ||
           !ethereum_vouchedOrAbort(&vouch_due, true, party_name, named_by))) {
        return;
      }
    }
  }

  /* A deposit its pinned THORChain/Maya router can only revert is refused
   * with the reason, before any screen, rather than signed. */
  const char* thor_refusal = thor_depositRefusal(msg);
  if (thor_refusal) {
    fsm_sendFailure(FailureType_Failure_Other, thor_refusal);
    ethereum_signing_abort();
    return;
  }

  bool data_needs_confirm = true;
  bool fee_names_to = false;
  if (ethereum_contractHandled(data_total, msg, node)) {
    if (!ethereum_contractConfirmed(data_total, msg, node)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      ethereum_signing_abort();
      return;
    }
    needs_confirm = false;
    data_needs_confirm = false;
  }

  /* D-007: a KeepKey-certified ERC-7730 review of this calldata replaces the
   * raw-data review. This pass re-hashes every byte against the reviewed
   * digest and send_signature() refuses unless it matched; the amount and
   * fee screens stay. */
  const Erc7730Workflow* certified = erc7730_workflow_state();
  if (data_needs_confirm && certified->signing_pass && !certified->typed_data &&
      certified->phase == ERC7730_WORKFLOW_CALLDATA &&
      erc7730_workflow_certified(certified)) {
    data_needs_confirm = false;
    /* 7.17 (D-020, value == arg): the review showed the native value as a
     * field it matched against this transaction's value, so the amount
     * screen would only repeat it as a payment to the contract. The fee
     * screen below still states the value, and names the contract. */
    if (erc7730_workflow_value_bound(certified)) {
      needs_confirm = false;
      fee_names_to = true;
    }
  }

  /* A Uniswap review marks its recipient against the signing account. */
  const SignedMetadata* decoder = signed_metadata_get();
  if (decoder && decoder->version == METADATA_VERSION_DECODER) {
    uint8_t account[20];
    if (hdnode_get_ethereum_pubkeyhash(node, account))
      signed_metadata_set_account(account);
    memzero(account, sizeof(account));
  }

  /* SRS R-1.4: a certified claim is honoured completely or refused, never
   * downgraded. Checked before any screen, so a failed claim never shows
   * "Verified by KeepKey". */
  if (data_needs_confirm && data_total > 0 &&
      signed_metadata_certified_claimed() &&
      !(signed_metadata_available() && signed_metadata_matches_tx(msg) &&
        signed_metadata_may_suppress(chain_id))) {
    /* A certified Uniswap swap past the first chunk: nothing is shown from
     * a prefix. It is reviewed once every byte is in, and the fee screen
     * follows it. Pending implies a KeepKey-certified entry for this chain. */
    if (!signed_metadata_ur_pending()) {
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Certified description invalid or not for this tx"));
      ethereum_signing_abort();  // clears metadata
      return;
    }
    needs_confirm = false;
    data_needs_confirm = false;
  }

  // Signed metadata clear signing (backwards compatible).
  // Only fires if host sent EthereumTxMetadata before this EthereumSignTx.
  if (data_needs_confirm && data_total > 0 && signed_metadata_available()) {
    if (signed_metadata_matches_tx(msg)) {
      if (signed_metadata_confirm()) {
        /* Suppression is the POSITIVE arm. A v2 schema cannot bind
         * msg->value, so payable calls still show amount/recipient. */
        if (signed_metadata_may_suppress(chain_id)) {
          needs_confirm = signed_metadata_schema_moves_value();
          data_needs_confirm = false;
          unlimited_deferred = false;  // the certified review stated it
        } else {
          /* Runtime signer: annotation only; the raw review stays. */
          needs_confirm = true;
          data_needs_confirm = true;
        }
      } else {
        fsm_sendFailure(FailureType_Failure_ActionCancelled,
                        "Signing cancelled by user");
        ethereum_signing_abort();  // clears metadata
        return;
      }
    }
  }
  if (unlimited_deferred && !ethereum_warnUnlimitedOrAbort(msg)) return;
  // Keep metadata only when its decoded screens were approved, so their
  // attestation remains bound to the signature. Otherwise prevent stale reuse
  // when contractHandled / ERC-20 paths bypassed metadata review.
  if (!signed_metadata_ur_pending() && !signed_metadata_relied()) {
    signed_metadata_clear();
  }

  // detect ERC-20 token
  if (data_total == 68 && ethereum_isStandardERC20Transfer(msg)) {
    token = tokenByChainAddress(chain_id, msg->to.bytes);
  }

  bool is_approve = false;
  if (data_total == 68 && ethereum_isStandardERC20Approve(msg)) {
    token = tokenByChainAddress(chain_id, msg->to.bytes);
    is_approve = true;
  }

  /* A certified contact labels only a plain recipient (a native send with no
   * calldata, or a known-token transfer) and never sits beside a contract
   * description: none may be loaded, signed metadata or ERC-7730. */
  /* Nor on a Wanchain-type request: its chain id is not an EIP-155 network
   * the contact was certified for. */
  bool contact = !is_approve && wanchain_tx_type == 0 &&
                 !signed_metadata_available() &&
                 erc7730_workflow_state()->phase == ERC7730_WORKFLOW_IDLE &&
                 (token == NULL ? data_total == 0 : token != UnknownToken);
  const bool order = contact_book_is_order();
  if (order) contact = false;
  const uint8_t* recipient = NULL;
  const char* call_title = NULL;
  native_safe_call =
      needs_confirm && data_needs_confirm && !order && !wanchain_tx_type &&
      msg->to.size == 20 && certified->phase == ERC7730_WORKFLOW_IDLE &&
      msg->data_initial_chunk.size >= 4 &&
      safe_wallet_call(msg->data_initial_chunk.bytes, data_total);
  if (native_safe_call) {
    if (!eip712_safe_call_begin(msg)) {
      fsm_sendFailure(FailureType_Failure_SyntaxError, _("Invalid Safe call"));
      ethereum_signing_abort();
      return;
    }
    needs_confirm = data_needs_confirm = false;
  }
  if (needs_confirm) {
    if (data_needs_confirm && token == NULL &&
        data_total == msg->data_initial_chunk.size &&
        ethereumFormatTokenCallReview(msg, confirm_body_message,
                                      sizeof(confirm_body_message),
                                      &call_title)) {
      data_needs_confirm = false;
      if (ethereum_isAllowanceSelector(msg->data_initial_chunk.bytes, 4)) {
        recipient = msg->data_initial_chunk.bytes + 16;
        is_approve = true;
      }
    } else if (token == UnknownToken) {
      recipient = msg->data_initial_chunk.bytes + 16;
      if (!ethereumFormatUnknownTokenReview(msg, confirm_body_message,
                                            sizeof(confirm_body_message))) {
        fsm_sendFailure(FailureType_Failure_SyntaxError,
                        _("Ethereum amount too large"));
        ethereum_signing_abort();
        return;
      }
    } else if (token != NULL) {
      recipient = msg->data_initial_chunk.bytes + 16;
      if (!layoutEthereumConfirmTx(
              recipient, 20, msg->data_initial_chunk.bytes + 36, 32, token,
              confirm_body_message, sizeof(confirm_body_message),
              /*approve=*/is_approve, &contact)) {
        fsm_sendFailure(FailureType_Failure_SyntaxError,
                        _("Ethereum amount too large"));
        ethereum_signing_abort();
        return;
      }
    } else {
      recipient = msg->to.bytes;
      if (!layoutEthereumConfirmTx(recipient, msg->to.size, msg->value.bytes,
                                   msg->value.size, NULL, confirm_body_message,
                                   sizeof(confirm_body_message),
                                   /*approve=*/false, &contact)) {
        fsm_sendFailure(FailureType_Failure_SyntaxError,
                        _("Ethereum amount too large"));
        ethereum_signing_abort();
        return;
      }
    }
    bool is_transfer = msg->address_type == OutputAddressType_TRANSFER;
    const char* title;
    ButtonRequestType BRT;
    if (call_title) {
      title = call_title;
      BRT = ButtonRequestType_ButtonRequest_ConfirmOutput;
    } else if (is_approve) {
      title = "Approve";
      BRT = ButtonRequestType_ButtonRequest_ConfirmOutput;
    } else if (is_transfer) {
      title = "Transfer";
      BRT = ButtonRequestType_ButtonRequest_ConfirmTransferToAccount;
    } else {
      title = "Send";
      BRT = ButtonRequestType_ButtonRequest_ConfirmOutput;
    }
    /* A transfer's word is its amount: the contract names the token. */
    const bool deposit = order && !is_approve && wanchain_tx_type == 0 &&
                         msg->has_chain_id && msg->to.size == 20 &&
                         (data_total == 0 || token);
    /* Any other request whose contract is the deposit (calldata, a Wanchain
     * type) never pays it as signed, so it is refused. */
    if ((order && msg->to.size == 20 &&
         !((deposit
                ? contact_book_pay(token ? msg->to.bytes : NULL, token ? 20 : 0,
                                   token ? msg->data_initial_chunk.bytes + 36
                                         : msg->value.bytes,
                                   token ? 32 : msg->value.size)
                : contact_book_refuse()) &&
           contact_book_confirm_evm(chain_id,
                                    deposit ? recipient : msg->to.bytes))) ||
        // cppcheck-suppress knownConditionTrueFalse
        (!(deposit && contact_book_covered()) &&
         !confirm(BRT, title, "%s", confirm_body_message))) {
      contact_book_clear();
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      ethereum_signing_abort();
      return;
    }
    /* The label replaced the address on the screen above: show it too. */
    if (contact && recipient) {
      char raw[43] = "0x";
      ethereum_address_checksum(recipient, raw + 2, false, chain_id);
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Contact Address", "%s", raw)) {
        fsm_sendFailure(FailureType_Failure_ActionCancelled,
                        "Signing cancelled by user");
        ethereum_signing_abort();
        return;
      }
    }
    if (party && party == recipient &&
        !ethereum_vouchedOrAbort(&vouch_due, is_approve, party_name,
                                 named_by)) {
      return;
    }
  }
  /* A proof labels exactly one signing request. */
  contact_book_clear();

  memset(confirm_body_message, 0, sizeof(confirm_body_message));
  // An unknown token's transfer() or approve() (token == UnknownToken) was
  // reviewed above in full: contract, counterparty and base units.
  if (token == NULL && data_total > 0 && data_needs_confirm) {
    /* A host may not keep the selector or a Safe's operation off the review
     * by sending a tiny first chunk. AdvancedMode needs only the selector, as
     * does the signing pass of a root-signed ERC-7730 review: it starts with
     * that alone, and every byte must match the reviewed digest. A Safe exec's
     * `operation` is then read as it streams. A refusal, not a decline. */
    const bool replayed = certified->signing_pass && certified->root_signed &&
                          !certified->typed_data &&
                          certified->phase == ERC7730_WORKFLOW_CALLDATA;
    const uint32_t prefix = storage_isPolicyEnabled("AdvancedMode") || replayed
                                ? 4u
                                : ETHEREUM_UNVERIFIED_PREFIX;
    if (msg->data_initial_chunk.size <
        (data_total < prefix ? data_total : prefix)) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Data arrived in a shape the device will not sign"));
      ethereum_signing_abort();
      return;
    }
    /* Unrecognised contract data. With AdvancedMode off it takes a one-off
     * warning; a Safe DELEGATECALL is warned of in either mode. The answer
     * must be honoured (GH #433). */
    if (!(storage_isPolicyEnabled("AdvancedMode") ||
          ethereum_confirmUnverified(msg)) ||
        !ethereum_confirmDelegatecall(msg)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      ethereum_signing_abort();
      return;
    }

    /* The initial protobuf carries at most 1024 bytes, while data_total may be
     * much larger.  Showing that prefix as if it described the transaction
     * let a hostile host hide executable calldata in later EthereumTxAck
     * chunks.  Commit every chunk here and in ethereum_signing_txack(), then
     * require approval of the complete Keccak-256 before signing. */
    sha3_256_Init(&data_keccak_ctx);
    data_hash_pending = true;
  }

  if (is_approve) {
    token = NULL;
  }

  memset(confirm_body_message, 0, sizeof(confirm_body_message));
  const char* what =
      token ? _("the tokens")
      : is_approve || (call_title && msg->data_initial_chunk.size == 68)
          ? _("the approval change")
          : _("the request");
  if (!layoutEthereumFee(msg, what, fee_names_to, confirm_body_message,
                         sizeof(confirm_body_message))) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Ethereum fee too large"));
    ethereum_signing_abort();
    return;
  }
  char transaction_title[sizeof(deferred_fee_title)];
  ethereum_transactionTitle(msg, transaction_title, sizeof(transaction_title));
  if (signed_metadata_ur_pending() || safe_op_pending || native_safe_call) {
    /* Finish the streamed review before the final fee confirmation. */
    memcpy(deferred_fee_title, transaction_title, sizeof(deferred_fee_title));
    memcpy(deferred_fee_body, confirm_body_message, sizeof(deferred_fee_body));
    fee_confirm_deferred = true;
  } else if (!confirm(ButtonRequestType_ButtonRequest_SignTx, transaction_title,
                      "%s", confirm_body_message)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    "Signing cancelled by user");
    ethereum_signing_abort();
    return;
  }

  /* Stage 1: Calculate total RLP length */
  uint32_t rlp_length = 0;
  layoutProgress(_("Signing"), 0);

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    rlp_length += rlp_calculate_number_length(chain_id);
  }

  rlp_length +=
      rlp_calculate_length_stripped(msg->nonce.bytes, msg->nonce.size);
  if (msg->has_max_fee_per_gas) {
    rlp_length +=
        rlp_calculate_length_stripped(msg->max_priority_fee_per_gas.bytes,
                                      msg->max_priority_fee_per_gas.size);
    rlp_length += rlp_calculate_length_stripped(msg->max_fee_per_gas.bytes,
                                                msg->max_fee_per_gas.size);
  } else {
    rlp_length += rlp_calculate_length_stripped(msg->gas_price.bytes,
                                                msg->gas_price.size);
  }

  rlp_length +=
      rlp_calculate_length_stripped(msg->gas_limit.bytes, msg->gas_limit.size);
  rlp_length += rlp_calculate_length(msg->to.size, msg->to.bytes[0]);
  rlp_length +=
      rlp_calculate_length_stripped(msg->value.bytes, msg->value.size);
  rlp_length +=
      rlp_calculate_length(data_total, msg->data_initial_chunk.bytes[0]);

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    // access list size
    rlp_length +=
        1;  // c0, keepkey does not support >0 length access list at this time
  }

  if (wanchain_tx_type) {
    rlp_length += rlp_calculate_number_length(wanchain_tx_type);
  }

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_LEGACY) {
    // legacy EIP-155 replay protection
    if (chain_id) {
      rlp_length += rlp_calculate_number_length(chain_id);
      rlp_length += rlp_calculate_length(0, 0);
      rlp_length += rlp_calculate_length(0, 0);
    }
  }

  // Start the hash:
  // keccak256(0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
  // max_fee_per_gas,
  //           gas_limit, destination, amount, data, access_list]))

  // tx type should never be greater than one byte in length
  // https://github.com/ethereum/EIPs/blob/master/EIPS/eip-2718.md#transactiontype-only-goes-up-to-0x7f
  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    uint8_t datbuf[1] = {0x02};
    hash_data(datbuf, sizeof(datbuf));
  }

  layoutProgress(_("Signing"), 100);
  /* Stage 2: Store header fields */
  hash_rlp_list_length(rlp_length);

  if (wanchain_tx_type) {
    hash_rlp_number(wanchain_tx_type);
  }

  if (ethereum_tx_type == ETHEREUM_TX_TYPE_EIP_1559) {
    hash_rlp_number(chain_id);
  }

  hash_rlp_bytes_stripped(msg->nonce.bytes, msg->nonce.size);

  if (msg->has_max_fee_per_gas) {
    /* max_priority_fee_per_gas is a mandatory EIP-1559 field; when absent it
     * encodes as the empty integer (0x80). Stage 1 always counts it
     * (unconditionally, above), so Stage 2 must always hash it too -- guarding
     * on has_max_priority_fee_per_gas here would under-hash and leave the list
     * header over-declared (the same wrong-signer class this commit fixes).
     * .size is 0 when unset, which hash_rlp_bytes_stripped emits as 0x80. */
    hash_rlp_bytes_stripped(msg->max_priority_fee_per_gas.bytes,
                            msg->max_priority_fee_per_gas.size);
    hash_rlp_bytes_stripped(msg->max_fee_per_gas.bytes,
                            msg->max_fee_per_gas.size);
  } else {
    hash_rlp_bytes_stripped(msg->gas_price.bytes, msg->gas_price.size);
  }

  hash_rlp_bytes_stripped(msg->gas_limit.bytes, msg->gas_limit.size);
  hash_rlp_field(msg->to.bytes, msg->to.size); /* address: no strip */
  hash_rlp_bytes_stripped(msg->value.bytes, msg->value.size);
  hash_rlp_length(data_total, msg->data_initial_chunk.bytes[0]);
  memcpy(privkey, node->private_key, 32);
  data_left = data_total;
  signing_chunk(msg->data_initial_chunk.bytes, msg->data_initial_chunk.size);
}

void ethereum_signing_txack(EthereumTxAck* tx) {
  if (!ethereum_signing) {
    fsm_sendFailure(FailureType_Failure_UnexpectedMessage,
                    _("Not in Ethereum signing mode"));
    layoutHome();
    return;
  }

  if (tx->data_chunk.size > data_left) {
    fsm_sendFailure(FailureType_Failure_Other, _("Too much data"));
    ethereum_signing_abort();
    return;
  }

  if (data_left > 0 && (!tx->has_data_chunk || tx->data_chunk.size == 0)) {
    fsm_sendFailure(FailureType_Failure_Other, _("Empty data chunk received"));
    ethereum_signing_abort();
    return;
  }

  Erc7730Workflow* erc7730 = erc7730_workflow_state();
  if (erc7730->phase == ERC7730_WORKFLOW_CALLDATA &&
      erc7730_workflow_calldata_feed(erc7730, tx->data_chunk.bytes,
                                     tx->data_chunk.size) != ERC7730_ABI_OK) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("ERC-7730 calldata does not match definition"));
    ethereum_signing_abort();
    return;
  }
  /* A certified Uniswap call held since init: decoded at its last byte and
   * reviewed then. Refused, never downgraded (SRS R-1.4), as at init. */
  if (signed_metadata_ur_pending()) {
    if (!signed_metadata_ur_feed(tx->data_chunk.bytes, tx->data_chunk.size)) {
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Certified description invalid or not for this tx"));
      ethereum_signing_abort();
      return;
    }
    if (data_left == tx->data_chunk.size && !signed_metadata_confirm()) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      ethereum_signing_abort();
      return;
    }
  }

  signing_chunk(tx->data_chunk.bytes, tx->data_chunk.size);
}

void ethereum_signing_abort(void) {
  if (ethereum_signing) {
    memzero(privkey, sizeof(privkey));
    memzero(&keccak_ctx, sizeof(keccak_ctx));
    memzero(&msg_tx_request, sizeof(msg_tx_request));
    memzero(deferred_fee_title, sizeof(deferred_fee_title));
    memzero(deferred_fee_body, sizeof(deferred_fee_body));
    data_total = data_left = 0;
    if (native_safe_call) eip712_stream_abort();
    native_safe_call = false;
    signed_metadata_clear();
    signed_metadata_tokens_clear();
    data_hash_pending = false;
    fee_confirm_deferred = false;
    safe_op_pending = safe_op_nonzero = false;
    memzero(&data_keccak_ctx, sizeof(data_keccak_ctx));
    contact_book_clear();
    layoutHome();
    ethereum_signing = false;
  }
  if (erc7730_workflow_state()->phase != ERC7730_WORKFLOW_IDLE)
    erc7730_workflow_abort(erc7730_workflow_state());
}

/* Whether a signing flow is mid-flight. The clearsign metadata handlers
 * refuse to accept metadata once signing has started. */
bool ethereum_signing_isInProgress(void) { return ethereum_signing; }

static void ethereum_message_hash(const uint8_t* message, size_t message_len,
                                  uint8_t hash[32]) {
  struct SHA3_CTX ctx;
  uint8_t c;

  sha3_256_Init(&ctx);
  sha3_Update(&ctx, (const uint8_t *)"\x19" "Ethereum Signed Message:\n", 26);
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

void ethereum_message_sign(const EthereumSignMessage* msg, const HDNode* node,
                           EthereumMessageSignature* resp) {
  uint8_t hash[32];

  if (!hdnode_get_ethereum_pubkeyhash(node, resp->address.bytes)) {
    return;
  }
  resp->has_address = true;
  resp->address.size = 20;

  ethereum_message_hash(msg->message.bytes, msg->message.size, hash);

  uint8_t v;
  if (ecdsa_sign_digest(&secp256k1, node->private_key, hash,
                        resp->signature.bytes, &v, ethereum_is_canonic) != 0) {
    fsm_sendFailure(FailureType_Failure_Other, _("Signing failed"));
    return;
  }

  resp->has_signature = true;
  resp->signature.bytes[64] = 27 + v;
  resp->signature.size = 65;
  msg_write(MessageType_MessageType_EthereumMessageSignature, resp);
}

int ethereum_message_verify(const EthereumVerifyMessage* msg) {
  if (msg->signature.size != 65 || msg->address.size != 20) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Malformed data"));
    return 1;
  }

  uint8_t pubkey[65];
  uint8_t hash[32];

  ethereum_message_hash(msg->message.bytes, msg->message.size, hash);

  /* v should be 27, 28 but some implementations use 0,1.  We are
   * compatible with both.
   */
  uint8_t v = msg->signature.bytes[64];
  if (v >= 27) {
    v -= 27;
  }
  if (v >= 2 || ecdsa_recover_pub_from_sig(
                    &secp256k1, pubkey, msg->signature.bytes, hash, v) != 0) {
    return 2;
  }

  struct SHA3_CTX ctx;
  sha3_256_Init(&ctx);
  sha3_Update(&ctx, pubkey + 1, 64);
  keccak_Final(&ctx, hash);

  /* result are the least significant 160 bits */
  if (memcmp(msg->address.bytes, hash + 12, 20) != 0) {
    return 2;
  }
  return 0;
}

//
/*
 * EIP-712 hashes might have no message_hash if primaryType="EIP712Domain".
 * In this case, set has_message_hash=false.
 */
static void ethereum_typed_hash(const uint8_t domain_separator_hash[32],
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

static int eip712_sign(const uint8_t* ds_hash, const uint8_t* msg_hash,
                       bool has_msg_hash, const HDNode* node, uint8_t* v,
                       uint8_t* sig) {
  uint8_t hash[32] = {0};

  ethereum_typed_hash(ds_hash, msg_hash, has_msg_hash, hash);

  return ecdsa_sign_digest(&secp256k1, node->private_key, hash, sig, v,
                           ethereum_is_canonic);
}

void ethereum_typed_hash_sign(const EthereumSignTypedHash* msg,
                              const HDNode* node,
                              EthereumTypedDataSignature* resp) {
  /* Populate response-only fields after every confirmation. Emulator debug
   * requests (including screenshot capture) share msg_resp and can clear data
   * prepared before the confirmation callbacks complete. The address is
   * derived before signing, so a failure leaves no signature behind. */
  uint8_t pubkeyhash[20] = {0};
  if (!hdnode_get_ethereum_pubkeyhash(node, pubkeyhash)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Ethereum address derivation failed"));
    return;
  }
  uint8_t v = 0;
  if (0 != eip712_sign(msg->domain_separator_hash.bytes,
                       msg->message_hash.bytes, msg->has_message_hash, node, &v,
                       resp->signature.bytes)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("EIP-712 hash signing failed"));
    return;
  }

  resp->signature.bytes[64] = 27 + v;
  resp->signature.size = 65;
  resp->address[0] = '0';
  resp->address[1] = 'x';
  ethereum_address_checksum(pubkeyhash, resp->address + 2, false, 0);

  msg_write(MessageType_MessageType_EthereumTypedDataSignature, resp);
}

void failMessage(int err);

const char* failMsgReturn[] = {
    "EIP-712 general error",  //  3
    "EIP-712 user defined type name too long",
    "EIP-712 too many user defined types",
    "EIP-712 user defined type array name error",
    "EIP-712 invalid address string",
    "EIP-712 bytesN string overflow",
    "EIP-712 bytesN size error",
    "EIP-712 INT and UINT array parsing not implemented",
    "EIP-712 bytesN array parsing not implemented",
    "EIP-712 boolean array parsing not implemented",
    "EIP-712 not enough memory to parse message",  // 13
    "EIP-712 primaryType name error",
    "EIP-712 primaryType value error",
    "EIP-712 types property error",
    "EIP-712 typeS (typestring) property error",
    "EIP-712 domain property name error",
    "EIP-712 domain seperator hash must be calculated first",
    "EIP-712 message property name error",
    "EIP-712 primary type object error",
    "EIP-712 typeS not found in eip712types",
    "EIP-712 typeS name missing",  // 23
    "EIP-712 unused error 24",
    "EIP-712 pairs are NULL",
    "EIP-712 json pair type is not JSON_TEXT",
    "EIP-712 pair does not have a sibling",
    "EIP-712 typeType not encodable, possibly NULL",
    "EIP-712 pair value is NULL",
    "EIP-712 pair name is NULL",
    "EIP-712 typeType has no name in parseVals",
    "EIP-712 address string is NULL",
    "EIP-712 no value for type during walkVals",  // 33 (JSON_TYPE_WNOVAL)
};
/* One message per code GENERAL_ERROR..JSON_TYPE_WNOVAL, indexed err - 3, with
 * no NULL slot. USER_CANCELLED (== LAST_ERROR) is the one code above the table
 * and is handled before any lookup; a missing or extra entry would shift every
 * message after it. */
_Static_assert(sizeof(failMsgReturn) / sizeof(failMsgReturn[0]) ==
                   JSON_TYPE_WNOVAL - GENERAL_ERROR + 1,
               "failMsgReturn must cover GENERAL_ERROR..JSON_TYPE_WNOVAL");
_Static_assert(USER_CANCELLED == JSON_TYPE_WNOVAL + 1 &&
                   LAST_ERROR == USER_CANCELLED,
               "USER_CANCELLED must be the only code above the table");

void failMessage(int err) {
  if (USER_CANCELLED == err) {
    /* Not a parse failure: a typed-data review screen ended without a
       completed button hold, which is what confirm_helper() reports when the
       host sends Cancel or Initialize. Report it as a cancellation so the host
       does not read a refusal as a malformed message.

       USER_CANCELLED is LAST_ERROR, one ABOVE JSON_TYPE_WNOVAL, and has
       no failMsgReturn[] slot: the table is sized to JSON_TYPE_WNOVAL and
       indexed err - GENERAL_ERROR, so it has no NULL entry to dereference. This
       branch is therefore the only thing that names the code, and it also
       picks the FailureType. It must stay first. */
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("EIP-712 cancelled"));
    return;
  }
  if (err < GENERAL_ERROR || err > JSON_TYPE_WNOVAL) {
    // unknown error number
    fsm_sendFailure(FailureType_Failure_Other, _("EIP-712 unknown failure"));
  } else {
    fsm_sendFailure(FailureType_Failure_Other,
                    _(failMsgReturn[err - GENERAL_ERROR]));
  }
  return;
}

void e712_types_values(Ethereum712TypesValues* msg,
                       EthereumTypedDataSignature* resp, const HDNode* node) {
  int errRet = SUCCESS;
  json_t memTypes[JSON_OBJ_POOL_SIZE] = {0};
  json_t memVals[JSON_OBJ_POOL_SIZE] = {0};
  json_t memPType[4] = {0};
  json_t const* jsonT;
  json_t const* jsonV;
  json_t const* jsonPT;
  char* typesJsonStr;
  char* primaryTypeJsonStr;
  char* valuesJsonStr;
  json_t const* obTest;
  static uint8_t domainSeparatorHash[32] = {0};
  // cppcheck-suppress variableScope
  static uint8_t messageHash[32] = {0};
  static bool have_ds = false;

  typesJsonStr = msg->eip712types;
  primaryTypeJsonStr = msg->eip712primetype;
  valuesJsonStr = msg->eip712data;

  jsonT =
      json_create(typesJsonStr, memTypes, sizeof memTypes / sizeof *memTypes);
  jsonPT = json_create(primaryTypeJsonStr, memPType,
                       sizeof memPType / sizeof *memPType);
  jsonV = json_create(valuesJsonStr, memVals, sizeof memVals / sizeof *memVals);

  if (!jsonT) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("EIP-712 type property data error"));
    return;
  }
  if (!jsonPT) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("EIP-712 primaryType property data error"));
    return;
  }
  if (!jsonV) {
    fsm_sendFailure(FailureType_Failure_Other, _("EIP-712 values data error"));
    return;
  }

  if (msg->eip712typevals == 1) {
    // Compute domain seperator hash
    have_ds = false;
    memzero(domainSeparatorHash, 32);
    if ((int)SUCCESS != (errRet = encode(jsonT, jsonV, "EIP712Domain",
                                         resp->domain_separator_hash.bytes))) {
      failMessage(errRet);
      return;
    }
    have_ds = true;
    memcpy(domainSeparatorHash, resp->domain_separator_hash.bytes, 32);
    resp->has_domain_separator_hash = true;
    resp->domain_separator_hash.size = 32;
    resp->has_msg_hash = false;

  } else {
    if (!have_ds) {
      failMessage(MSG_NO_DS);
      return;
    }
    if (NULL == (obTest = json_getProperty(jsonPT, "primaryType"))) {
      failMessage(JSON_PTYPENAMEERR);
      return;
    }
    if (json_getType(obTest) != JSON_TEXT) {
      failMessage(JSON_PTYPEVALERR);
      return;
    }
    const char* primeType;
    if (0 == (primeType = json_getValue(obTest)) || primeType[0] == '\0') {
      failMessage(JSON_PTYPEVALERR);
      return;
    }
    if (!confirm_bytes(ButtonRequestType_ButtonRequest_Other,
                       "EIP-712 Primary Type", (const uint8_t*)primeType,
                       strlen(primeType))) {
      failMessage(USER_CANCELLED);
      memzero(domainSeparatorHash, 32);
      have_ds = false;
      return;
    }
    if (!ethereum_eip712_is_domain_primary_type(
            primeType)) {  // domain-only signatures have no message hash
      errRet = encode(jsonT, jsonV, primeType, resp->message_hash.bytes);
      if (!(SUCCESS == errRet || NULL_MSG_HASH == errRet)) {
        failMessage(errRet);
        return;
      }
    } else {
      errRet = NULL_MSG_HASH;
    }

    if (NULL_MSG_HASH == errRet) {
      resp->has_message_hash = false;
      resp->has_msg_hash = false;
    } else {
      memcpy(messageHash, resp->message_hash.bytes, 32);
      resp->has_message_hash = true;
      resp->message_hash.size = 32;
      resp->has_msg_hash = true;
    }
    memcpy(resp->domain_separator_hash.bytes, domainSeparatorHash, 32);
    resp->has_domain_separator_hash = true;
    resp->domain_separator_hash.size = 32;

    /* Derive the signer into a local for the confirmation text. resp->address
     * is deliberately not written until after the last confirmation (debug-link
     * reads reuse msg_resp and clear anything staged before the confirm
     * callbacks finish), and RESP_INIT memset it to "" -- so naming
     * resp->address here would render "Sign with address ?" and disclose
     * nothing at the one screen that has to carry the disclosure. */
    char signer_address[43] = "0x";
    uint8_t signer_pubkeyhash[20] = {0};
    if (!hdnode_get_ethereum_pubkeyhash(node, signer_pubkeyhash)) {
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Ethereum address derivation failed"));
      memzero(domainSeparatorHash, 32);
      memzero(messageHash, 32);
      have_ds = false;
      return;
    }
    ethereum_address_checksum(signer_pubkeyhash, signer_address + 2, false, 0);

    // Every screen shown while parsing the typed data is a review(), which
    // cannot express refusal. Take one real confirmation before producing a
    // signature so a host cannot obtain one without a button press.
    if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Sign Typed Data",
                 "Sign with address %s?", signer_address)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      "Signing cancelled by user");
      memzero(domainSeparatorHash, 32);
      memzero(messageHash, 32);
      have_ds = false;
      return;
    }

    uint8_t v = 0;
    if (0 != eip712_sign(domainSeparatorHash, messageHash, resp->has_msg_hash,
                         node, &v, resp->signature.bytes)) {
      fsm_sendFailure(FailureType_Failure_Other,
                      _("EIP-712 typed hash signing failed"));
      return;
    }

    resp->signature.bytes[64] = 27 + v;
    resp->signature.size = 65;

    memzero(domainSeparatorHash, 32);
    memzero(messageHash, 32);
    have_ds = false;
  }

  /* Debug-link reads during confirmation reuse msg_resp, so populate the
   * returned address only after the final confirmation has completed. */
  uint8_t pubkeyhash[20] = {0};
  if (!hdnode_get_ethereum_pubkeyhash(node, pubkeyhash)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Ethereum address derivation failed"));
    return;
  }
  resp->address[0] = '0';
  resp->address[1] = 'x';
  ethereum_address_checksum(pubkeyhash, resp->address + 2, false, 0);

  msg_write(MessageType_MessageType_EthereumTypedDataSignature, resp);
}
