/*
 * This file is part of the Keepkey project.
 *
 * Copyright (C) 2021 Shapeshift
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

#include "keepkey/firmware/thorchain.h"
#include "keepkey/firmware/mayachain.h"
#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/util.h"
#include "keepkey/firmware/home_sm.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/firmware/tendermint.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/segwit_addr.h"

#include <stdbool.h>
#include <string.h>
#include <time.h>

bool thorchain_isValidDenom(const char* denom) {
  return tendermint_isValidDenom(denom);
}

bool thorchain_isValidAsset(const char* asset) {
  return tendermint_isValidAsset(asset);
}

static CONFIDENTIAL HDNode node;
static SHA256_CTX ctx;
static bool initialized;
static bool has_message;
static uint32_t msgs_remaining;
static ThorchainSignTx msg;
static bool testnet;

const ThorchainSignTx* thorchain_getThorchainSignTx(void) { return &msg; }

bool thorchain_formatAmount(uint64_t amount, const char* asset, char* out,
                            size_t out_len) {
  if (!tendermint_validateSafeText(asset) || !out || out_len == 0) return false;

  char suffix[THORCHAIN_ASSET_SUFFIX_LEN + 2];
  const int suffix_len = snprintf(suffix, sizeof(suffix), " %s", asset);
  if (suffix_len <= 0 || (size_t)suffix_len >= sizeof(suffix)) return false;

  return bn_format_uint64(amount, NULL, suffix, 8, 0, false, out, out_len) != 0;
}

bool thorchain_signTxInit(const HDNode* _node, const ThorchainSignTx* _msg) {
  thorchain_signAbort();
  /* Validate the envelope before any of it is hashed, the way
     osmosis_signTxInit() does. msg_count drives the msgs_remaining countdown,
     so an absent or zero count would underflow on the first approved message
     and the session would never finish; chain_id is both serialized into the
     sign doc and printed on the final approval sentence, so it has to be safe
     text before either use. */
  if (!_node || !_msg || !_msg->has_msg_count || _msg->msg_count == 0 ||
      !_msg->has_chain_id || !tendermint_validateSafeText(_msg->chain_id)) {
    return false;
  }

  msgs_remaining = _msg->msg_count;
  testnet = false;

  if (_msg->has_testnet) {
    testnet = _msg->testnet;
  }

  memzero(&node, sizeof(node));
  memcpy(&node, _node, sizeof(node));
  memcpy(&msg, _msg, sizeof(msg));

  bool success = true;
  char buffer[64 + 1];

  sha256_Init(&ctx);

  // Each segment guaranteed to be less than or equal to 64 bytes
  // 19 + ^20 + 1 = ^40
  if (!tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                           "{\"account_number\":\"%" PRIu64 "\"",
                           msg.account_number))
    return false;

  // <escape chain_id>
  const char* const chainid_prefix = ",\"chain_id\":\"";
  sha256_Update(&ctx, (uint8_t*)chainid_prefix, strlen(chainid_prefix));
  tendermint_sha256UpdateEscaped(&ctx, msg.chain_id, strlen(msg.chain_id));

  // 30 + ^10 + 19 = ^59
  success &=
      tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                          "\",\"fee\":{\"amount\":[{\"amount\":\"%" PRIu32
                          "\",\"denom\":\"rune\"}]",
                          msg.fee_amount);

  // 8 + ^10 + 2 = ^20
  success &= tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                                 ",\"gas\":\"%" PRIu32 "\"}", msg.gas);

  // <escape memo>
  const char* const memo_prefix = ",\"memo\":\"";
  sha256_Update(&ctx, (uint8_t*)memo_prefix, strlen(memo_prefix));
  if (msg.has_memo) {
    tendermint_sha256UpdateEscaped(&ctx, msg.memo, strlen(msg.memo));
  }

  // 10
  sha256_Update(&ctx, (uint8_t*)"\",\"msgs\":[", 10);

  /* Only arm the session once the prologue actually hashed: a half-written
     sign doc must not accept messages. */
  if (!success) {
    thorchain_signAbort();
    return false;
  }
  initialized = true;
  return true;
}

bool thorchain_signTxUpdateMsgSend(const uint64_t amount,
                                   const char* to_address, const char* denom) {
  if (!initialized || msgs_remaining == 0) return false;

  const char mainnetp[] = "thor";
  const char testnetp[] = "tthor";
  const char* pfix;
  char buffer[64 + 1];

  char from_address[46];

  pfix = mainnetp;
  if (testnet) {
    pfix = testnetp;
  }

  /* Validate the recipient against THIS network's prefix and the 20-byte
     account length, before it reaches the bare "%s" JSON serialization below.
     This used to be a bare bech32_decode() into hrp[45]/decoded[38], which
     both overflowed on host-chosen input and checked neither the network nor
     the payload length -- so a wrong-chain address, a module or operator
     address, or a punctuation-bearing HRP all passed straight into the signed
     document. Select the prefix first so there is something to check against.
   */
  if (!tendermint_validateBech32Address(to_address, pfix)) {
    return false;
  }

  if (!tendermint_getAddress(&node, pfix, from_address)) {
    return false;
  }

  // Default to "rune" for backward compatibility; validate all non-default
  // denoms
  const char* coin_denom = (denom && denom[0]) ? denom : "rune";
  if (!thorchain_isValidDenom(coin_denom)) {
    return false;
  }

  /* msgs[] elements are comma-separated; without this the second approved
     message concatenates onto the first and the signature covers non-JSON.
     Same shape as binance.c and osmosis.c on this head. */
  if (has_message) {
    sha256_Update(&ctx, (uint8_t*)",", 1);
  }

  bool success = true;

  const char* const prelude = "{\"type\":\"thorchain/MsgSend\",\"value\":{";
  sha256_Update(&ctx, (uint8_t*)prelude, strlen(prelude));

  // Write amount prefix: 21 + ^20 = ^41
  success &= tendermint_snprintf(
      &ctx, buffer, sizeof(buffer),
      "\"amount\":[{\"amount\":\"%" PRIu64 "\",\"denom\":\"", amount);
  // Use escaping as defense-in-depth; valid denoms have no escapable chars
  tendermint_sha256UpdateEscaped(&ctx, coin_denom, strlen(coin_denom));
  // Close coins array: 3 bytes
  sha256_Update(&ctx, (uint8_t*)"\"}]", 3);

  // 17 + 45 + 1 = 63
  success &= tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                                 ",\"from_address\":\"%s\"", from_address);

  // 15 + 45 + 3 = 63
  success &= tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                                 ",\"to_address\":\"%s\"}}", to_address);

  if (success) has_message = true;
  msgs_remaining--;
  return success;
}

bool thorchain_signTxUpdateMsgDeposit(const ThorchainMsgDeposit* depmsg) {
  if (!initialized || msgs_remaining == 0) return false;

  const char* const signer_prefix = testnet ? "tthor" : "thor";
  if (!depmsg || !depmsg->has_asset || !thorchain_isValidAsset(depmsg->asset) ||
      !depmsg->has_signer ||
      !tendermint_validateBech32Address(depmsg->signer, signer_prefix)) {
    return false;
  }

  char buffer[64 + 1];

  // See the MsgSend path: msgs[] elements need the separator.
  if (has_message) {
    sha256_Update(&ctx, (uint8_t*)",", 1);
  }

  bool success = true;

  const char* const prelude = "{\"type\":\"thorchain/MsgDeposit\",\"value\":{";
  sha256_Update(&ctx, (uint8_t*)prelude, strlen(prelude));

  // 20 + ^20 + 1 = ^41
  success &= tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                                 "\"coins\":[{\"amount\":\"%" PRIu64 "\"",
                                 depmsg->amount);

  // Use escaping as defense-in-depth; valid assets have no escapable chars
  const char* const asset_prefix = ",\"asset\":\"";
  sha256_Update(&ctx, (uint8_t*)asset_prefix, strlen(asset_prefix));
  tendermint_sha256UpdateEscaped(&ctx, depmsg->asset, strlen(depmsg->asset));
  sha256_Update(&ctx, (uint8_t*)"\"}]", 3);

  // <escape memo>
  const char* const memo_prefix = ",\"memo\":\"";
  sha256_Update(&ctx, (uint8_t*)memo_prefix, strlen(memo_prefix));
  tendermint_sha256UpdateEscaped(&ctx, depmsg->memo, strlen(depmsg->memo));

  // 17 + 45 + 1 = 63
  success &= tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                                 "\",\"signer\":\"%s\"}}", depmsg->signer);

  if (success) has_message = true;
  msgs_remaining--;
  return success;
}

bool thorchain_signTxFinalize(uint8_t* public_key, uint8_t* signature) {
  char buffer[64 + 1];

  // 16 + ^20 = ^36
  if (!tendermint_snprintf(&ctx, buffer, sizeof(buffer),
                           "],\"sequence\":\"%" PRIu64 "\"}", msg.sequence))
    return false;

  hdnode_fill_public_key(&node);
  memcpy(public_key, node.public_key, 33);

  uint8_t hash[SHA256_DIGEST_LENGTH];
  sha256_Final(&ctx, hash);
  return ecdsa_sign_digest(&secp256k1, node.private_key, hash, signature, NULL,
                           NULL) == 0;
}

/* The account this session's key signs as.
 *
 * MsgDeposit's `signer` is serialized verbatim as the message authority, so a
 * merely well-formed thor/maya address let the device sign a document for an
 * account it cannot represent -- and the confirmation labels that address as
 * though it were a destination. There is exactly one authority a session can
 * act as; require the host to name it. */
bool thorchain_addressIsSigner(const char* address) {
  if (!initialized || !address) return false;

  char expected[46] = {0};
  if (!tendermint_getAddress(&node, testnet ? "tthor" : "thor", expected))
    return false;
  return strcmp(address, expected) == 0;
}

bool thorchain_signingIsInited(void) { return initialized; }

/* msgs_remaining == 0 alone is also the pre-init state, so require that at
   least one message actually hashed before the sign doc can be finalized. */
bool thorchain_signingIsFinished(void) {
  return msgs_remaining == 0 && has_message;
}

void thorchain_signAbort(void) {
  initialized = false;
  has_message = false;
  msgs_remaining = 0;
  memzero(&msg, sizeof(msg));
  memzero(&node, sizeof(node));
}

/* Page the COMPLETE raw memo so nothing is truncated behind confirm()'s body
 * budget. THORChain memos are ASCII; a non-printable byte gets a hex page so
 * even a malformed memo is fully disclosed rather than hidden. Shared with the
 * MAYA path (mayachain memos use the same grammar) and the native signing
 * handlers, which page this as the authoritative disclosure after any
 * best-effort structured summary. */
bool thorchain_confirm_full_memo(const char* title, const char* memo,
                                 size_t len) {
  return confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                       (const uint8_t*)memo, len);
}

/* Validate the chain/asset separator before the positional parser labels
 * fields. Empty colon-delimited fields remain meaningful and supported. */
static bool thorchain_memo_has_canonical_separators(const char* memo,
                                                    size_t size) {
  /* The grammar requires OP:CHAIN.ASSET. Dots in later positional fields are
   * data (for example the THOR.RUNE asymmetric-withdrawal selector), so they
   * must not be confused with the one separator required in field 1. */
  if (!memo || size == 0) return false;

  size_t field = 0;
  size_t dots_in_asset_field = 0;
  bool has_chain = false;
  bool has_asset = false;

  for (size_t i = 0; i < size; i++) {
    if (memo[i] == ':') {
      field++;
      continue;
    }
    if (field != 1) continue;
    if (memo[i] == '.')
      dots_in_asset_field++;
    else if (dots_in_asset_field == 0)
      has_chain = true;
    else
      has_asset = true;
  }

  return dots_in_asset_field == 1 && has_chain && has_asset;
}

static bool thorchain_memo_is_structured_text(const char* memo, size_t size) {
  if (!memo || size == 0) return false;

  for (size_t i = 0; i < size; i++) {
    const unsigned char c = (unsigned char)memo[i];
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

static bool thorchain_parse_bps(const char* text, uint16_t* bps) {
  if (!text || !bps || text[0] == '\0') return false;
  if (text[0] == '0' && text[1] != '\0') return false;

  uint32_t value = 0;
  for (const char* p = text; *p; p++) {
    if (*p < '0' || *p > '9') return false;
    const uint32_t digit = (uint32_t)(*p - '0');
    if (value > (10000u - digit) / 10u) return false;
    value = value * 10u + digit;
  }

  *bps = (uint16_t)value;
  return true;
}

/* Render a swap memo's limit in units of the output asset. THORChain
 * states every asset's amount in 1e8 units, so "6074" swapping to BTC.BTC is
 * 0.00006074 BTC. Only a canonical decimal integer is rendered; anything else
 * returns false and the caller shows the raw text. Outputs on the MAYA chain
 * are never rendered: CACAO uses 1e10, and the BTC OP_RETURN caller cannot
 * tell a Maya memo from a THORChain one. */
static bool thorchain_formatLimit(const char* limit, const char* chain,
                                  const char* asset, char* out, size_t out_len,
                                  const char* agg) {
  if (!limit || !chain || !asset || limit[0] == '\0') return false;
  if (strlen(chain) == 4 && (chain[0] | 0x20) == 'm' &&
      (chain[1] | 0x20) == 'a' && (chain[2] | 0x20) == 'y' &&
      (chain[3] | 0x20) == 'a') {
    return false;
  }
  if (limit[0] == '0' && limit[1] != '\0') return false;

  uint64_t value = 0;
  for (const char* p = limit; *p; p++) {
    if (*p < '0' || *p > '9') return false;
    const uint64_t digit = (uint64_t)(*p - '0');
    if (value > (UINT64_MAX - digit) / 10u) return false;
    value = value * 10u + digit;
  }

  int n;
  if (value == 0) {
    n = snprintf(out, out_len,
                 agg ? "Intermediate min 0" : "No minimum output (limit 0)");
  } else {
    /* CHAIN.SYMBOL, without a token's contract suffix: the asset screen just
     * before this one already showed the full asset. */
    const char* dash = strchr(asset, '-');
    const size_t chain_len = strlen(chain);
    const size_t sym_len = dash ? (size_t)(dash - asset) : strlen(asset);
    char ticker[THORCHAIN_ASSET_SUFFIX_LEN + 1];
    if (sym_len == 0 || chain_len + 1 + sym_len >= sizeof(ticker)) {
      return false;
    }
    memcpy(ticker, chain, chain_len);
    ticker[chain_len] = '.';
    memcpy(ticker + chain_len + 1, asset, sym_len);
    ticker[chain_len + 1 + sym_len] = '\0';

    char amount[48];
    if (!thorchain_formatAmount(value, ticker, amount, sizeof(amount))) {
      return false;
    }
    n = snprintf(out, out_len, agg ? "Intermediate min %s" : "Swap limit %s",
                 amount);
  }
  return n > 0 && (size_t)n < out_len;
}

static ThorchainMemoResult parse_memo(const char* swapStr, size_t size,
                                      bool known_thor) {
  /*
    Input: swapStr is candidate thorchain data
           size is the size of swapStr (<= 256)
    Memos should be of the form:
    transaction:chain.ticker-id:destination:limit:affiliate:fee_bps
                ^^^^^^^^^^^^^^----------asset

    So, swap USDT to dest address 0x41e55..., limit 420, affiliate "kk"
    skimming 75 basis points:
    SWAP:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7:0x41e5560054824ea6b0732e656e3ad64e20e94e45:420:kk:75

    Swap transactions can be indicated by "SWAP" or "s" or "="

    Fields are split on ':' PRESERVING empty fields so a blank field (e.g.
    an empty limit in "=:ETH.ETH:0xdest::kk:75") can never shift a later
    field (e.g. the affiliate) into an earlier display slot.
  */

  /* Up to 9 fields for a DEX-aggregator swap
   * (SWAP:ASSET:DEST:LIM:AFFILIATE:FEE:AGGREGATOR:FINALTOKEN:MINOUT); the 10th
   * slot lets us detect (and reject) a memo with more fields than any known
   * grammar rather than silently merging the tail into a displayed field. */
  char* fields[10] = {NULL, NULL, NULL, NULL, NULL,
                      NULL, NULL, NULL, NULL, NULL};
  /* Memos are documented/accepted up to 256 bytes; memoBuf reserves one
   * extra byte so a full 256-byte memo still leaves a guaranteed NUL
   * terminator, instead of the copy silently dropping its last byte. */
  enum { MEMO_MAX = 256 };
  char memoBuf[MEMO_MAX + 1];
  size_t nfields, i;
  char *chain, *asset;

  // check if memo data is recognized

  if (size > MEMO_MAX || !thorchain_memo_is_structured_text(swapStr, size) ||
      !thorchain_memo_has_canonical_separators(swapStr, size)) {
    return THORCHAIN_MEMO_UNPARSED;
  }
  memzero(memoBuf, sizeof(memoBuf));
  /* size is a byte count, not necessarily including a NUL: the BTC
   * OP_RETURN caller passes raw memo bytes with no terminator. strlcpy
   * would copy only size-1 bytes and silently drop the memo's last
   * character (turning an affiliate fee of "75" bps into "7"). Copy the
   * bytes exactly (size <= MEMO_MAX < sizeof(memoBuf), so this never
   * overflows and always leaves at least one zeroed terminator byte);
   * the zeroed buffer provides termination. */
  memcpy(memoBuf, swapStr, size);

  /* The field split below treats memoBuf as a C string, so it stops at the
     first NUL -- but `size` bytes were copied and ALL of them are covered by
     the signature. A memo such as "=:ETH.ETH:<dest>:0\0:affiliate:75" would
     parse and confirm as if it ended at the zero byte while the suffix stayed
     in the signed calldata. The EVM caller passes the true ABI length, so
     those bytes are real.

     Reject ANY NUL inside the declared length, including a trailing one. A
     length word that does not describe its own content is a non-canonical
     encoding, and is not made trustworthy by the bytes it misdescribes
     happening to be zero. The caller's UNPARSED path discloses the raw bytes
     with a length-aware writer, so nothing is lost by refusing to parse. */
  for (i = 0; i < size; i++) {
    if (memoBuf[i] == '\0') return THORCHAIN_MEMO_UNPARSED;
  }

  // Split on ':', keeping empty fields
  nfields = 0;
  fields[nfields++] = memoBuf;
  for (i = 0; memoBuf[i] != '\0' && nfields < 10; i++) {
    if (memoBuf[i] == ':') {
      memoBuf[i] = '\0';
      fields[nfields++] = &memoBuf[i + 1];
    }
  }

  if (nfields < 2) {
    // Must have at least transaction and chain.asset. If not, just confirm
    // data
    return THORCHAIN_MEMO_UNPARSED;
  }

  // Split chain.asset at the first '.'
  chain = fields[1];
  asset = strchr(chain, '.');
  if (asset == NULL) {
    // No chain.asset pair; not recognizable thorchain data, just confirm data
    return THORCHAIN_MEMO_UNPARSED;
  }
  *asset = '\0';
  asset++;

  // Check for swap
  if (strcmp(fields[0], "SWAP") == 0 || strcmp(fields[0], "s") == 0 ||
      strcmp(fields[0], "=") == 0) {
    /* Aggregator outbound memo: field 8 is MinAmountOut|OUTBOUND_MEMO, and
     * everything after '|' is forwarded to the outbound contract. That suffix
     * can itself contain ':' which our ':'-split would scatter (or overflow
     * past field 9), so a single confirm could truncate it. When a '|' is
     * present, skip structured field display and page the COMPLETE raw memo so
     * every signed byte is shown. */
    if (memchr(swapStr, '|', size) != NULL) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Thorchain swap", "Confirm swap asset %s\n on chain %s",
                   asset, chain)) {
        return THORCHAIN_MEMO_CANCELLED;
      }
      return thorchain_confirm_full_memo("Swap memo", swapStr, size)
                 ? THORCHAIN_MEMO_CONFIRMED
                 : THORCHAIN_MEMO_CANCELLED;
    }
    char* refund = nfields > 2 ? strchr(fields[2], '/') : NULL;
    if (refund) *refund++ = 0;
    const char* dest = nfields > 2 ? fields[2] : "";
    const char* limit = nfields > 3 ? fields[3] : "";
    const char* affiliate =
        (nfields > 4 && fields[4][0] != '\0') ? fields[4] : NULL;
    if (!known_thor && affiliate && strchr(affiliate, '/'))
      return THORCHAIN_MEMO_UNPARSED;
    const bool has_fee = (nfields > 5 && fields[5][0] != '\0');
    const char* fee_bps = has_fee ? fields[5] : "unspecified";
    uint16_t parsed_fee_bps = 0;
    if (has_fee && !thorchain_parse_bps(fee_bps, &parsed_fee_bps)) {
      return THORCHAIN_MEMO_UNPARSED;
    }
    /* DEX-aggregator swap-out fields — all router-executed, so all displayed.
     */
    const char* agg_addr =
        (nfields > 6 && fields[6][0] != '\0') ? fields[6] : NULL;
    const char* final_token =
        (nfields > 7 && fields[7][0] != '\0') ? fields[7] : NULL;
    const char* min_out =
        (nfields > 8 && fields[8][0] != '\0') ? fields[8] : NULL;

    /* Refuse only genuinely-unknown structure — more fields than any THORChain
     * swap grammar defines (>9), which we cannot label and must not hide. */
    if (nfields > 9) {
      return THORCHAIN_MEMO_UNPARSED;
    }

    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "Confirm swap asset %s\n on chain %s", asset,
                 chain)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "%s%s",
                 nfields <= 2
                     ? "Destination field omitted"
                     : (*dest ? "Confirm to " : "Destination field empty"),
                 dest)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    if (refund && !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Thorchain swap", "Refund to %s", refund))
      return THORCHAIN_MEMO_CANCELLED;
    /* A plain decimal limit is an amount of the output asset in THORChain's
     * 1e8 units: show it as one. Anything else (streaming "LIM/INT/QTY",
     * scientific notation, an empty field) is shown verbatim as before. */
    char buf[64];
    const bool ok =
        thorchain_formatLimit(limit, chain, asset, buf, sizeof(buf), agg_addr)
            ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                      "Thorchain swap", "%s", buf)
            : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                      "Thorchain swap", "%s%s",
                      nfields <= 3
                          ? "Limit field omitted"
                          : (*limit ? "Confirm limit " : "Limit field empty"),
                      limit);
    if (!ok) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    /* Never hide the affiliate fee skim. Gated on EITHER field being present,
     * not on the affiliate alone: a memo may carry a fee with an empty
     * affiliate slot ("=:ETH.ETH:0xdest:0::75"), and those bytes are inside
     * the signed length whether or not the slot naming their recipient is
     * filled in. Showing the fee against "(none given)" discloses what is
     * actually signed; skipping the screen discloses nothing. */
    if (affiliate != NULL || has_fee) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Thorchain swap", "Affiliate fee %s bps%s to %s", fee_bps,
                   affiliate && strchr(affiliate, '/') ? " each" : "",
                   affiliate ? affiliate : "(none given)")) {
        return THORCHAIN_MEMO_CANCELLED;
      }
    }
    // DEX-aggregator routing: the router forwards the output through this
    // aggregator to a final token, so both must be visible.
    if (agg_addr != NULL &&
        !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "DEX aggregator %s", agg_addr)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    if (final_token != NULL &&
        !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "Final token %s", final_token)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    if (min_out != NULL &&
        !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "Raw DEX min %s", min_out)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    return THORCHAIN_MEMO_CONFIRMED;
  }

  // Check for add liquidity
  else if (strcmp(fields[0], "ADD") == 0 || strcmp(fields[0], "a") == 0 ||
           strcmp(fields[0], "+") == 0) {
    // ADD:POOL:PAIREDADDR:AFFILIATE:FEE — paired address, affiliate and fee are
    // all optional but router-executed, so none may be hidden.
    const char* pool = (nfields > 2 && fields[2][0] != '\0') ? fields[2] : NULL;
    const char* affiliate =
        (nfields > 3 && fields[3][0] != '\0') ? fields[3] : NULL;
    if (!known_thor && affiliate && strchr(affiliate, '/'))
      return THORCHAIN_MEMO_UNPARSED;
    const bool has_fee = (nfields > 4 && fields[4][0] != '\0');
    const char* fee_bps = has_fee ? fields[4] : "unspecified";
    uint16_t parsed_fee_bps = 0;
    if (has_fee && !thorchain_parse_bps(fee_bps, &parsed_fee_bps)) {
      return THORCHAIN_MEMO_UNPARSED;
    }

    /* ADD grammar defines at most 5 fields; more than that is structure we
     * cannot label and must not sign hidden, so refuse it. */
    if (nfields > 5) {
      return THORCHAIN_MEMO_UNPARSED;
    }

    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain add liquidity",
                 "Confirm add asset %s\n on chain %s pool", asset, chain)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    if (pool != NULL) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Thorchain add liquidity", "Paired address %s", pool)) {
        return THORCHAIN_MEMO_CANCELLED;
      }
    }
    /* Same as the SWAP branch: a fee in an otherwise-unnamed affiliate slot
     * is still signed, so it is still shown. */
    if (affiliate != NULL || has_fee) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Thorchain add liquidity", "Affiliate fee %s bps to %s",
                   fee_bps, affiliate ? affiliate : "(none given)")) {
        return THORCHAIN_MEMO_CANCELLED;
      }
    }
    return THORCHAIN_MEMO_CONFIRMED;
  }

  // Check for withdraw liquidity
  else if (strcmp(fields[0], "WITHDRAW") == 0 || strcmp(fields[0], "wd") == 0 ||
           strcmp(fields[0], "-") == 0) {
    if (nfields < 3 || fields[2][0] == '\0') {
      return THORCHAIN_MEMO_UNPARSED;  // malformed memo
    }
    /* WD:POOL:BPS[:ASSET] — refuse only genuinely-unknown structure (>4
     * fields), mirroring the SWAP (>9) and ADD (>5) caps. */
    if (nfields > 4) {
      return THORCHAIN_MEMO_UNPARSED;
    }

    /* BPS rendered with integer math: snprintf is the integer-only sniprintf
     * on the device, so no float formats. Negative BPS is a malformed memo. */
    uint16_t bps = 0;
    if (!thorchain_parse_bps(fields[2], &bps)) {
      return THORCHAIN_MEMO_UNPARSED;
    }
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain withdraw liquidity",
                 "Confirm withdraw %u.%02u%% of asset %s on chain %s",
                 (unsigned)(bps / 100u), (unsigned)(bps % 100u), asset,
                 chain)) {
      return THORCHAIN_MEMO_CANCELLED;
    }
    /* Field 4 is the ASYMMETRIC-withdrawal asset selector: WD:POOL:BPS:ASSET
     * pays the whole withdrawal out single-sided in ASSET instead of the
     * symmetric split. It directs money, so it must never sign unseen —
     * otherwise the screens for the asymmetric form are identical to the
     * symmetric one. */
    if (nfields > 3 && fields[3][0] != '\0') {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Thorchain withdraw liquidity",
                   "Withdraw single-sided as %s", fields[3])) {
        return THORCHAIN_MEMO_CANCELLED;
      }
    }
    return THORCHAIN_MEMO_CONFIRMED;

  } else {
    // Just confirm whatever coin data if no thorchain intention data parsable
    return THORCHAIN_MEMO_UNPARSED;
  }
}

ThorchainMemoResult thorchain_parseConfirmMemo(const char* swapStr,
                                               size_t size) {
  return parse_memo(swapStr, size, true);
}

ThorchainMemoResult thorchain_parseConfirmAnyMemo(const char* memo,
                                                  size_t size) {
  if (!memo || !size || size > 256) return THORCHAIN_MEMO_UNPARSED;
  const bool swap = strchr("Ss=", *memo), add = strchr("Aa+", *memo);
  bool maya = false, thor = false;
  for (size_t i = 0, f = 0; i + 5 < size; i++) {
    if (swap && memo[i] == '|') break;
    if (memo[i] != ':' && !(swap && f == 2 && memo[i] == '/')) continue;
    f += memo[i] == ':';
    const char* p = memo + i + 1;
    if (f == 1 || (swap ? f == 7 : !add && f == 3)) {
      maya |= mayachain_memoIsMayaOnly(memo + i, size - i);
      thor |= !strncasecmp(p, "THOR.", 5);
    }
    /* A name, or another chain's address, may begin like one of these: only
     * a checksummed account address of the network is evidence. */
    size_t n = 0;
    while (i + 1 + n < size && !strchr(":/|", p[n])) n++;
    // Account addresses have 39 characters after the network prefix.
    if ((n == 43 || n == 44) && (swap ? f == 2 || f == 4 || f == 6 || f == 7
                                      : add && (f == 2 || f == 3))) {
      char address[45];
      memcpy(address, p, n);
      address[n] = '\0';
      maya |=
          tendermint_validateBech32Address(address, n == 43 ? "maya" : "smaya");
      thor |=
          tendermint_validateBech32Address(address, n == 43 ? "thor" : "tthor");
    }
  }
  if (maya && thor) return THORCHAIN_MEMO_UNPARSED;
  if (!maya) {
    return parse_memo(memo, size, false);
  }
  switch (mayachain_parseConfirmMemo(memo, size)) {
    case MAYACHAIN_MEMO_CONFIRMED:
      return THORCHAIN_MEMO_CONFIRMED;
    case MAYACHAIN_MEMO_CANCELLED:
      return THORCHAIN_MEMO_CANCELLED;
    default:
      return THORCHAIN_MEMO_UNPARSED;
  }
}
