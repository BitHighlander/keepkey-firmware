/*
 * This file is part of the TREZOR project.
 *
 * Copyright (C) 2014 Pavol Rusnak <stick@satoshilabs.com>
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

#include "keepkey/firmware/coins.h"

#include "keepkey/board/util.h"

#include <inttypes.h>
#include <string.h>
#include <stdio.h>

#define SECP256K1_STRING "secp256k1"
#define ED25519_BLAKE2B_NANO_STRING "ed25519-blake2b-nano"

/* Enforce wire bounds at compilation; a name, an address type or a
 * decimal count must never silently truncate in the compact table. */
#define FITS(field, value)                                       \
  _Static_assert(sizeof(value) <= sizeof(((CoinType*)0)->field), \
                 #field " exceeds CoinType")
#define X(HAS_COIN_NAME, COIN_NAME, HAS_COIN_SHORTCUT, COIN_SHORTCUT,          \
          HAS_ADDRESS_TYPE, ADDRESS_TYPE, HAS_MAXFEE_KB, MAXFEE_KB,            \
          HAS_ADDRESS_TYPE_P2SH, ADDRESS_TYPE_P2SH, HAS_SIGNED_MESSAGE_HEADER, \
          SIGNED_MESSAGE_HEADER, HAS_BIP44_ACCOUNT_PATH, BIP44_ACCOUNT_PATH,   \
          HAS_FORKID, FORKID, HAS_DECIMALS, DECIMALS, HAS_CONTRACT_ADDRESS,    \
          CONTRACT_ADDRESS, HAS_XPUB_MAGIC, XPUB_MAGIC, HAS_SEGWIT, SEGWIT,    \
          HAS_FORCE_BIP143, FORCE_BIP143, HAS_CURVE_NAME, CURVE_NAME,          \
          HAS_CASHADDR_PREFIX, CASHADDR_PREFIX, HAS_BECH32_PREFIX,             \
          BECH32_PREFIX, HAS_DECRED, DECRED, HAS_XPUB_MAGIC_SEGWIT_P2SH,       \
          XPUB_MAGIC_SEGWIT_P2SH, HAS_XPUB_MAGIC_SEGWIT_NATIVE,                \
          XPUB_MAGIC_SEGWIT_NATIVE, HAS_NANOADDR_PREFIX, NANOADDR_PREFIX,      \
          HAS_TAPROOT, TAPROOT)                                                \
  FITS(coin_name, COIN_NAME);                                                  \
  FITS(coin_shortcut, COIN_SHORTCUT);                                          \
  FITS(signed_message_header, SIGNED_MESSAGE_HEADER);                          \
  FITS(curve_name, CURVE_NAME);                                                \
  FITS(cashaddr_prefix, CASHADDR_PREFIX);                                      \
  FITS(bech32_prefix, BECH32_PREFIX);                                          \
  FITS(nanoaddr_prefix, NANOADDR_PREFIX);                                      \
  _Static_assert((uint64_t)(ADDRESS_TYPE) <= UINT16_MAX &&                     \
                     (uint64_t)(ADDRESS_TYPE_P2SH) <= UINT16_MAX &&            \
                     (uint64_t)(DECIMALS) <= UINT8_MAX,                        \
                 "CoinInfo field too small");                                  \
  _Static_assert(!(HAS_CONTRACT_ADDRESS), "contracts belong in tokens.def");
#include "keepkey/firmware/coins.def"
#if !BITCOIN_ONLY
#define X(INDEX, NAME, SYMBOL, DECIMALS, CONTRACT_ADDRESS) \
  FITS(coin_name, #NAME);                                  \
  FITS(coin_shortcut, #SYMBOL);                            \
  _Static_assert((uint64_t)(DECIMALS) <= UINT8_MAX,        \
                 "token decimals out of range");           \
  _Static_assert(sizeof(CONTRACT_ADDRESS) == 21,           \
                 "expected 20-byte ERC20 address");
#include "keepkey/firmware/tokens.def"
static const CoinNetwork token_network = {.maxfee_kb = 100000,
                                          .forkid = 1,
                                          .signed_message_header = "",
                                          .cashaddr_prefix = "",
                                          .nanoaddr_prefix = ""};
#endif
#undef FITS

const CoinInfo coins[] = {
#define X(HAS_COIN_NAME, COIN_NAME, HAS_COIN_SHORTCUT, COIN_SHORTCUT,          \
          HAS_ADDRESS_TYPE, ADDRESS_TYPE, HAS_MAXFEE_KB, MAXFEE_KB,            \
          HAS_ADDRESS_TYPE_P2SH, ADDRESS_TYPE_P2SH, HAS_SIGNED_MESSAGE_HEADER, \
          SIGNED_MESSAGE_HEADER, HAS_BIP44_ACCOUNT_PATH, BIP44_ACCOUNT_PATH,   \
          HAS_FORKID, FORKID, HAS_DECIMALS, DECIMALS, HAS_CONTRACT_ADDRESS,    \
          CONTRACT_ADDRESS, HAS_XPUB_MAGIC, XPUB_MAGIC, HAS_SEGWIT, SEGWIT,    \
          HAS_FORCE_BIP143, FORCE_BIP143, HAS_CURVE_NAME, CURVE_NAME,          \
          HAS_CASHADDR_PREFIX, CASHADDR_PREFIX, HAS_BECH32_PREFIX,             \
          BECH32_PREFIX, HAS_DECRED, DECRED, HAS_XPUB_MAGIC_SEGWIT_P2SH,       \
          XPUB_MAGIC_SEGWIT_P2SH, HAS_XPUB_MAGIC_SEGWIT_NATIVE,                \
          XPUB_MAGIC_SEGWIT_NATIVE, HAS_NANOADDR_PREFIX, NANOADDR_PREFIX,      \
          HAS_TAPROOT, TAPROOT)                                                \
  {.coin_name = COIN_NAME,                                                     \
   .coin_shortcut = COIN_SHORTCUT,                                             \
   .curve_name = CURVE_NAME,                                                   \
   .bech32_prefix = BECH32_PREFIX,                                             \
   .network =                                                                  \
       &(const CoinNetwork){                                                   \
           .maxfee_kb = MAXFEE_KB,                                             \
           .forkid = FORKID,                                                   \
           .xpub_magic = XPUB_MAGIC,                                           \
           .xpub_magic_segwit_p2sh = XPUB_MAGIC_SEGWIT_P2SH,                   \
           .xpub_magic_segwit_native = XPUB_MAGIC_SEGWIT_NATIVE,               \
           .signed_message_header = SIGNED_MESSAGE_HEADER,                     \
           .cashaddr_prefix = CASHADDR_PREFIX,                                 \
           .nanoaddr_prefix = NANOADDR_PREFIX},                                \
   .bip44_account_path = BIP44_ACCOUNT_PATH,                                   \
   .address_type = ADDRESS_TYPE,                                               \
   .address_type_p2sh = ADDRESS_TYPE_P2SH,                                     \
   .decimals = DECIMALS,                                                       \
   .has_coin_name = HAS_COIN_NAME,                                             \
   .has_coin_shortcut = HAS_COIN_SHORTCUT,                                     \
   .has_address_type = HAS_ADDRESS_TYPE,                                       \
   .has_maxfee_kb = HAS_MAXFEE_KB,                                             \
   .has_address_type_p2sh = HAS_ADDRESS_TYPE_P2SH,                             \
   .has_signed_message_header = HAS_SIGNED_MESSAGE_HEADER,                     \
   .has_bip44_account_path = HAS_BIP44_ACCOUNT_PATH,                           \
   .has_forkid = HAS_FORKID,                                                   \
   .has_decimals = HAS_DECIMALS,                                               \
   .has_xpub_magic = HAS_XPUB_MAGIC,                                           \
   .has_segwit = HAS_SEGWIT,                                                   \
   .segwit = SEGWIT,                                                           \
   .has_force_bip143 = HAS_FORCE_BIP143,                                       \
   .force_bip143 = FORCE_BIP143,                                               \
   .has_curve_name = HAS_CURVE_NAME,                                           \
   .has_cashaddr_prefix = HAS_CASHADDR_PREFIX,                                 \
   .has_bech32_prefix = HAS_BECH32_PREFIX,                                     \
   .has_decred = HAS_DECRED,                                                   \
   .decred = DECRED,                                                           \
   .has_xpub_magic_segwit_p2sh = HAS_XPUB_MAGIC_SEGWIT_P2SH,                   \
   .has_xpub_magic_segwit_native = HAS_XPUB_MAGIC_SEGWIT_NATIVE,               \
   .has_nanoaddr_prefix = HAS_NANOADDR_PREFIX,                                 \
   .has_taproot = HAS_TAPROOT,                                                 \
   .taproot = TAPROOT},
#include "keepkey/firmware/coins.def"
#if !BITCOIN_ONLY
#define X(INDEX, NAME, SYMBOL, DECIMALS, CONTRACT_ADDRESS) \
  {.coin_name = #NAME,                                     \
   .coin_shortcut = #SYMBOL,                               \
   .curve_name = SECP256K1_STRING,                         \
   .bech32_prefix = "",                                    \
   .contract_address = (const uint8_t*)(CONTRACT_ADDRESS), \
   .network = &token_network,                              \
   .bip44_account_path = 0x8000003C,                       \
   .address_type = NA,                                     \
   .address_type_p2sh = NA,                                \
   .decimals = DECIMALS,                                   \
   .has_coin_name = true,                                  \
   .has_coin_shortcut = true,                              \
   .has_maxfee_kb = true,                                  \
   .has_bip44_account_path = true,                         \
   .has_forkid = true,                                     \
   .has_decimals = true,                                   \
   .has_contract_address = true,                           \
   .has_curve_name = true},
#include "keepkey/firmware/tokens.def"
#endif
};

void coinToProto(CoinType* out, const CoinInfo* coin) {
  const CoinNetwork* net = coin->network;
  memset(out, 0, sizeof(*out));
#define COPY_NUMBER(source, field)      \
  out->has_##field = coin->has_##field; \
  out->field = source->field
#define COPY_STRING(source, field)      \
  out->has_##field = coin->has_##field; \
  strlcpy(out->field, source->field, sizeof(out->field))
  COPY_STRING(coin, coin_name);
  COPY_STRING(coin, coin_shortcut);
  COPY_NUMBER(coin, address_type);
  COPY_NUMBER(net, maxfee_kb);
  COPY_NUMBER(coin, address_type_p2sh);
  COPY_STRING(net, signed_message_header);
  COPY_NUMBER(coin, bip44_account_path);
  COPY_NUMBER(net, forkid);
  COPY_NUMBER(coin, decimals);
  if (coin->has_contract_address) {
    _Static_assert(sizeof(out->contract_address.bytes) >= 20,
                   "contract address");
    out->has_contract_address = true;
    out->contract_address.size = 20;
    memcpy(out->contract_address.bytes, coin->contract_address, 20);
  }
  COPY_NUMBER(net, xpub_magic);
  COPY_NUMBER(coin, segwit);
  COPY_NUMBER(coin, force_bip143);
  COPY_STRING(coin, curve_name);
  COPY_STRING(net, cashaddr_prefix);
  COPY_STRING(coin, bech32_prefix);
  COPY_NUMBER(coin, decred);
  COPY_NUMBER(net, xpub_magic_segwit_p2sh);
  COPY_NUMBER(net, xpub_magic_segwit_native);
  COPY_STRING(net, nanoaddr_prefix);
  COPY_NUMBER(coin, taproot);
#undef COPY_NUMBER
#undef COPY_STRING
}

_Static_assert(sizeof(coins) / sizeof(coins[0]) == COINS_COUNT,
               "Update COINS_COUNT to match the size of the coin table");

// Borrowed from fsm_msg_coin.h
// PLEASE keep these in sync.
static bool path_mismatched(const CoinInfo* coin, const uint32_t* address_n,
                            uint32_t address_n_count, bool whole_account) {
  bool mismatch = false;

  // m : no path
  if (address_n_count == 0) {
    return false;
  }

  // Special case (not needed in the other copy of this function):
  // KeepKey only puts ETH-like coins on m/44'/coin'/account'/0/0 paths
  if (address_n_count == 5 &&
      (strncmp(coin->coin_name, ETHEREUM, strlen(ETHEREUM)) == 0 ||
       strncmp(coin->coin_name, ETHEREUM_CLS, sizeof(ETHEREUM_CLS)) == 0 ||
       strncmp(coin->coin_name, ETHEREUM_TST, sizeof(ETHEREUM_TST)) == 0 ||
       coin->has_contract_address)) {
    if (whole_account) return true;
    // Check that the path is m/44'/bip44_account_path/y/0/0
    if (address_n[3] != 0) return true;
    if (address_n[4] != 0) return true;
  }

  // m/44' : BIP44 Legacy
  // m / purpose' / bip44_account_path' / account' / change / address_index
  if (address_n[0] == (0x80000000 + 44)) {
    mismatch |= (address_n_count != (whole_account ? 3 : 5));
    mismatch |= (address_n[1] != coin->bip44_account_path);
    mismatch |= (address_n[2] & 0x80000000) == 0;
    if (!whole_account) {
      mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
      mismatch |= (address_n[4] & 0x80000000) == 0x80000000;
    }
    return mismatch;
  }

  // m/45' - BIP45 Copay Abandoned Multisig P2SH
  // m / purpose' / cosigner_index / change / address_index
  if (address_n[0] == (0x80000000 + 45)) {
    mismatch |= (address_n_count != 4);
    mismatch |= (address_n[1] & 0x80000000) == 0x80000000;
    mismatch |= (address_n[2] & 0x80000000) == 0x80000000;
    mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
    return mismatch;
  }

  // m/48' - BIP48 Copay Multisig P2SH
  // m / purpose' / bip44_account_path' / account' / change / address_index
  if (address_n[0] == (0x80000000 + 48)) {
    mismatch |= (address_n_count != (whole_account ? 3 : 5));
    mismatch |= (address_n[1] != coin->bip44_account_path);
    mismatch |= (address_n[2] & 0x80000000) == 0;
    if (!whole_account) {
      mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
      mismatch |= (address_n[4] & 0x80000000) == 0x80000000;
    }
    return mismatch;
  }

  // m/49' : BIP49 SegWit
  // m / purpose' / bip44_account_path' / account' / change / address_index
  if (address_n[0] == (0x80000000 + 49)) {
    mismatch |= !coin->has_segwit || !coin->segwit;
    mismatch |= !coin->has_address_type_p2sh;
    mismatch |= (address_n_count != (whole_account ? 3 : 5));
    mismatch |= (address_n[1] != coin->bip44_account_path);
    mismatch |= (address_n[2] & 0x80000000) == 0;
    if (!whole_account) {
      mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
      mismatch |= (address_n[4] & 0x80000000) == 0x80000000;
    }
    return mismatch;
  }

  // m/84' : BIP84 Native SegWit
  // m / purpose' / bip44_account_path' / account' / change / address_index
  if (address_n[0] == (0x80000000 + 84)) {
    mismatch |= !coin->has_segwit || !coin->segwit;
    mismatch |= !coin->has_bech32_prefix;
    mismatch |= (address_n_count != (whole_account ? 3 : 5));
    mismatch |= (address_n[1] != coin->bip44_account_path);
    mismatch |= (address_n[2] & 0x80000000) == 0;
    if (!whole_account) {
      mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
      mismatch |= (address_n[4] & 0x80000000) == 0x80000000;
    }
    return mismatch;
  }

  // m/86' : BIP86 Taproot
  // m / purpose' / bip44_account_path' / account' / change / address_index
  if (address_n[0] == (0x80000000 + 86)) {
    mismatch |= !coin->has_segwit || !coin->segwit;
    mismatch |= !coin->has_bech32_prefix;
    mismatch |= !coin->has_taproot || !coin->taproot;
    mismatch |= (address_n_count != (whole_account ? 3 : 5));
    mismatch |= (address_n[1] != coin->bip44_account_path);
    mismatch |= (address_n[2] & 0x80000000) == 0;
    if (!whole_account) {
      mismatch |= (address_n[3] & 0x80000000) == 0x80000000;
      mismatch |= (address_n[4] & 0x80000000) == 0x80000000;
    }
    return mismatch;
  }

  return false;
}

bool bip32_path_to_string(char* str, size_t len, const uint32_t* address_n,
                          size_t address_n_count) {
  memset(str, 0, len);

  int cx = snprintf(str, len, address_n_count == 0 ? "m/" : "m");
  if (cx < 0 || len <= (size_t)cx) return false;
  str += cx;
  len -= cx;

  for (size_t i = 0; i < address_n_count; i++) {
    cx = snprintf(str, len, "/%" PRIu32, address_n[i] & 0x7fffffff);
    if (cx < 0 || len <= (size_t)cx) return false;
    str += cx;
    len -= cx;

    if ((address_n[i] & 0x80000000) == 0x80000000) {
      cx = snprintf(str, len, "'");
      if (cx < 0 || len <= (size_t)cx) return false;
      str += cx;
      len -= cx;
    }
  }

  return true;
}

const CoinInfo* coinByShortcut(const char* shortcut) {
  if (!shortcut) {
    return 0;
  }

  int i;

  for (i = 0; i < COINS_COUNT; i++) {
    if (strncasecmp(shortcut, coins[i].coin_shortcut,
                    sizeof(((CoinType*)0)->coin_shortcut)) == 0) {
      return &coins[i];
    }
  }

  return 0;
}

const CoinInfo* coinByName(const char* name) {
  if (!name) {
    return 0;
  }

  int i;

  for (i = 0; i < COINS_COUNT; i++) {
    if (strncasecmp(name, coins[i].coin_name,
                    sizeof(((CoinType*)0)->coin_name)) == 0) {
      return &coins[i];
    }
  }

  return 0;
}

const CoinInfo* coinByNameOrTicker(const char* name) {
  const CoinInfo* coin = coinByName(name);
  if (coin) return coin;

  return coinByShortcut(name);
}

const CoinInfo* coinByChainAddress(uint32_t chain_id, const uint8_t* address) {
  if (chain_id != 1) return NULL;

  if (!address) return NULL;

  for (int i = 0; i < COINS_COUNT; i++) {
    if (!coins[i].has_contract_address) continue;
    if (memcmp(address, coins[i].contract_address, 20) == 0) return &coins[i];
  }

  return NULL;
}

const CoinInfo* coinByAddressType(uint32_t address_type) {
  int i;

  for (i = 0; i < COINS_COUNT; i++) {
    if (address_type == coins[i].address_type) {
      return &coins[i];
    }
  }

  return 0;
}

const CoinInfo* coinBySlip44(uint32_t bip44_account_path) {
  for (int i = 0; i < COINS_COUNT; i++) {
    if (bip44_account_path == coins[i].bip44_account_path) {
      return &coins[i];
    }
  }
  return 0;
}

/*
 * coin_amnt_to_str() - convert decimal coin amount to string for display
 *
 * INPUT -
 *      - coin: coin to use to determine bip44 path
 *      - amnt - coing amount in decimal
 *      - *buf - output buffer for coin amount in string
 *      - len - length of buffer
 * OUTPUT -
 *     none
 *
 */
void coin_amnt_to_str(const CoinInfo* coin, uint64_t amnt, char* buf, int len) {
  uint64_t coin_fraction_part, coin_whole_part;
  char buf_fract[10];

  memset(buf, 0, len);
  memset(buf_fract, 0, 10);

  /*Seperate amount to whole and fraction (amount = whole.fraction)*/
  coin_whole_part = amnt / COIN_FRACTION;
  coin_fraction_part = amnt % COIN_FRACTION;

  /* Convert whole value to string */
  if (coin_whole_part > 0) {
    dec64_to_str(coin_whole_part, buf);
    strlcat(buf, ".", len);
  } else {
    strlcat(buf, "0.", len);
  }

  /* Convert Fraction value to string */
  if (coin_fraction_part > 0) {
    int i;
    dec64_to_str(coin_fraction_part, buf_fract);

    /* Add zeros after decimal */
    for (i = 8 - strlen(buf_fract); i > 0; i--) {
      strlcat(buf, "0", len);
    }
    /*concantenate whole and fraction part of string */
    strlcat(buf, buf_fract, len);

    /* Drop least significant zeros in fraction part to shorten display*/
    for (i = strlen(buf); i > 0 && buf[i - 1] == '0'; i--) {
      buf[i - 1] = 0;
    }
  } else {
    strlcat(buf, "0", len);
  }
  /* Added coin type to amount */
  if (coin->has_coin_shortcut) {
    strlcat(buf, " ", len);
    strlcat(buf, coin->coin_shortcut, len);
  }
}

static const char* account_prefix(const CoinInfo* coin,
                                  const uint32_t* address_n,
                                  size_t address_n_count, bool whole_account) {
  if (!coin->has_segwit || !coin->segwit) return "";

  if (address_n_count < (whole_account ? 3 : 5)) return NULL;

  uint32_t purpose = address_n[address_n_count - (whole_account ? 3 : 5)];

  if (purpose == (0x80000000 | 44)) return "";

  if (purpose == (0x80000000 | 49)) return "\x01 ";

  if (purpose == (0x80000000 | 84)) return "\x01 ";

  return NULL;
}

bool isTendermint(const char* coin_name) {
  if (strcmp(coin_name, "Cosmos") == 0) return true;

  if (strcmp(coin_name, "Osmosis") == 0) return true;

  if (strcmp(coin_name, "MAYAChain") == 0) return true;

  if (strcmp(coin_name, "Binance") == 0) return true;

  if (strcmp(coin_name, "THORChain") == 0) return true;

  if (strcmp(coin_name, "Terra") == 0) return true;

  if (strcmp(coin_name, "Kava") == 0) return true;

  if (strcmp(coin_name, "Secret") == 0) return true;

  return false;
}

bool isEthereumLike(const char* coin_name) {
  if (strcmp(coin_name, ETHEREUM) == 0) return true;

  if (strcmp(coin_name, ETHEREUM_CLS) == 0) return true;

  if (strcmp(coin_name, ETHEREUM_TST) == 0) return true;

  return false;
}

static bool isRipple(const char* coin_name) {
  if (strcmp(coin_name, "Ripple") == 0) return true;

  return false;
}

bool isAccountBased(const char* coin_name) {
  if (isTendermint(coin_name)) {
    return true;
  }
  if (isEthereumLike(coin_name)) {
    return true;
  }
  if (isRipple(coin_name)) {
    return true;
  }
  return false;
}

bool bip32_node_to_string(char* node_str, size_t len, const CoinInfo* coin,
                          const uint32_t* address_n, size_t address_n_count,
                          bool whole_account, bool show_addridx) {
  if (address_n_count != 3 && address_n_count != 5) return false;

  // If it is a token, we still refer to the destination as an Ethereum account.
  bool is_token = coin->has_contract_address;
  const char* coin_name = is_token ? "Ethereum" : coin->coin_name;

  if (!whole_account) {
    if (address_n_count != 5) return false;

    // Only 0/1 for internal/external are valid paths on UTXO coins.
    if (!isAccountBased(coin_name) && address_n[3] != 0 && address_n[3] != 1)
      return false;
  }

  if (path_mismatched(coin, address_n, address_n_count, whole_account))
    return false;

  const char* prefix =
      account_prefix(coin, address_n, address_n_count, whole_account);
  if (!prefix) return false;

  if (whole_account || isAccountBased(coin_name) || !show_addridx) {
    snprintf(node_str, len, "%s%s Account #%" PRIu32, prefix, coin_name,
             address_n[2] & 0x7fffffff);
  } else {
    bool is_change = address_n[3] == 1;
    snprintf(node_str, len, "%s%s Account #%" PRIu32 "\n%sAddress #%" PRIu32,
             prefix, coin_name, address_n[2] & 0x7fffffff,
             is_change ? "Change " : "", address_n[4]);
  }

  return true;
}
