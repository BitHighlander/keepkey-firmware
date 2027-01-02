/*
 * This file is part of the TREZOR project.
 *
 * Copyright (C) 2016 Alex Beregszaszi <alex@rtfs.hu>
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

#ifndef __ETHEREUM_H__
#define __ETHEREUM_H__

#include <stdint.h>
#include <stdbool.h>
#include "trezor/crypto/bip32.h"
#include "messages-ethereum.pb.h"

typedef struct _EthereumSignTx EthereumSignTx;
typedef struct _EthereumTxAck EthereumTxAck;
typedef struct _EthereumSignMessage EthereumSignMessage;
typedef struct _EthereumVerifyMessage EthereumVerifyMessage;
typedef struct _EthereumMessageSignature EthereumMessageSignature;
typedef struct _TokenType TokenType;
typedef struct _CoinType CoinType;

#define ETHEREUM_CONFIRM_BODY_SIZE 352
#define ETHEREUM_MAX_CHAIN_ID 2147483629u

void ethereum_signing_init(EthereumSignTx* msg, const HDNode* node,
                           bool needs_confirm);
bool ethereum_signing_isInProgress(void);
void ethereum_signing_abort(void);
/* Title of the last signing screen: names the chain unless it is mainnet. */
void ethereum_transactionTitle(const EthereumSignTx* msg, char* title,
                               size_t title_len);
void ethereum_signing_txack(const EthereumTxAck* tx);
void format_ethereum_address(const uint8_t* to, char* destination_str,
                             uint32_t destination_str_len);
bool ethereum_isStandardERC20Transfer(const EthereumSignTx* msg);
/* approve(), increaseAllowance() or increaseApproval() (spender, amount); a
 * len below 4 matches a selector prefix, and only 4 bytes are compared. */
bool ethereum_isAllowanceSelector(const uint8_t* data, size_t len);
/* ERC-7730's threshold, for every allowance call the device reads
 * (ethereum_isAllowanceSelector()), top-level or embedded: an amount word of
 * 2^255 or more is UNLIMITED. */
bool ethereum_allowanceAmountIsUnlimited(const uint8_t amount[32]);
bool ethereum_confirmUnlimitedApproval(uint32_t cid,
                                       const uint8_t* spender_address,
                                       const uint8_t* token_address, bool safe);
bool ethereum_chainIdIsValid(const EthereumSignTx* msg);
bool ethereumFormatTransferAmount(const EthereumSignTx* msg, char* buf,
                                  int buflen)
    __attribute__((warn_unused_result));

/// \pre requires that `ethereum_isStandardERC20Transfer(msg)`
/// \returns true iff successful
bool ethereum_getStandardERC20Recipient(const EthereumSignTx* msg,
                                        char* address, size_t len);
bool ethereumFormatUnknownTokenReview(const EthereumSignTx* msg, char* buf,
                                      size_t buflen);

/* Whole address, prefixed by a pinned spender name only on its own
 * network. Pass chain 0 for a recipient that is not a spender. */
void ethereum_format_spender(uint64_t chain, const uint8_t address[20],
                             char out[64]);

/* Only the device table or a KeepKey-certified token identity for this pair. */
const char* ethereum_token_symbol(uint64_t chain, const uint8_t to[20],
                                  uint8_t* decimals);

/// Review of setApprovalForAll, allowance changes, transferFrom or
/// the three-argument safeTransferFrom. False: not one of them, or malformed.
bool ethereumFormatTokenCallReview(const EthereumSignTx* msg, char* buf,
                                   size_t buflen, const char** title);

/// \pre requires that `ethereum_isStandardERC20Transfer(msg)`
/// \returns true iff successful
bool ethereum_getStandardERC20Coin(const EthereumSignTx* msg, CoinType* coin);

/**
 * \brief Get the number of decimals associated with an erc20 token
 * \param   token_shorcut String corresponding to a token_shortcut in coins
 * table in coins.c \returns uint32_t      The number of decimals to interpret
 * the token with
 */
uint32_t ethereum_get_decimal(const char* token_shortcut);

void ethereum_message_sign(const EthereumSignMessage* msg, const HDNode* node,
                           EthereumMessageSignature* resp);
int ethereum_message_verify(const EthereumVerifyMessage* msg);

bool ethereumFormatAmount(const bignum256* amnt, const TokenType* token,
                          uint32_t cid, char* buf, int buflen)
    __attribute__((warn_unused_result));

/* NULL for a network this firmware has no name for. */
const char* ethereum_network_name(uint64_t chain);

/* Native ticker without a space, NULL when unknown. */
const char* ethereum_native_symbol(uint32_t chain);

/* The chain's native asset, independent of any Wanchain transaction type. */
bool ethereumFormatNativeAmount(const bignum256* amnt, uint32_t cid, char* buf,
                                int buflen) __attribute__((warn_unused_result));

void bn_from_bytes(const uint8_t* value, size_t value_len, bignum256* val);

void ethereum_typed_hash_sign(const EthereumSignTypedHash* msg,
                              const HDNode* node,
                              EthereumTypedDataSignature* resp);
bool ethereum_typed_hash_policy_allows(bool advanced_mode);
/* Canonical device-driven EIP-712 streaming is available without blind-sign
   policy. The withdrawn whole-JSON parser remains separately disabled. */
bool ethereum_streamed_eip712_enabled(void);
/* The withdrawn whole-JSON parser (Ethereum712TypesValues) stays off. Inline
   so the compiler sees the constant and the parser is left out of the
   image (about 8 KB). */
static inline bool ethereum_structured_eip712_enabled(void) { return false; }
/* True only for the exact string "EIP712Domain" -- the primaryType whose
   signature legitimately carries no message hash. Never a prefix match. */
bool ethereum_eip712_is_domain_primary_type(const char* primary_type);
bool ethereum_path_check(uint32_t address_n_count, const uint32_t* address_n,
                         bool pubkey_export, uint64_t chain);
void e712_types_values(Ethereum712TypesValues* msg,
                       EthereumTypedDataSignature* resp, const HDNode* node);

#endif
