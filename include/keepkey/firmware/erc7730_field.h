#ifndef KEEPKEY_FIRMWARE_ERC7730_FIELD_H
#define KEEPKEY_FIRMWARE_ERC7730_FIELD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ERC-7730 field formatters. Token tickers and decimals come from firmware
 * tables first, then from a KeepKey-certified identity for this chain and
 * contract. The program can also designate a native-currency alias. */

/* An address, EIP-55 checksummed, followed by "(this wallet)" on its own line
 * when it is the signing account. A name is never shown instead of it. */
bool erc7730_format_address(const uint8_t address[20], bool this_wallet,
                            char* output, size_t output_size);

/* An address the call pays out to (ERC7730_FORMATTER_FLAG_RECIPIENT): as
 * erc7730_format_address(), and when it is not the signing account a line
 * "NOT this wallet". */
bool erc7730_format_recipient(const uint8_t address[20], bool this_wallet,
                              char* output, size_t output_size);

/* The all-zero and all-0xee addresses are reserved for native amounts and
 * cannot be registered as token identities. NULL is not an address. */
bool erc7730_is_native_placeholder(const uint8_t token[20]);

/* A listed token uses the firmware ticker and decimals. An unlisted token
 * with a certified identity for this chain uses that identity's values.
 * Only for other addresses does `native` select the chain's native asset.
 * In that case, show the signer-supplied mapping and address before the
 * amount unless the address is a native placeholder. Without an alias,
 * unknown tokens show their exact integer and address.
 * `message`, already escaped, is shown above the amount, never instead of it.
 */
bool erc7730_format_token_amount(const uint8_t amount[32],
                                 const uint8_t token[20], bool native,
                                 uint64_t chain_id, const char* message,
                                 char* output, size_t output_size);

/* amount: the chain's native asset, rendered as the ordinary review renders
 * the transaction value. */
bool erc7730_format_native_amount(const uint8_t amount[32], uint64_t chain_id,
                                  char* output, size_t output_size);

/* nftName: the token id and the collection address. No registry names the
 * collection on device, so its address is always shown. */
bool erc7730_format_nft(const uint8_t token_id[32],
                        const uint8_t collection[20], char* output,
                        size_t output_size);

/* Proleptic Gregorian date of a day count since 1970-01-01. */
void erc7730_civil_from_days(uint64_t days, unsigned* year, unsigned* month,
                             unsigned* day);

/* date: "YYYY-MM-DD HH:MM:SS UTC" and the raw seconds for a timestamp, or
 * "Block N" for a block height. A value outside the years 1970-9999 is shown
 * as its raw integer, marked "not a date"; it is never refused. */
bool erc7730_format_date(const uint8_t value[32], bool block_height,
                         char* output, size_t output_size);

/* duration: "Nd Nh Nm Ns" and the raw seconds. */
bool erc7730_format_duration(const uint8_t value[32], char* output,
                             size_t output_size);

/* unit: the value scaled by `decimals` with the signer's base, already
 * escaped, then the raw integer when scaling changed it. */
bool erc7730_format_unit(const uint8_t value[32], uint8_t decimals,
                         const char* base, char* output, size_t output_size);

/* enum: "label (value)", or "value (unmapped)" when no entry matches. Both
 * inputs are already rendered; the label is the signer's claim. */
bool erc7730_format_enum(const char* value, const char* label, char* output,
                         size_t output_size);

/* embedded calldata, not clear-signed: the callee, the inner function's
 * selector (when the inner bytes hold one), their length, and when given the
 * native value it moves and whose authority it runs with. */
bool erc7730_format_embedded(const uint8_t callee[20], const uint8_t* selector,
                             size_t selector_length, uint32_t data_length,
                             const uint8_t* amount, uint64_t chain_id,
                             const uint8_t* spender, char* output,
                             size_t output_size);

#endif
