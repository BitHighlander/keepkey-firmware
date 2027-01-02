#ifndef KEEPKEY_FIRMWARE_ERC7730_FIELD_H
#define KEEPKEY_FIRMWARE_ERC7730_FIELD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Bodies for the ERC-7730 formatters beyond raw. Every fact that names an
 * asset comes from firmware tables; the signed program only says which bytes
 * are the amount and which are the token. */

/* An address, EIP-55 checksummed, followed by "(this wallet)" on its own line
 * when it is the signing account. A name is never shown instead of it. */
bool erc7730_format_address(const uint8_t address[20], bool this_wallet,
                            char* output, size_t output_size);

/* A receiver in a Safe execution may be the Safe itself. The caller
 * supplies its device-bound address, never a definition's spender path. */
bool erc7730_format_account(const uint8_t address[20], bool this_wallet,
                            bool recipient, const uint8_t* safe, char* output,
                            size_t output_size);

/* An address the call pays out to (ERC7730_FORMATTER_FLAG_RECIPIENT): as
 * erc7730_format_address(), and when it is not the signing account a line
 * "NOT this wallet". A null destination always says "zero address". */
bool erc7730_format_recipient(const uint8_t address[20], bool this_wallet,
                              char* output, size_t output_size);

/* A token amount. `native` means the signer's program named `token` as the
 * chain's native asset. When the firmware table does not know the token,
 * disclose that signer-supplied mapping and the original token address before
 * the native amount, except for the 0x00..00 and 0xEeee..EEeE placeholders,
 * which show the native amount alone. A listed token always uses firmware
 * ticker and decimals; an unlisted one with a certified token identity for
 * this chain (signed_metadata_token_identity) uses that identity's.
 * Other unknown tokens show their exact integer in base units and address.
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

/* Unsigned decimal of a big-endian word, with an optional unit suffix. */
bool erc7730_format_number(const uint8_t amount[32], uint8_t decimals,
                           const char* unit, char* output, size_t output_size);

/* Last second of year 9999. Check the entire signed word before narrowing. */
#define ERC7730_LAST_UTC_SECOND UINT64_C(253402300799)
bool erc7730_beyond_calendar(const uint8_t value[32]);

/* NULL for compact UTC to the minute, "" to the second, or a raw
 * timestamp to include after the full date. */
int erc7730_format_utc(uint64_t seconds, const char* raw, char* output,
                       size_t output_size);

/* Exact deadline in UTC to the second. Preserve the entire value if
 * outside the calendar. */
bool erc7730_format_deadline(const uint8_t value[32], char* output,
                             size_t output_size);

/* Proleptic Gregorian calendar, days since 1970-01-01 through 9999-12-31. */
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
                             const uint8_t* spender, bool from_safe,
                             char* output, size_t output_size);

#endif
