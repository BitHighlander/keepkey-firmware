/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2025 KeepKey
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

#ifndef KEEPKEY_FIRMWARE_SOLANA_H
#define KEEPKEY_FIRMWARE_SOLANA_H

#include "trezor/crypto/bip32.h"
#include "messages-solana.pb.h"
#include "keepkey/firmware/signed_metadata.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOL_DECIMALS 9
#define SOL_PUBKEY_SIZE 32
#define SOL_SIG_SIZE 64
/* 64: Solana's per-transaction account limit. Static keys plus host-resolved
 * lookup-table keys (Jupiter v0 swaps load up to 58, sampled 2026-10-29). */
#define SOL_MAX_ACCOUNTS 64
/* KKSOLSW1: max attested lookup-table accounts per tx; more than this is not
   meaningfully reviewable. */
#define SOL_MAX_LUT_ACCOUNTS 8
/* 24: a DEX trade that wraps and unwraps SOL runs to 9 (PumpSwap buy, Jupiter
 * swaps sampled 2026-10-29); the rest is room for batches (a token send to a
 * new recipient is two instructions). Each slot costs
 * sizeof(SolanaParsedInstruction) of stack in the sign handlers. */
#define SOL_MAX_INSTRUCTIONS 24
#define SOL_LAMPORTS_DIVISOR 1000000000ULL
#define SOL_BASE_FEE_PER_SIGNATURE 5000ULL
#define SOL_MAX_TOKEN_DECIMALS 18
#define SOL_MAX_DISPLAY_DECIMALS 9

/* Versioned transaction marker */
#define SOL_VERSION_FLAG 0x80
#define SOL_VERSION_MASK 0x7F
#define SOL_VERSION_1 0x81

/* Compact-u16 encoding constants */
#define SOL_COMPACT_U16_CONTINUATION 0x80
#define SOL_COMPACT_U16_DATA_MASK 0x7F
#define SOL_COMPACT_U16_BYTE3_MAX 3

/* System program instruction indices */
#define SOL_SYS_CREATE_ACCOUNT 0
#define SOL_SYS_ASSIGN 1
#define SOL_SYS_TRANSFER 2
#define SOL_SYS_CREATE_ACCOUNT_WITH_SEED 3
#define SOL_SYS_ADVANCE_NONCE 4
#define SOL_SYS_WITHDRAW_NONCE 5
#define SOL_SYS_INITIALIZE_NONCE 6
#define SOL_SYS_AUTHORIZE_NONCE 7
#define SOL_SYS_ALLOCATE 8

/* SPL Token program instruction indices */
#define SOL_TOKEN_TRANSFER_IX 3
#define SOL_TOKEN_APPROVE_IX 4
#define SOL_TOKEN_REVOKE_IX 5
#define SOL_TOKEN_SET_AUTHORITY_IX 6
#define SOL_TOKEN_MINT_TO_IX 7
#define SOL_TOKEN_BURN_IX 8
#define SOL_TOKEN_CLOSE_ACCOUNT_IX 9
#define SOL_TOKEN_FREEZE_ACCOUNT_IX 10
#define SOL_TOKEN_THAW_ACCOUNT_IX 11
#define SOL_TOKEN_TRANSFER_CHECKED_IX 12
#define SOL_TOKEN_MINT_TO_CHECKED_IX 14
#define SOL_TOKEN_BURN_CHECKED_IX 15
#define SOL_TOKEN_SYNC_NATIVE_IX 17
/* Token-2022 only: TransferFeeExtension (26), TransferCheckedWithFee (1) */
#define SOL_TOKEN_TRANSFER_FEE_IX 26
#define SOL_TOKEN_TRANSFER_CHECKED_WITH_FEE 1

/* Stake program instruction indices */
#define SOL_STAKE_INITIALIZE_IX 0
#define SOL_STAKE_AUTHORIZE_IX 1
#define SOL_STAKE_DELEGATE_IX 2
#define SOL_STAKE_SPLIT_IX 3
#define SOL_STAKE_WITHDRAW_IX 4
#define SOL_STAKE_DEACTIVATE_IX 5
#define SOL_STAKE_MERGE_IX 7
#define SOL_STAKE_INITIALIZE_CHECKED_IX 9

/* Vote program instruction indices */
#define SOL_VOTE_AUTHORIZE_IX 1
#define SOL_VOTE_WITHDRAW_IX 3
#define SOL_VOTE_UPDATE_VALIDATOR_IX 4
#define SOL_VOTE_UPDATE_COMMISSION_IX 5

/* Compute Budget program instruction indices */
#define SOL_CB_REQUEST_HEAP_FRAME 1
#define SOL_CB_SET_COMPUTE_UNIT_LIMIT 2
#define SOL_CB_SET_COMPUTE_UNIT_PRICE 3
#define SOL_CB_SET_LOADED_ACCOUNTS_SIZE 4

/* Well-known program IDs */
extern const uint8_t SOL_SYSTEM_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_TOKEN_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_TOKEN_2022_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_STAKE_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_VOTE_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_ATA_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_COMPUTE_BUDGET_PROGRAM[SOL_PUBKEY_SIZE];
extern const uint8_t SOL_MEMO_PROGRAM[SOL_PUBKEY_SIZE];

/* Instruction types recognized by the parser */
typedef enum {
  SOL_INSTR_SYSTEM_TRANSFER,
  SOL_INSTR_SYSTEM_CREATE_ACCOUNT,
  SOL_INSTR_SYSTEM_ADVANCE_NONCE,
  SOL_INSTR_SYSTEM_WITHDRAW_NONCE,
  SOL_INSTR_SYSTEM_INITIALIZE_NONCE,
  SOL_INSTR_SYSTEM_AUTHORIZE_NONCE,
  SOL_INSTR_SYSTEM_ASSIGN,
  SOL_INSTR_SYSTEM_ALLOCATE,
  SOL_INSTR_TOKEN_TRANSFER,
  SOL_INSTR_TOKEN_TRANSFER_CHECKED,
  SOL_INSTR_TOKEN_APPROVE,
  SOL_INSTR_TOKEN_REVOKE,
  SOL_INSTR_TOKEN_SET_AUTHORITY,
  SOL_INSTR_TOKEN_MINT_TO,
  SOL_INSTR_TOKEN_BURN,
  SOL_INSTR_TOKEN_CLOSE_ACCOUNT,
  SOL_INSTR_TOKEN_FREEZE_ACCOUNT,
  SOL_INSTR_TOKEN_THAW_ACCOUNT,
  SOL_INSTR_TOKEN_SYNC_NATIVE,
  SOL_INSTR_STAKE_DELEGATE,
  SOL_INSTR_STAKE_WITHDRAW,
  SOL_INSTR_STAKE_AUTHORIZE,
  SOL_INSTR_STAKE_SPLIT,
  SOL_INSTR_STAKE_DEACTIVATE,
  SOL_INSTR_STAKE_MERGE,
  SOL_INSTR_VOTE_AUTHORIZE,
  SOL_INSTR_VOTE_WITHDRAW,
  SOL_INSTR_VOTE_UPDATE_VALIDATOR,
  SOL_INSTR_VOTE_UPDATE_COMMISSION,
  SOL_INSTR_ATA_CREATE,
  SOL_INSTR_COMPUTE_BUDGET_HEAP_FRAME,
  SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT,
  SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE,
  SOL_INSTR_COMPUTE_BUDGET_LOADED_ACCOUNTS_SIZE,
  SOL_INSTR_MEMO,
  SOL_INSTR_SYSTEM_CREATE_ACCOUNT_WITH_SEED,
  SOL_INSTR_STAKE_INITIALIZE,
  SOL_INSTR_STAKE_INITIALIZE_CHECKED,
  SOL_INSTR_UNKNOWN,
} SolanaInstrType;

/* Parsed instruction */
typedef struct {
  SolanaInstrType type;
  uint8_t program_id[SOL_PUBKEY_SIZE];
  /* Decoded fields (filled based on type) */
  uint8_t from[SOL_PUBKEY_SIZE];
  uint8_t to[SOL_PUBKEY_SIZE];
  uint8_t authority[SOL_PUBKEY_SIZE];
  uint8_t extra[SOL_PUBKEY_SIZE];
  uint64_t amount;
  uint64_t lamports;
  uint64_t extra_value;
  /* For token transfers */
  uint8_t mint[SOL_PUBKEY_SIZE];
  bool has_mint;
  uint8_t extra_u8;
  /* Points into solana_inspectTx's buffer; valid only while it is. */
  const uint8_t* data;
  uint16_t data_len;
  /* Same lifetime as `data`. */
  const uint8_t* acct_indices;
  uint8_t num_acct_indices;
  /* Reaches into an UNRESOLVED address-lookup table (a certified parse
   * appends attested LUT keys first). */
  bool external;
} SolanaParsedInstruction;

/* Parsed transaction header */
typedef struct {
  uint8_t num_required_sigs;
  uint8_t num_readonly_signed;
  uint8_t num_readonly_unsigned;
  uint8_t num_accounts;
  /* Static keys in `accounts`; any rest are appended LUT keys. */
  uint8_t num_static_accounts;
  uint8_t accounts[SOL_MAX_ACCOUNTS][SOL_PUBKEY_SIZE];
  uint8_t recent_blockhash[SOL_PUBKEY_SIZE];
  /* v0 message has any LUT entry; stays true after resolution. */
  bool has_address_lookups;
  uint8_t num_instructions;
  SolanaParsedInstruction instructions[SOL_MAX_INSTRUCTIONS];
  /* v0 message carries an address-table section that no certified proof
   * resolved (runtime KKSOLSC1 refuses it; certified shows only static
   * accounts). */
  bool has_lookup_tables;
  /* Addresses a v0 message's lookup tables load (writable + readonly); 0 for
   * legacy and zero-LUT messages. */
  uint32_t num_loaded_accounts;
  /* accounts[num_static_accounts..num_accounts) are host-resolved lookup-table
   * keys with no proof (solana_inspectTxWithHostLut): the review stays opaque
   * and every such key is marked as not verified. */
  bool lut_unverified;
  bool is_v1;
  bool has_priority_fee;
  const uint8_t* v1_message;      /* validated message, same lifetime as data */
  uint64_t priority_fee_lamports; /* v1 total, independent of the CU limit */
} SolanaParsedTx;

/* Firmware review result for a Solana message */
typedef enum {
  SOL_TX_REVIEW_MALFORMED = 0,
  SOL_TX_REVIEW_OPAQUE,
  SOL_TX_REVIEW_VERIFIED,
} SolanaTxReview;

/* Firmware-owned tokens: only stable mint/decimals identities. */
typedef struct {
  uint8_t mint[SOL_PUBKEY_SIZE];
  const char* symbol;
  uint8_t decimals;
  bool token_2022;
} SolanaKnownToken;

/* ── KKSOLSC1: reusable instruction schemas, attested once per (program,
 * discriminator); values are decoded from the signed bytes. Safety is
 * structural completeness: disc + arg widths == data length EXACTLY; every
 * displayed account is a static key or a lookup key bound to this
 * transaction by a Solana ClearSign certificate (certified: unresolved lookup
 * accounts may fill roles the review never shows); every OTHER instruction is
 * a compute-budget or Memo companion (certified: also the static Transfer and
 * signer-account companions, solana_schemaCompanionIsInert and below).
 *
 * Canonical payload (every numeric field is one byte; text printable ASCII,
 * no '%'). The 8-byte instruction arguments it describes (U64, LAMPORTS,
 * TOKEN_AMOUNT, DURATION) are read little-endian, as Solana programs encode
 * them:
 *   magic          8   "KKSOLSC1"
 *   version        1   1, 2, 3 or 4
 *   program_id    32
 *   disc_len       1   1..8
 *   discriminator  disc_len
 *   program name   1 + 1..SOL_SCHEMA_NAME_MAX
 *   instr name     1 + 1..SOL_SCHEMA_NAME_MAX
 *   n_args         1   0..4 (v1), 0..SOL_SCHEMA_MAX_ARGS (v2)
 *     per arg:     type(1) label_len(1) label
 *     TOKEN_AMOUNT (v2) appends mint_account(1)
 *     OPAQUE_FIXED (v4) appends width(1), 1..SOL_SCHEMA_OPAQUE_FIXED_MAX
 *     v3 appends role(1): amount types 1..5, all others 0
 *   n_accounts     1   0..SOL_SCHEMA_MAX_ACCOUNTS
 *     per account: index(1) label_len(1) label
 *   v3: template   1 + 0..SOL_SCHEMA_TEMPLATE_MAX (0 = none); "{n}" is arg n,
 *                  "{aN}" schema account N; every amount arg must appear
 *                  (docs/security/clearsign-intent-template.md)
 * No bytes may follow. Args are laid out sequentially from the end of the
 * discriminator, in declaration order.
 */
#define SOL_SCHEMA_NAME_MAX 20
#define SOL_SCHEMA_LABEL_MAX 16
#define SOL_SCHEMA_V1_MAX_ARGS 4
#define SOL_SCHEMA_MAX_ARGS 8
#define SOL_SCHEMA_MAX_ACCOUNTS 4
#define SOL_SCHEMA_DISC_MAX 8
#define SOL_SCHEMA_TEMPLATE_MAX 96
/* Widest filled summary; templates that could exceed it are rejected. */
#define SOL_INTENT_TEXT_MAX 280
/* v4 variable-length fields. A Borsh string is u32 LE length + that many
 * printable-ASCII bytes. */
#define SOL_SCHEMA_STRING_MAX 100
#define SOL_SCHEMA_OPAQUE_FIXED_MAX 64

typedef enum {
  SOL_SCHEMA_ARG_U64 = 1,      /* 8 bytes, shown as a decimal integer */
  SOL_SCHEMA_ARG_U8 = 2,       /* 1 byte */
  SOL_SCHEMA_ARG_PUBKEY = 3,   /* 32 bytes, shown base58 */
  SOL_SCHEMA_ARG_OPAQUE32 = 4, /* 32 bytes, shown in full over pages */
  SOL_SCHEMA_ARG_LAMPORTS = 5, /* 8 bytes, shown as decimal SOL */
  /* v2: 8 bytes; mint is ix account mint_account. Scaled only by a trusted
   * token definition, else raw beside the full mint. */
  SOL_SCHEMA_ARG_TOKEN_AMOUNT = 6,
  SOL_SCHEMA_ARG_DURATION = 7, /* v2: 8-byte seconds, shown in exact units */
  /* v4 types. */
  SOL_SCHEMA_ARG_U16 = 8, /* 2 bytes LE, decimal */
  SOL_SCHEMA_ARG_I8 = 9,  /* 1 byte, signed decimal (instruction offsets) */
  /* `width` bytes (1..SOL_SCHEMA_OPAQUE_FIXED_MAX) the device cannot decode
   * (ciphertext), shown in full over pages; never part of a sentence. */
  SOL_SCHEMA_ARG_OPAQUE_FIXED = 10,
  /* Borsh string: u32 LE length + <= SOL_SCHEMA_STRING_MAX printable ASCII
   * bytes, shown in full. Any other byte refuses the instruction. */
  SOL_SCHEMA_ARG_STRING = 11,
  /* Every remaining data byte (an opaque parameter block): shown as its
   * length and SHA-256, paged in full. Must be the last arg. */
  SOL_SCHEMA_ARG_OPAQUE_TAIL = 12,
} SolanaSchemaArgType;

typedef struct {
  SolanaSchemaArgType type;
  char label[SOL_SCHEMA_LABEL_MAX + 1];
  uint8_t mint_account; /* TOKEN_AMOUNT only */
  uint8_t role;         /* METADATA_ROLE_*; v3 only, else NONE */
  uint8_t width;        /* OPAQUE_FIXED only */
} SolanaSchemaArg;

typedef struct {
  uint8_t index;
  char label[SOL_SCHEMA_LABEL_MAX + 1];
} SolanaSchemaAccount;

typedef struct {
  uint8_t program_id[SOL_PUBKEY_SIZE];
  uint8_t disc[SOL_SCHEMA_DISC_MAX];
  uint8_t disc_len;
  char program_name[SOL_SCHEMA_NAME_MAX + 1];
  char instruction_name[SOL_SCHEMA_NAME_MAX + 1];
  SolanaSchemaArg args[SOL_SCHEMA_MAX_ARGS];
  uint8_t num_args;
  SolanaSchemaAccount accounts[SOL_SCHEMA_MAX_ACCOUNTS];
  uint8_t num_accounts;
  uint8_t version;
  char intent[SOL_SCHEMA_TEMPLATE_MAX + 1]; /* v3; "" = none */
} SolanaInstrSchema;

/* Bytes a fixed-width arg consumes; 0 for an unknown type and for the
 * variable-length ones (OPAQUE_FIXED, STRING, OPAQUE_TAIL), which
 * solana_schemaArgLen measures. */
uint16_t solana_schemaArgWidth(SolanaSchemaArgType t);

/* Bytes `arg` consumes at `p` with `avail` bytes left, or -1 when the field is
 * not well formed (short, string too long or not printable ASCII, tail not
 * last). */
int32_t solana_schemaArgLen(const SolanaSchemaArg* arg, const uint8_t* p,
                            size_t avail, bool last);

/* Offset of every arg inside `data` (disc_len first, args in order). True only
 * when the discriminator plus every arg consume `len` bytes EXACTLY. */
bool solana_schemaArgOffsets(const SolanaInstrSchema* s, const uint8_t* data,
                             size_t len, uint16_t off[SOL_SCHEMA_MAX_ARGS]);

/* Shown over pages instead of as text. */
bool solana_schemaArgIsPaged(SolanaSchemaArgType t);
/* Placeholders well-formed and in range, and every amount covered. */
bool solana_intentTemplateValid(const SolanaInstrSchema* s);

/* The human review (SRS-7.16 §3.7). Each screen goes to emit: body text, or
 * (memo / opaque bytes) a byte range to page; emit returns false to cancel.
 * certified: summary, limits, side effects, details, provenance. Runtime: an
 * "NOT verified by KeepKey" heading plus limits only; the caller's raw review
 * must follow. Screen text: docs/security/clearsign-intent-template.md. */
bool solana_buildIntentReview(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                              const SolanaInstrSchema* s, uint8_t ix_index,
                              const uint8_t signer[SOL_PUBKEY_SIZE],
                              const char* alias, const char* fp, bool certified,
                              ReviewEmit emit, void* ctx);

bool solana_parseInstrSchema(const uint8_t* payload, size_t payload_len,
                             SolanaInstrSchema* out);

/* Find the described instruction and enforce the KKSOLSC1 safety rules
 * above; returns its index via `out_index`. */
bool solana_schemaApplies(const SolanaInstrSchema* schema,
                          const SolanaParsedTx* tx, uint8_t* out_index);

/* Same, for a root-certified schema. It also matches when the lookup tables
 * are unresolved, if no account it displays is a lookup key, and admits
 * SystemProgram Transfers whose accounts are all static keys (shown in full,
 * never a LUT-resolved dest) and the wSOL wrap/unwrap of `signer`'s (the
 * device key's) own accounts. */
bool solana_schemaAppliesCertified(const SolanaInstrSchema* schema,
                                   const SolanaParsedTx* tx,
                                   const uint8_t signer[SOL_PUBKEY_SIZE],
                                   uint8_t* out_index);

/* ── KKSOLSCM: one or more schemas in a signed payload (certified tier only).
 *   magic "KKSOLSCM"  8
 *   count             1   1..SOL_BUNDLE_MAX_ENTRIES
 *   per entry:        len(2, LE) then one complete KKSOLSC1 schema
 * One signature covers the whole payload. Every instruction that is not a
 * compute-budget / Memo / signer-account companion must be matched by exactly
 * one entry (same rules as solana_schemaAppliesCertified, per instruction);
 * every matched instruction is reviewed in transaction order. Entries need
 * not all match: a payload may list instructions a transaction omits. */
#define SOL_BUNDLE_MAX_ENTRIES 4

typedef struct {
  /* Entry index per instruction, SOL_BUNDLE_NONE where none matched. */
  uint8_t entry[SOL_MAX_INSTRUCTIONS];
  uint8_t num_matched;
} SolanaBundleMatch;
#define SOL_BUNDLE_NONE 0xFF

bool solana_isSchemaBundle(const uint8_t* payload, size_t len);
/* Parse entry `index` into `out`; false if absent or malformed. */
bool solana_parseBundleEntry(const uint8_t* payload, size_t len, uint8_t index,
                             SolanaInstrSchema* out);
/* Every entry parses; `scratch` is working space for one schema. */
bool solana_schemaBundleAppliesCertified(const uint8_t* payload, size_t len,
                                         const SolanaParsedTx* tx,
                                         const uint8_t signer[SOL_PUBKEY_SIZE],
                                         SolanaInstrSchema* scratch,
                                         SolanaBundleMatch* match);
/* The certified review of a matched bundle: a summary and limits per matched
 * instruction, the network fee, side effects, every matched instruction's
 * details, then provenance. `scratch` as above. */
bool solana_buildBundleReview(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                              const uint8_t* payload, size_t len,
                              const SolanaBundleMatch* match,
                              SolanaInstrSchema* scratch,
                              const uint8_t signer[SOL_PUBKEY_SIZE],
                              const char* alias, const char* fp,
                              ReviewEmit emit, void* ctx);

/* Exact units: "N d", "N h", "N min" or "N s". */
void solana_formatDuration(char* buf, size_t len, uint64_t seconds);

/* Token definition trusted to scale a TOKEN_AMOUNT for `mint`, or NULL. Each
 * tier keeps its own trust root: certified = signed by the cert's delegate;
 * runtime = the signer that signed the schema. Decimals must be displayable,
 * and the symbol must not be a known-token symbol of another mint (case-
 * insensitive), so a fake "USDC" is shown raw. */
const SolanaTokenInfo* solana_schemaTrustedToken(
    const SolanaSignTx* msg, const uint8_t mint[SOL_PUBKEY_SIZE],
    bool certified);

/* Always ends with the full mint (a symbol does not identify a token). No
 * trusted definition: raw integer, never a guessed scale. False => refuse. */
bool solana_formatSchemaTokenAmount(char* buf, size_t len, uint64_t amount,
                                    const uint8_t mint[SOL_PUBKEY_SIZE],
                                    const SolanaTokenInfo* trusted);

/* Per-review cache of the last mint's definition. Zero before first use. */
typedef struct {
  const uint8_t* mint;
  const SolanaTokenInfo* token;
} SolanaSchemaTokenCache;

/* Display text of `arg` (value at `data`). Only a definition trusted in this
 * review's tier may scale a TOKEN_AMOUNT. False for OPAQUE32 (caller pages
 * it) or any unshowable value; the caller must then refuse. */
bool solana_schemaArgValue(const SolanaSignTx* msg, bool certified,
                           const SolanaParsedTx* parsed,
                           const SolanaParsedInstruction* ix,
                           const SolanaSchemaArg* arg, const uint8_t* data,
                           SolanaSchemaTokenCache* cache, char* buf,
                           size_t len);

/* A certified request carries resolved LUT accounts only when the signed
 * message contains address-lookup entries. Without them the lookup accounts
 * stay unresolved and may fill only roles the review never shows. */
bool solana_certifiedLutShapeMatches(const SolanaParsedTx* tx,
                                     size_t lut_account_count);

/* Inspect a raw Solana transaction and classify it for signing UX */
SolanaTxReview solana_inspectTx(const uint8_t* raw, size_t raw_len,
                                SolanaParsedTx* tx);

/* Inspect with the attested LUT keys appended in runtime order (all writable,
 * then all readonly). Count must match exactly. Does NOT verify trust: that
 * MUST happen before the result suppresses Advanced Mode. */
SolanaTxReview solana_inspectTxWithTrustedLut(
    const uint8_t* raw, size_t raw_len,
    const uint8_t (*lut_accounts)[SOL_PUBKEY_SIZE], size_t num_lut_accounts,
    SolanaParsedTx* tx);

/* 7.17: the lookup-table accounts as resolved by the HOST, with no proof
 * (D-018: no online signer vouches for them). keys[i * stride] holds the i-th
 * loaded key in runtime order (every table's writable indexes, then every
 * table's readonly ones). The device binds what it can: one key per signed
 * lookup index, no key repeated and none equal to a static key (the runtime
 * refuses a transaction that loads an account twice), and only for a version
 * 0 message. It cannot check a key is the table's entry, so the result is never
 * VERIFIED: instructions decode for the review, the transaction stays OPAQUE
 * (AdvancedMode) and the caller marks every host-resolved key it shows
 * (solana_isHostLutKey). */
SolanaTxReview solana_inspectTxWithHostLut(const uint8_t* raw, size_t raw_len,
                                           const uint8_t* keys, size_t stride,
                                           size_t num_keys, SolanaParsedTx* tx);

/* `key` is one of tx's host-resolved (unverified) lookup-table keys. Account
 * keys are unique across the message, so a matching account is one KeepKey
 * did not read from the signed bytes. A key carried in instruction data (a
 * new owner or authority) that equals one is marked too: the match is by
 * value, and errs toward the warning. */
bool solana_isHostLutKey(const SolanaParsedTx* tx,
                         const uint8_t key[SOL_PUBKEY_SIZE]);

/* Plain text (printable ASCII or '\n') not containing `pubkey`, so it cannot
 * authorize a transaction. */
bool solana_rawMessageIsPlainText(const uint8_t* msg, size_t len,
                                  const uint8_t pubkey[SOL_PUBKEY_SIZE]);

/* A plain-text message the device knows the purpose of (exact bytes only), or
 * NULL. Signing it hands out a key, so the warning says so. */
const char* solana_knownMessageWarning(const uint8_t* msg, size_t len);

/* Parse a raw Solana transaction */
bool solana_parseTx(const uint8_t* raw, size_t raw_len, SolanaParsedTx* tx);
/* pubkey is one of the tx's required signers. */
bool solana_signerInTx(const uint8_t* pubkey, const SolanaParsedTx* tx);

/* True when the 32-byte key appears anywhere in msg. */
bool solana_messageCarriesKey(const uint8_t* msg, size_t len,
                              const uint8_t pubkey[SOL_PUBKEY_SIZE]);

/* Read a u64 from an already length-checked instruction field. */
uint64_t solana_instructionU64(const uint8_t* field);

/* Format SOL amount */
void solana_formatAmount(char* buf, size_t len, uint64_t lamports);

/* Format token amount with decimals */
void solana_formatTokenAmount(char* buf, size_t len, uint64_t amount,
                              const char* symbol, uint8_t decimals);

/* Look up a firmware-owned token identity by its program and signed mint
 * account. */
const SolanaKnownToken* solana_findKnownToken(
    const uint8_t program[SOL_PUBKEY_SIZE],
    const uint8_t mint[SOL_PUBKEY_SIZE]);

/* Concatenated, fixed-width public seeds of a known program. */
bool solana_deriveProgramAddress(const uint8_t program[32],
                                 const uint8_t* seeds, size_t seed_len,
                                 uint8_t out[32]);

/* Canonical SPL ATA for (owner, token_program, mint). */
bool solana_deriveAssociatedTokenAddress(
    const uint8_t owner[SOL_PUBKEY_SIZE],
    const uint8_t token_program[SOL_PUBKEY_SIZE],
    const uint8_t mint[SOL_PUBKEY_SIZE], uint8_t out[SOL_PUBKEY_SIZE]);

/* Match a host-proposed wallet by deriving its ATA and comparing it with the
 * signed destination. This checks derivation only. `out` is untouched on
 * false. */
bool solana_findTokenRecipientOwner(
    const SolanaSignTx* msg, const uint8_t token_program[SOL_PUBKEY_SIZE],
    const uint8_t mint[SOL_PUBKEY_SIZE],
    const uint8_t destination[SOL_PUBKEY_SIZE], uint8_t out[SOL_PUBKEY_SIZE]);

/* Look up token info from the host-provided list */
const SolanaTokenInfo* solana_findTokenInfo(
    const SolanaSignTx* msg, const uint8_t mint[SOL_PUBKEY_SIZE]);

/* Valid user-loaded-signer attestation over (mint, decimals, symbol). The
 * caller must still match decimals to the signed instruction. */
bool solana_token_info_trusted(const SolanaTokenInfo* ti);

/* Label for a signed TransferChecked amount: the firmware-table symbol, or an
 * attested symbol whose decimals equal the signed ones; NULL otherwise. */
const char* solana_displaySymbol(const SolanaTokenInfo* ti,
                                 const SolanaKnownToken* known,
                                 uint8_t signed_decimals);

/* Solana per-transaction compute-unit cap; also bounds an explicit limit. */
#define SOL_MAX_COMPUTE_UNITS 1400000u

/* Compute-unit limit the runtime requests when SetComputeUnitLimit is absent
 * (an upper bound; the fee helper caps it at SOL_MAX_COMPUTE_UNITS). */
uint64_t solana_defaultComputeUnitLimit(const SolanaParsedTx* tx);

/// True iff an attestation listing `attested` accounts covers every account the
/// message's lookup tables load, so "describes N account(s)" is complete.
bool solana_lut_attestation_complete(const SolanaParsedTx* tx, size_t attested);

/* KKSOLSW1: is the LUT account list attested FOR THIS EXACT TRANSACTION?
 * LUT keys are not in the signed bytes, so unattested they force the tx
 * opaque. Domain-tagged and message-bound against replay:
 *
 *   "KeepKeySolanaTxAccounts/1" || sha256(message) || count(le32) || key[i](32)
 *
 * message = the bytes the device signs. Runtime signer: annotation only, the
 * caller still runs the unverified review. */
bool solana_lut_accounts_trusted(const uint8_t* raw_tx, size_t raw_len,
                                 const uint8_t (*accounts)[32],
                                 size_t num_accounts, uint32_t signer_key_id,
                                 const uint8_t* sig, size_t sig_len);

/* Certified KKSOLSW1: delegate from a root cert scoped to Solana (501). */
bool solana_lut_accounts_certified(const uint8_t* raw_tx, size_t raw_len,
                                   const uint8_t (*accounts)[32],
                                   size_t num_accounts,
                                   const uint8_t* certificate,
                                   size_t certificate_len, const uint8_t* sig,
                                   size_t sig_len);

/* Total priority fee and whether the native review needs a fee screen.
 * default_limit is used only for legacy/v0 without a CU limit instruction. */
bool solana_reviewPriorityFee(const SolanaParsedTx* tx, uint64_t default_limit,
                              uint64_t* lamports, bool* show);

/* Read a present v1 u32 setting (config bit index 2, 3, or 4). */
bool solana_v1Setting(const SolanaParsedTx* tx, uint8_t bit, uint32_t* out);

/* Append the signed v1 settings to a NUL-terminated review body. */
bool solana_appendV1Settings(const SolanaParsedTx* tx, char* body, size_t len);

/* ceil(price * min(limit, SOL_MAX_COMPUTE_UNITS) / 1e6) lamports; false on
 * > UINT64_MAX (refuse). */
bool solana_priority_fee_lamports(uint64_t price, uint64_t limit,
                                  uint64_t* out);

/* Sign transaction */
bool solana_signTx(const HDNode* node, const SolanaSignTx* msg,
                   SolanaSignedTx* resp);

/* Sign a Solana off-chain message with domain separation.
 *
 * Builds the spec envelope (0xFF || "solana offchain" || version || format
 * || length:u16 || message) and Ed25519-signs it. Format 2 (extended
 * UTF-8) is rejected — only formats 0 (ASCII) and 1 (UTF-8 limited) are
 * supported on this device.
 *
 * Caller must have populated node->public_key (hdnode_fill_public_key).
 */
bool solana_offchain_message_sign(const HDNode* node,
                                  const SolanaSignOffchainMessage* msg,
                                  SolanaOffchainMessageSignature* resp);

#endif /* KEEPKEY_FIRMWARE_SOLANA_H */
