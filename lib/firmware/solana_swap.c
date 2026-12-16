#include "keepkey/firmware/solana_swap.h"

#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "trezor/crypto/sha2.h"

#include <stdio.h>
#include <string.h>

/* One mainnet Raydium CPMM pool, config 16. Both mints use legacy SPL.
 * Never infer a compact policy from a router name or host-supplied symbol. */
/* 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d */
static const uint8_t genesis_id[32] = {
    0x45, 0x29, 0x69, 0x98, 0xa6, 0xf8, 0xe2, 0xa7, 0x84, 0xdb, 0x5d,
    0x9f, 0x95, 0xe1, 0x8f, 0xc2, 0x3f, 0x70, 0x44, 0x1a, 0x10, 0x39,
    0x44, 0x68, 0x01, 0x08, 0x98, 0x79, 0xb0, 0x8c, 0x7e, 0xf0};
/* CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C */
static const uint8_t cpmm_id[32] = {
    0xa9, 0x2a, 0x5a, 0x8b, 0x4f, 0x29, 0x59, 0x52, 0x84, 0x25, 0x50,
    0xaa, 0x93, 0xfd, 0x5b, 0x95, 0xb5, 0xac, 0xe6, 0xa8, 0xeb, 0x92,
    0x0c, 0x93, 0x94, 0x2e, 0x43, 0x69, 0x0c, 0x20, 0xec, 0x73};
/* GpMZbSM2GgvTKHJirzeGfMFoaZ8UR2X7F4v8vHTvxFbL */
static const uint8_t authority_id[32] = {
    0xeb, 0x00, 0xd9, 0xf5, 0xb2, 0x92, 0xb4, 0x21, 0x4a, 0xc7, 0xd0,
    0x37, 0xb4, 0xd6, 0xf0, 0x64, 0x50, 0xb9, 0x64, 0x60, 0x0d, 0xf3,
    0x73, 0x05, 0x2b, 0xb5, 0xe8, 0x4f, 0x2f, 0x8e, 0x9a, 0x67};
/* FMmwToGqT9iwDgsqvzLg65vcKSzKme4szbWqX1kyCBCJ */
static const uint8_t config_id[32] = {
    0xd5, 0x56, 0x0b, 0xbc, 0x31, 0x38, 0xe0, 0x30, 0x65, 0xdc, 0x9c,
    0x17, 0xc7, 0xd6, 0x10, 0x28, 0xf4, 0xf9, 0x42, 0xb7, 0x08, 0xc6,
    0x04, 0x74, 0x35, 0x9d, 0xff, 0x41, 0xe0, 0x48, 0x10, 0x0f};
/* fAjTnZ9QqJkUmrr8cXutkYhpVge2qqtSZNt9qKn7YC2 */
static const uint8_t pool_id[32] = {
    0x09, 0xc7, 0x13, 0x2a, 0x66, 0xc7, 0xc0, 0x32, 0x6c, 0x8c, 0xcd,
    0xf8, 0xab, 0x58, 0xe0, 0xd4, 0x69, 0x1a, 0xa3, 0xfc, 0x0b, 0xd3,
    0x2b, 0x4f, 0x9f, 0xd3, 0xaa, 0xaa, 0x74, 0xb3, 0x54, 0xdb};
/* BeMRiScNtZrU1Ce4D6Kv5FYKLyhGTRbmMq2KPVxupuDv */
static const uint8_t observation_id[32] = {
    0x9e, 0x26, 0x74, 0x7f, 0xfe, 0x73, 0x98, 0x9b, 0x89, 0x3f, 0x7b,
    0x1d, 0x7a, 0x4c, 0x0a, 0xfb, 0xd6, 0x1e, 0x30, 0xb4, 0x00, 0xbd,
    0x87, 0x55, 0xf2, 0xc1, 0xdd, 0xd1, 0xd0, 0x6a, 0xca, 0x35};
/* So11111111111111111111111111111111111111112 */
const uint8_t SOL_WSOL_MINT[32] = {
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f,
    0x63, 0x46, 0x18, 0xc0, 0x35, 0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb,
    0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01};
/* HG2WgeYsjqQhnjhwHj7QdTVvjyWpFRk6VREAQ8MURv2u */
static const uint8_t usdc_vault_id[32] = {
    0xf1, 0x94, 0x69, 0x8f, 0x13, 0x54, 0x28, 0x99, 0x77, 0x60, 0x49,
    0x5e, 0xc1, 0xd5, 0xee, 0xd9, 0x99, 0x82, 0xe0, 0x1e, 0x2e, 0xce,
    0xb9, 0x1f, 0xea, 0x73, 0x77, 0x2a, 0xc9, 0xa7, 0xc6, 0x12};
/* v3YN4d7JRhKFcwtex7qNtyg2r5hKYW96Cayb6GivSvY */
static const uint8_t wsol_vault_id[32] = {
    0x0d, 0x96, 0xa7, 0xdc, 0x8f, 0xd3, 0xbf, 0x22, 0xc1, 0x4f, 0xe5,
    0x9e, 0xa1, 0xfa, 0x84, 0x54, 0xb5, 0x5c, 0x91, 0x77, 0x59, 0x57,
    0x6d, 0xae, 0xe9, 0xa1, 0x3b, 0xff, 0x00, 0x39, 0x85, 0x1d};
/* SHA256 of the exact KKSOLSC1 v2 fixture in test_compact.py. Its
 * expanded form labels both token accounts without assuming the recipient.
 * This digest selects a layout only after normal certificate validation. */
static const uint8_t schema_id[32] = {
    0xef, 0x3c, 0x47, 0x35, 0x99, 0xe4, 0x00, 0x6f, 0x1c, 0x2e, 0xe8,
    0x0c, 0xa9, 0x57, 0x86, 0x1f, 0x8f, 0x94, 0xdd, 0xf6, 0x63, 0xd0,
    0x06, 0xb1, 0x61, 0x56, 0x1e, 0x68, 0xb7, 0x3d, 0xf5, 0x8c};

/* ATA derivation alone cannot prove ownership after SetAuthority. Check
 * both accounts AFTER the swap in the same atomic transaction. Both must
 * already exist for the swap to transfer nonzero tokens, so successful
 * idempotent instructions check the owner/mint without creating or funding
 * accounts. No unconstrained companion, fee, or close instruction. */
static bool check_ata(const SolanaParsedTx* tx, unsigned side) {
  const uint8_t* a = tx->instructions[0].acct_indices;
  const SolanaParsedInstruction* ix = &tx->instructions[1 + side];
  const uint8_t* b = ix->acct_indices;
  if (ix->type != SOL_INSTR_ATA_CREATE || ix->external ||
      memcmp(ix->program_id, SOL_ATA_PROGRAM, 32) || ix->data_len != 1 ||
      ix->data[0] != 1 || ix->num_acct_indices != 6 || b[0] != 0 ||
      b[1] != a[4 + side] || b[2] != 0 || b[3] != a[10 + side] || b[4] < 7 ||
      b[4] >= tx->num_static_accounts ||
      memcmp(tx->accounts[b[4]], SOL_SYSTEM_PROGRAM, 32) || b[5] != a[8])
    return false;
  uint8_t expected[32];
  return solana_deriveAssociatedTokenAddress(tx->accounts[0], SOL_TOKEN_PROGRAM,
                                             tx->accounts[b[3]], expected) &&
         !memcmp(expected, tx->accounts[b[1]], 32);
}

/* Account positions belong to the program ABI. Permit the SDK to sort
 * static keys within a privilege class, but require the exact write set. */
static bool check_pool(const SolanaParsedTx* tx, bool* input_wsol) {
  const SolanaParsedInstruction* ix = &tx->instructions[0];
  const uint8_t* a = ix->acct_indices;
  static const uint8_t exact_in[] = {0x8f, 0xbe, 0x5a, 0xda,
                                     0xc4, 0x1e, 0x33, 0xde};
  if (ix->external || memcmp(ix->program_id, cpmm_id, 32) ||
      ix->data_len != 24 || memcmp(ix->data, exact_in, sizeof(exact_in)) ||
      ix->num_acct_indices != 13 || a[0] != 0 || a[8] != a[9])
    return false;
  /* Index bounds are enforced by solana_inspectTx (no loaded keys). */
  for (unsigned i = 0; i < 15; i++) {
    for (unsigned j = 0; j < i; j++)
      if (!memcmp(tx->accounts[i], tx->accounts[j], 32)) return false;
  }
  unsigned seen = 0;
  for (unsigned i = 0; i < 13; i++) {
    if (i == 9) continue; /* The two token programs must be identical. */
    const bool writable = i == 0 || (i >= 3 && i <= 7) || i == 12;
    if (a[i] >= 15 || writable != (a[i] < 7) || (seen & (1u << a[i])))
      return false;
    seen |= 1u << a[i];
  }
  /* Each of the remaining three read-only keys is required below:
   * CPMM, Associated Token Program and System Program. */
  const uint8_t (*k)[32] = tx->accounts;
  if (memcmp(k[a[1]], authority_id, 32) || memcmp(k[a[2]], config_id, 32) ||
      memcmp(k[a[3]], pool_id, 32) || memcmp(k[a[8]], SOL_TOKEN_PROGRAM, 32) ||
      memcmp(k[a[12]], observation_id, 32))
    return false;

  *input_wsol = !memcmp(k[a[10]], SOL_WSOL_MINT, 32);
  unsigned w = *input_wsol ? 0 : 1;
  /* Firmware's legacy SPL USDC entry fixes the Circle mainnet mint.
   * This pool's configuration and both vaults are pinned independently. */
  const SolanaKnownToken* usdc =
      solana_findKnownToken(SOL_TOKEN_PROGRAM, k[a[11 - w]]);
  return usdc && usdc->decimals == 6 && !strcmp(usdc->symbol, "USDC") &&
         !memcmp(k[a[10 + w]], SOL_WSOL_MINT, 32) &&
         !memcmp(k[a[6 + w]], wsol_vault_id, 32) &&
         !memcmp(k[a[7 - w]], usdc_vault_id, 32) && check_ata(tx, 0) &&
         check_ata(tx, 1);
}

__attribute__((noinline)) bool solana_raydiumReview(
    const SolanaSignTx* msg, const SolanaParsedTx* tx, const uint8_t* genesis,
    const char* alias, const char* fp, SolanaSwapReview* pages) {
  /* Bare v0 message, zero lookups. 579 = header and count (5) + 15 keys
   * + blockhash (32) + instruction count (1) + swap (40) + 2 checks (20)
   * + lookup count (1). One signature, no precompiles or
   * compute budget instructions: the existing base fee is the entire fee. */
  if ((genesis && memcmp(genesis, genesis_id, 32)) || msg->raw_tx.size != 579 ||
      msg->raw_tx.bytes[0] != SOL_VERSION_FLAG ||
      (msg->has_coin_name && strcmp(msg->coin_name, "Solana")) ||
      msg->token_info_count || msg->token_recipient_owner_count ||
      msg->lut_account_count || msg->has_lut_signature ||
      msg->has_lut_signer_key_id || !msg->has_clearsign_certificate ||
      !msg->has_schema_payload || tx->is_v1 || tx->num_required_sigs != 1 ||
      tx->num_readonly_signed || tx->num_readonly_unsigned != 8 ||
      tx->num_accounts != 15 || tx->num_static_accounts != 15 ||
      tx->num_instructions != 3 || tx->has_address_lookups ||
      tx->has_lookup_tables || tx->lut_unverified || tx->num_loaded_accounts ||
      tx->has_priority_fee || !alias[0] || strlen(fp) != 8)
    return false;
  uint8_t hash[32];
  sha256_Raw(msg->schema_payload.bytes, msg->schema_payload.size, hash);
  bool wsol;
  if (memcmp(hash, schema_id, 32) || !check_pool(tx, &wsol)) return false;

  const uint8_t* data = tx->instructions[0].data;
  const uint64_t pay = solana_instructionU64(data + 8),
                 minimum = solana_instructionU64(data + 16);
  if (!pay || !minimum) return false;
  pages->title = "SOLANA: RAYDIUM CPMM";
  memcpy(pages->confirmation, "CONFIRM SWAP", sizeof("CONFIRM SWAP"));
  char spend[40], receive[40];
  solana_formatTokenAmount(spend, sizeof(spend), pay, wsol ? "WSOL" : "USDC",
                           wsol ? 9 : 6);
  solana_formatTokenAmount(receive, sizeof(receive), minimum,
                           wsol ? "USDC" : "WSOL", wsol ? 6 : 9);
  const int n =
      snprintf(pages->terms, sizeof(pages->terms),
               "Pay %s\nReceive at least %s\nTo my account", spend, receive);
  char network_fee[40];
  solana_formatTokenAmount(network_fee, sizeof(network_fee),
                           SOL_BASE_FEE_PER_SIGNATURE, "SOL", SOL_DECIMALS);
  const int m = snprintf(pages->consent, sizeof(pages->consent),
                         "Network fee up to %s\nDescribed by %s "
                         "%s\ncertified by KeepKey",
                         network_fee, alias, fp);
  return n > 0 && (size_t)n < sizeof(pages->terms) && m > 0 &&
         (size_t)m < sizeof(pages->consent) && solana_swapReviewFits(pages);
}

bool solana_swapReviewFits(const SolanaSwapReview* pages) {
  return calc_str_line(get_title_font(), pages->title, TITLE_WIDTH) == 1 &&
         calc_str_line(get_title_font(), pages->confirmation, TITLE_WIDTH) ==
             1 &&
         confirm_body_fits(pages->terms, BODY_WIDTH) &&
         confirm_body_fits(pages->consent, BODY_WIDTH);
}
