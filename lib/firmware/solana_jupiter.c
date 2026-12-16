#include "keepkey/firmware/solana_jupiter.h"

#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "trezor/crypto/base58.h"

#include <stdio.h>
#include <string.h>

/* So11111111111111111111111111111111111111112 */
static const uint8_t wsol_id[32] = {
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f,
    0x63, 0x46, 0x18, 0xc0, 0x35, 0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb,
    0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01};

static uint64_t amount_le(const uint8_t* data) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; i++) value |= (uint64_t)data[i] << (8 * i);
  return value;
}

/* Production JupiterZ Order Engine, global:fill. See the account constraints
 * and transfer branches in jup-ag/rfq-webhook-toolkit, instructions/fill.rs.
 * This is a separate protocol from Jupiter's variable-length router. */
static const uint8_t order_engine[32] = {
    0x4a, 0x58, 0x49, 0xfb, 0x72, 0xa3, 0xbb, 0xe9, 0x1f, 0xdc, 0x5b,
    0x0e, 0x6a, 0x57, 0xf6, 0x3c, 0x5a, 0x1c, 0xb4, 0x5b, 0x20, 0x67,
    0xa6, 0xed, 0x0c, 0xac, 0xd3, 0x63, 0x95, 0xc8, 0xa1, 0x02};

/* The signed i64 names an absolute UTC deadline. Display it exactly. The
 * device has no wall clock and must never claim the quote is still valid. */
static bool expiry_title(uint64_t expiry, char* title, size_t size) {
  if (expiry < 946684800ULL || expiry >= 4102444800ULL) return false;
  uint32_t seconds = (uint32_t)expiry - 946684800u;
  unsigned days = seconds / 86400u;
  unsigned year = 2000;
  /* Within 2000..2099 every fourth year is a leap year. */
  while (days >= 365u + (year % 4 == 0)) {
    days -= 365u + (year % 4 == 0);
    year++;
  }
  static const uint8_t lengths[] = {31, 28, 31, 30, 31, 30,
                                    31, 31, 30, 31, 30, 31};
  for (unsigned month = 0; month < 12; ++month) {
    const unsigned length = lengths[month] + (month == 1 && year % 4 == 0);
    if (days < length) {
      int n =
          snprintf(title, size, "EXPIRES %04u-%02u-%02u %02u:%02u:%02uZ", year,
                   month + 1, days + 1, (unsigned)(seconds / 3600 % 24),
                   (unsigned)(seconds / 60 % 60), (unsigned)(seconds % 60));
      return n > 0 && (size_t)n < size;
    }
    days -= length;
  }
  return false;
}

static bool pages_fit(const SolanaJupiterReview* pages) {
  return calc_str_line(get_title_font(), pages->title, TITLE_WIDTH) == 1 &&
         calc_str_line(get_title_font(), pages->confirmation, TITLE_WIDTH) ==
             1 &&
         confirm_body_fits(pages->terms, BODY_WIDTH) &&
         confirm_body_fits(pages->consent, BODY_WIDTH);
}

static bool is_ata(const uint8_t account[32], const uint8_t owner[32],
                   const uint8_t mint[32]) {
  uint8_t expected[32];
  return solana_deriveAssociatedTokenAddress(owner, SOL_TOKEN_PROGRAM, mint,
                                             expected) &&
         !memcmp(expected, account, sizeof(expected));
}

/* Fill uses the maker to fund and close the temporary account before
 * transferring native SOL to the taker. It never uses the taker as payer. */
static bool is_temporary_wsol(const uint8_t account[32],
                              const uint8_t maker[32]) {
  static const char prefix[] = "temporary-wsol-token-account";
  uint8_t seeds[sizeof(prefix) - 1 + 32], expected[32];
  memcpy(seeds, prefix, sizeof(prefix) - 1);
  memcpy(seeds + sizeof(prefix) - 1, maker, 32);
  return solana_deriveProgramAddress(order_engine, seeds, sizeof(seeds),
                                     expected) &&
         !memcmp(account, expected, sizeof(expected));
}

/* Allow reordering only within the writable non-signer group.
 * Pin each account to its precise instruction role. All three ATAs, and the
 * unwrap PDA when present, must occupy that entire group exactly once. Anchor
 * uses the program ID for the absent native account. Source:
 * jup-ag/rfq-webhook-toolkit@67cf7f3, instructions/fill.rs. */
static bool accounts_match(const SolanaParsedTx* tx, bool pay_sol) {
  const SolanaParsedInstruction* fill =
      &tx->instructions[tx->num_instructions - 1];
  if (fill->num_acct_indices != (pay_sol ? 11 : 12)) return false;
  const uint8_t* a = fill->acct_indices;
  const uint8_t (*k)[32] = tx->accounts;
  const unsigned ro = pay_sol ? 5 : 6;
  const unsigned mint_slot = tx->num_static_accounts - 1;
  const uint8_t* mint = k[mint_slot];
  const SolanaKnownToken* usdc = solana_findKnownToken(SOL_TOKEN_PROGRAM, mint);
  if (!usdc || usdc->decimals != 6 || strcmp(usdc->symbol, "USDC") ||
      tx->num_readonly_unsigned != tx->num_static_accounts - ro ||
      memcmp(k[ro], SOL_SYSTEM_PROGRAM, 32) ||
      memcmp(k[ro + 1], SOL_COMPUTE_BUDGET_PROGRAM, 32) ||
      memcmp(k[ro + 2], wsol_id, 32) ||
      memcmp(k[ro + 3], SOL_TOKEN_PROGRAM, 32) ||
      memcmp(k[ro + 4], order_engine, 32))
    return false;
  for (unsigned i = 0; i < tx->num_static_accounts; ++i)
    for (unsigned j = 0; j < i; ++j)
      if (!memcmp(k[i], k[j], 32)) return false;

  /* Taker and maker are writable signers. Bind both token programs,
   * both mints, the system program and the absent-account sentinel. */
  if (a[0] != 1 || a[1] != 0 || a[pay_sol ? 2 : 4] != ro + 4 ||
      a[pay_sol ? 6 : 8] != ro + 2 || a[pay_sol ? 8 : 6] != mint_slot ||
      a[7] != ro + 3 || a[9] != ro + 3 || a[10] != ro)
    return false;

  const uint8_t taker_usdc = a[pay_sol ? 4 : 2];
  const uint8_t maker_usdc = a[pay_sol ? 5 : 3];
  const uint8_t maker_wsol = a[pay_sol ? 3 : 5];
  const uint8_t temporary = pay_sol ? 0 : a[11];
  const uint8_t roles[] = {taker_usdc, maker_usdc, maker_wsol, temporary};
  unsigned used = 0;
  for (unsigned i = 0; i < ro - 2; ++i) {
    const unsigned slot = roles[i];
    if (slot < 2 || slot >= ro || (used & (1u << slot))) return false;
    used |= 1u << slot;
  }

  if (tx->num_instructions == 4) {
    const SolanaParsedInstruction* setup = &tx->instructions[2];
    const uint8_t create[] = {1, taker_usdc, 1, 11, 5, 8};
    /* Only the taker can fund setup, and only for its exact Fill output. */
    if (!pay_sol || memcmp(k[10], SOL_ATA_PROGRAM, 32) ||
        setup->type != SOL_INSTR_ATA_CREATE || setup->external ||
        setup->data_len != 1 || setup->data[0] != 1 ||
        setup->num_acct_indices != sizeof(create) ||
        memcmp(setup->acct_indices, create, sizeof(create)))
      return false;
  }
  return (pay_sol || is_temporary_wsol(k[temporary], k[0])) &&
         is_ata(k[taker_usdc], k[1], mint) &&
         is_ata(k[maker_usdc], k[0], mint) &&
         is_ata(k[maker_wsol], k[0], wsol_id);
}

static bool eligible(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                     const uint8_t signer[32], bool pay_sol) {
  /* Without USDC setup the ATA program and the entire setup instruction
   * must both be absent. A three-instruction order can go either way. */
  const bool setup = tx->num_instructions == 4;
  const unsigned keys = pay_sol && !setup ? 11 : 12;
  const unsigned bytes = pay_sol ? (setup ? 504 : 462) : 495;
  if ((!pay_sol && setup) || !msg->has_raw_tx || msg->raw_tx.size != bytes ||
      msg->raw_tx.bytes[0] != SOL_VERSION_FLAG ||
      (msg->has_coin_name && strcmp(msg->coin_name, "Solana")) ||
      msg->token_info_count || msg->token_recipient_owner_count ||
      msg->has_clearsign_certificate || msg->has_schema_payload ||
      msg->has_schema_signature || msg->has_schema_signer_key_id ||
      msg->lut_account_count || msg->has_lut_signature ||
      msg->has_lut_signer_key_id || tx->is_v1 || tx->num_required_sigs != 2 ||
      tx->num_readonly_signed || tx->num_static_accounts != keys ||
      tx->num_accounts != keys || tx->has_address_lookups ||
      tx->has_lookup_tables || tx->lut_unverified || tx->num_loaded_accounts ||
      tx->has_priority_fee || memcmp(tx->accounts[1], signer, 32))
    return false;
  const SolanaParsedInstruction* price = &tx->instructions[0];
  const SolanaParsedInstruction* limit = &tx->instructions[1];
  const SolanaParsedInstruction* fill =
      &tx->instructions[tx->num_instructions - 1];
  /* The native parser checks the budget program, exact widths and opcodes. */
  static const uint8_t discriminator[] = {0xa8, 0x60, 0xb7, 0xa3,
                                          0x5c, 0x0a, 0x28, 0xa0};
  /* Pin the *whole* post-argument extension. Five bps, exact input, and
   * two opaque zero bytes. Never adjust the on-chain output by this fee. */
  static const uint8_t metadata[] = {5, 0, 0, 0, 0};
  return price->type == SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE &&
         !price->external &&
         limit->type == SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT &&
         !limit->external && !price->num_acct_indices &&
         !limit->num_acct_indices && price->extra_value && limit->extra_value &&
         limit->extra_value <= SOL_MAX_COMPUTE_UNITS && !fill->external &&
         !memcmp(fill->program_id, order_engine, 32) &&
         fill->data_len == 32 + sizeof(metadata) &&
         !memcmp(fill->data, discriminator, sizeof(discriminator)) &&
         !memcmp(fill->data + 32, metadata, sizeof(metadata)) &&
         accounts_match(tx, pay_sol);
}

__attribute__((noinline)) bool solana_jupiterReview(
    const SolanaSignTx* msg, const SolanaParsedTx* tx, const uint8_t signer[32],
    SolanaJupiterReview* pages) {
  if (tx->num_instructions != 3 && tx->num_instructions != 4) return false;
  const SolanaParsedInstruction* fill =
      &tx->instructions[tx->num_instructions - 1];
  /* This selects a candidate. All roles and both mints are checked below. */
  const bool pay_sol = fill->num_acct_indices == 11;
  if (!eligible(msg, tx, signer, pay_sol)) return false;
  const uint8_t* data = fill->data;
  const uint64_t pay = amount_le(data + 8), get = amount_le(data + 16);
  const uint64_t base = 5000ULL * tx->num_required_sigs;
  uint64_t priority;
  bool show;
  if (!pay || !get ||
      !expiry_title(amount_le(data + 24), pages->confirmation,
                    sizeof(pages->confirmation)) ||
      !solana_reviewPriorityFee(tx, SOL_MAX_COMPUTE_UNITS, &priority, &show) ||
      !show || priority > UINT64_MAX - base)
    return false;
  char debit[40], credit[40], maker[45];
  size_t len = sizeof(maker);
  if (!b58enc(maker, &len, tx->accounts[0], 32)) return false;
  solana_formatTokenAmount(debit, sizeof(debit), pay, pay_sol ? "SOL" : "USDC",
                           pay_sol ? 9 : 6);
  solana_formatTokenAmount(credit, sizeof(credit), get,
                           pay_sol ? "USDC" : "SOL", pay_sol ? 6 : 9);
  pages->title = "SOLANA: JUPITERZ TO ME (5 BPS)";
  int n = snprintf(
      pages->terms, sizeof(pages->terms),
      "Pay %s, get %s\n%s\nMaker pays %llu (%llu priority) lamports", debit,
      credit,
      !pay_sol                    ? "Maker unwraps WSOL for my payout"
      : tx->num_instructions == 4 ? "+ SOL rent for my USDC account if new"
                                  : "My USDC account, no setup",
      (unsigned long long)(base + priority), (unsigned long long)priority);
  int m = snprintf(pages->consent, sizeof(pages->consent),
                   "Maker co-signer: %.16s\n%s\nVerify maker and amounts",
                   maker, maker + 16);
  return n > 0 && (size_t)n < sizeof(pages->terms) && m > 0 &&
         (size_t)m < sizeof(pages->consent) && pages_fit(pages);
}
