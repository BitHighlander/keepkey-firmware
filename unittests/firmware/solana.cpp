extern "C" {
#include "keepkey/board/draw.h"
#include "keepkey/board/keepkey_display.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/memory.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/home_sm.h"
#include "keepkey/firmware/storage.h"
#include "trezor/crypto/bip39.h"
#include "keepkey/firmware/clearsign_root.h"
#include "keepkey/firmware/solana.h"
#include "keepkey/firmware/solana_review.h"
#include "keepkey/firmware/solana_swap.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/curves.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
#include "trezor/crypto/ed25519-donna/ed25519-donna.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/ed25519-donna/ed25519.h"
}

#include "clearsign_test_cert.h"
#include "solana_real_vectors.h"
#include "solana_v1_vectors.h"
#include "solana_swap_vectors.h"
#include "kkconfirm_driver.h"
#include "test_board.h"
#include "pb_decode.h"
#include "pb_encode.h"
#include "gtest/gtest.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

TEST(Solana, FormatAmount) {
  char buf[32];

  solana_formatAmount(buf, sizeof(buf), 1000000000ULL);
  EXPECT_STREQ(buf, "1.000000000 SOL");

  solana_formatAmount(buf, sizeof(buf), 0);
  EXPECT_STREQ(buf, "0.000000000 SOL");

  solana_formatAmount(buf, sizeof(buf), 2500000000ULL);
  EXPECT_STREQ(buf, "2.500000000 SOL");
}

TEST(Solana, FormatTokenAmountUsesSignedDecimalsAndTrimsZeros) {
  char buf[48];

  solana_formatTokenAmount(buf, sizeof(buf), 2000, "USDC", 6);
  EXPECT_STREQ(buf, "0.002 USDC");

  solana_formatTokenAmount(buf, sizeof(buf), 1000000, "USDC", 6);
  EXPECT_STREQ(buf, "1 USDC");

  solana_formatTokenAmount(buf, sizeof(buf), 2000, "tokens", 2);
  EXPECT_STREQ(buf, "20 tokens");
}

TEST(Solana, MainnetUsdcIsFirmwareKnown) {
  const uint8_t usdc_mint[32] = {
      0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a, 0x3d, 0x65, 0xf3,
      0x6a, 0xab, 0xc9, 0x74, 0x31, 0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6,
      0xe0, 0xe4, 0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61};
  const SolanaKnownToken* token =
      solana_findKnownToken(SOL_TOKEN_PROGRAM, usdc_mint);
  ASSERT_NE(token, nullptr);
  EXPECT_STREQ(token->symbol, "USDC");
  EXPECT_EQ(token->decimals, 6);

  EXPECT_EQ(nullptr, solana_findKnownToken(SOL_TOKEN_2022_PROGRAM, usdc_mint));
  uint8_t unknown[32] = {0};
  EXPECT_EQ(solana_findKnownToken(SOL_TOKEN_PROGRAM, unknown), nullptr);
}

TEST(Solana, DerivesAndMatchesAssociatedTokenRecipientOwner) {
  /* Vector independently produced by @solana/web3.js
   * PublicKey.findProgramAddressSync with bump 251. */
  const uint8_t owner[32] = {0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a,
                             0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
                             0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92,
                             0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c};
  const uint8_t mint[32] = {0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a,
                            0x3d, 0x65, 0xf3, 0x6a, 0xab, 0xc9, 0x74, 0x31,
                            0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6, 0xe0, 0xe4,
                            0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61};
  const uint8_t expected_ata[32] = {
      0x67, 0x30, 0x2e, 0x49, 0x18, 0x94, 0xd7, 0x49, 0x2e, 0xa6, 0xbe,
      0x4f, 0x91, 0x4e, 0xa4, 0xf4, 0x5f, 0xa1, 0x42, 0xe6, 0x45, 0x86,
      0x7c, 0x91, 0x64, 0xa2, 0x76, 0xd5, 0xdd, 0x76, 0xf0, 0x76};

  uint8_t derived[32] = {0};
  ASSERT_TRUE(solana_deriveAssociatedTokenAddress(owner, SOL_TOKEN_PROGRAM,
                                                  mint, derived));
  EXPECT_EQ(memcmp(derived, expected_ata, sizeof(derived)), 0);

  SolanaSignTx msg = SolanaSignTx_init_zero;
  msg.token_recipient_owner_count = 1;
  msg.token_recipient_owner[0].size = sizeof(owner);
  memcpy(msg.token_recipient_owner[0].bytes, owner, sizeof(owner));
  uint8_t matched[32] = {0};
  ASSERT_TRUE(solana_findTokenRecipientOwner(&msg, SOL_TOKEN_PROGRAM, mint,
                                             expected_ata, matched));
  EXPECT_EQ(memcmp(matched, owner, sizeof(matched)), 0);

  uint8_t wrong_destination[32];
  memset(wrong_destination, 0x44, sizeof(wrong_destination));
  memset(matched, 0xaa, sizeof(matched));
  EXPECT_FALSE(solana_findTokenRecipientOwner(&msg, SOL_TOKEN_PROGRAM, mint,
                                              wrong_destination, matched));
  for (uint8_t byte : matched) EXPECT_EQ(byte, 0xaa);
}

TEST(Solana, ParseSystemTransfer) {
  /* Construct a minimal Solana transaction with a system transfer.
   *
   * Format:
   *   [header: 3 bytes]
   *   [compact-u16: num_accounts]
   *   [account keys: N * 32 bytes]
   *   [recent_blockhash: 32 bytes]
   *   [compact-u16: num_instructions]
   *   [instruction: program_idx, compact-u16 acct_count, acct_indices,
   *                 compact-u16 data_len, data]
   */
  uint8_t raw[256];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1; /* num_required_sigs */
  raw[pos++] = 0; /* num_readonly_signed */
  raw[pos++] = 1; /* num_readonly_unsigned (system program) */

  /* 3 accounts: sender, recipient, system program */
  raw[pos++] = 3; /* compact-u16 */

  /* Account 0: sender (32 bytes of 0x11) */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  /* Account 1: recipient (32 bytes of 0x22) */
  memset(raw + pos, 0x22, 32);
  pos += 32;
  /* Account 2: system program (all zeros) */
  memset(raw + pos, 0x00, 32);
  pos += 32;

  /* Recent blockhash (32 bytes) */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 1 instruction */
  raw[pos++] = 1; /* compact-u16 */

  /* Instruction: system transfer */
  raw[pos++] = 2;  /* program_id index (system program) */
  raw[pos++] = 2;  /* compact-u16: 2 account indices */
  raw[pos++] = 0;  /* from (account 0) */
  raw[pos++] = 1;  /* to (account 1) */
  raw[pos++] = 12; /* compact-u16: data length */

  /* System transfer instruction data:
   * u32 LE instruction type (2 = Transfer)
   * u64 LE lamports */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  /* 1 SOL = 1000000000 = 0x3B9ACA00 */
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_TRUE(solana_parseTx(raw, pos, &tx));

  EXPECT_EQ(tx.num_accounts, 3);
  EXPECT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[0].lamports, 1000000000ULL);

  /* Verify from/to accounts */
  uint8_t expected_from[32], expected_to[32];
  memset(expected_from, 0x11, 32);
  memset(expected_to, 0x22, 32);
  EXPECT_TRUE(memcmp(tx.instructions[0].from, expected_from, 32) == 0);
  EXPECT_TRUE(memcmp(tx.instructions[0].to, expected_to, 32) == 0);
}

TEST(Solana, ParseMultiInstruction) {
  /* Transaction with 2 system transfers */
  uint8_t raw[512];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 4 accounts */
  raw[pos++] = 4;
  memset(raw + pos, 0x11, 32);
  pos += 32; /* account 0: sender */
  memset(raw + pos, 0x22, 32);
  pos += 32; /* account 1: recipient 1 */
  memset(raw + pos, 0x33, 32);
  pos += 32; /* account 2: recipient 2 */
  memset(raw + pos, 0x00, 32);
  pos += 32; /* account 3: system program */

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 2 instructions */
  raw[pos++] = 2;

  /* Instruction 1: transfer 1 SOL to acct 1 */
  raw[pos++] = 3; /* program = system */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  /* Instruction 2: transfer 2 SOL to acct 2 */
  raw[pos++] = 3;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 2;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0x94;
  raw[pos++] = 0x35;
  raw[pos++] = 0x77;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_TRUE(solana_parseTx(raw, pos, &tx));

  EXPECT_EQ(tx.num_instructions, 2);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[0].lamports, 1000000000ULL);
  EXPECT_EQ(tx.instructions[1].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[1].lamports, 2000000000ULL);
}

TEST(Solana, ParseSPLTokenTransfer) {
  /* Transaction with a SPL token transfer instruction */
  uint8_t raw[512];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 4 accounts: source_ata, dest_ata, authority, token_program */
  raw[pos++] = 4;
  memset(raw + pos, 0x11, 32);
  pos += 32; /* account 0: source ATA */
  memset(raw + pos, 0x22, 32);
  pos += 32; /* account 1: dest ATA */
  memset(raw + pos, 0x33, 32);
  pos += 32; /* account 2: authority */
  /* account 3: SPL Token program */
  memcpy(raw + pos, SOL_TOKEN_PROGRAM, 32);
  pos += 32;

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 1 instruction */
  raw[pos++] = 1;

  /* SPL Token Transfer */
  raw[pos++] = 3; /* program index = token program */
  raw[pos++] = 3; /* 3 accounts */
  raw[pos++] = 0; /* source */
  raw[pos++] = 1; /* dest */
  raw[pos++] = 2; /* authority */
  raw[pos++] = 9; /* data length */
  raw[pos++] = 3; /* instruction type = Transfer */
  /* amount: 1000000 (1 USDC) in LE */
  raw[pos++] = 0x40;
  raw[pos++] = 0x42;
  raw[pos++] = 0x0F;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  SolanaParsedTx tx;
  /* Unchecked SPL Transfer carries no signed mint (the token being moved is not
   * provable), so the transaction is now OPAQUE — it requires AdvancedMode
   * blind-signing rather than clear-signing. The instruction is still parsed.
   */
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);

  EXPECT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_TRANSFER);
  EXPECT_EQ(tx.instructions[0].amount, 1000000ULL);
}

TEST(Solana, Token2022TransferCheckedIsVerified) {
  uint8_t raw[512];
  size_t pos = 0;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 5; /* source, mint, dest, authority, token-2022 program */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x33, 32);
  pos += 32;
  memset(raw + pos, 0x44, 32);
  pos += 32;
  memcpy(raw + pos, SOL_TOKEN_2022_PROGRAM, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32);
  pos += 32;
  raw[pos++] = 1; /* 1 instruction */
  raw[pos++] = 4; /* program index = token-2022 */
  raw[pos++] = 4; /* 4 accounts */
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 2;
  raw[pos++] = 3;
  raw[pos++] = 10; /* data length */
  raw[pos++] = 12; /* TransferChecked */
  raw[pos++] = 0x40;
  raw[pos++] = 0x42;
  raw[pos++] = 0x0F;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 6; /* decimals */

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
}

/* Helper: build a Vote UpdateValidatorIdentity tx with the given instruction
 * data length (4 = canonical; >4 = trailing bytes). Accounts: vote(0),
 * new-validator(1), authority(2), vote-program. */
static size_t build_vote_update_validator(uint8_t* raw, uint16_t data_len) {
  size_t pos = 0;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 4;
  memset(raw + pos, 0x11, 32);
  pos += 32; /* vote account (idx 0) */
  memset(raw + pos, 0x22, 32);
  pos += 32; /* new validator (idx 1) */
  memset(raw + pos, 0x33, 32);
  pos += 32; /* authority (idx 2) */
  memcpy(raw + pos, SOL_VOTE_PROGRAM, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32);
  pos += 32; /* blockhash */
  raw[pos++] = 1;
  raw[pos++] = 3; /* program index = vote */
  raw[pos++] = 3; /* 3 accounts */
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 2;
  raw[pos++] = (uint8_t)data_len;
  raw[pos++] = 4; /* UpdateValidatorIdentity discriminator (le32) */
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  for (uint16_t i = 4; i < data_len; i++) raw[pos++] = 0x77; /* trailing */
  return pos;
}

TEST(Solana, VoteUpdateValidatorReadsAccountNotData) {
  uint8_t raw[512];
  size_t pos = build_vote_update_validator(raw, 4); /* canonical */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_VOTE_UPDATE_VALIDATOR);
  /* The new validator must be account index 1 (0x22..), never fabricated data.
   */
  uint8_t expected[32];
  memset(expected, 0x22, 32);
  EXPECT_EQ(0, memcmp(tx.instructions[0].extra, expected, 32));
}

TEST(Solana, VoteUpdateValidatorRejectsTrailingBytes) {
  uint8_t raw[512];
  /* 4-byte discriminator + 32 fabricated bytes — used to be displayed as a
   * fake validator; now non-canonical, so the tx is opaque (blind-sign only).
   */
  size_t pos = build_vote_update_validator(raw, 36);
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

TEST(Solana, PriorityFeeOverflowSafe) {
  uint64_t fee = 0;
  /* The wrap-to-zero case: price=UINT64_MAX, limit=1. A naive
   * (price*limit + 999999)/1e6 wraps to 0; the real fee is 18446.744073710 SOL
   * (= 18446744073710 lamports) and must be shown, not hidden. */
  EXPECT_TRUE(solana_priority_fee_lamports(UINT64_MAX, 1, &fee));
  EXPECT_EQ(fee, 18446744073710ULL);

  /* Typical fee: 1000 micro-lamports/CU * 200000 CU / 1e6 = 200 lamports. */
  EXPECT_TRUE(solana_priority_fee_lamports(1000, 200000, &fee));
  EXPECT_EQ(fee, 200ULL);

  /* Sub-lamport fee rounds UP (fees are charged even for one CU). */
  EXPECT_TRUE(solana_priority_fee_lamports(1, 1, &fee));
  EXPECT_EQ(fee, 1ULL);

  /* A fee that truly exceeds u64 lamports is rejected, never saturated. */
  EXPECT_FALSE(solana_priority_fee_lamports(UINT64_MAX, UINT64_MAX, &fee));
}

TEST(Solana, PriorityFeeCalculationIsRoundedAndOverflowSafe) {
  uint64_t fee = 0;
  ASSERT_TRUE(solana_priority_fee_lamports(50000000, 1400000, &fee));
  EXPECT_EQ(fee, 70000000ULL);

  /* Solana caps even an explicit request above 1.4M CU; the raw UINT32_MAX
   * request must not be multiplied by the price. */
  ASSERT_TRUE(solana_priority_fee_lamports(2000000, UINT32_MAX, &fee));
  EXPECT_EQ(fee, 2800000ULL);
  ASSERT_TRUE(solana_priority_fee_lamports(1, UINT64_MAX, &fee));
  EXPECT_EQ(fee, 2ULL); /* ceil(1.4) */
}

// Without SetComputeUnitLimit the fee is charged on the runtime's default
// request, not the 1.4M cap: [SetComputeUnitPrice, Transfer] is 203,000 CUs.
TEST(Solana, PriorityFeeWithoutExplicitLimitUsesDerivedDefault) {
  SolanaParsedTx tx = {};
  tx.num_instructions = 2;
  tx.instructions[0].type = SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE;
  tx.instructions[1].type = SOL_INSTR_SYSTEM_TRANSFER;
  EXPECT_EQ(203000u, solana_defaultComputeUnitLimit(&tx));
  uint64_t fee = 0;
  ASSERT_TRUE(solana_priority_fee_lamports(
      1000000, solana_defaultComputeUnitLimit(&tx), &fee));
  EXPECT_EQ(203000u, fee);

  // Many instructions still stop at the per-transaction cap.
  tx.num_instructions = SOL_MAX_INSTRUCTIONS;
  for (uint8_t i = 1; i < tx.num_instructions; i++) {
    tx.instructions[i].type = SOL_INSTR_SYSTEM_TRANSFER;
  }
  ASSERT_GT(solana_defaultComputeUnitLimit(&tx), SOL_MAX_COMPUTE_UNITS);
  ASSERT_TRUE(solana_priority_fee_lamports(
      1000000, solana_defaultComputeUnitLimit(&tx), &fee));
  EXPECT_EQ(1400000u, fee);
}

TEST(Solana, ParseAssociatedTokenAccountCreate) {
  uint8_t raw[512];
  size_t pos = 0;

  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 3;

  raw[pos++] = 7;
  memset(raw + pos, 0x11, 32);
  pos += 32; /* funder */
  memset(raw + pos, 0x22, 32);
  pos += 32; /* ata */
  memset(raw + pos, 0x33, 32);
  pos += 32; /* owner */
  memset(raw + pos, 0x44, 32);
  pos += 32; /* mint */
  memcpy(raw + pos, SOL_SYSTEM_PROGRAM, 32);
  pos += 32; /* system program */
  memcpy(raw + pos, SOL_TOKEN_PROGRAM, 32);
  pos += 32; /* token program */
  memcpy(raw + pos, SOL_ATA_PROGRAM, 32);
  pos += 32; /* program */

  memset(raw + pos, 0xBB, 32);
  pos += 32;

  raw[pos++] = 1;
  raw[pos++] = 6; /* ata program */
  raw[pos++] = 6; /* 6 account indices */
  for (int i = 0; i < 6; i++) raw[pos++] = (uint8_t)i;
  raw[pos++] = 0; /* empty data */

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_TRUE(solana_parseTx(raw, pos, &tx));
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_ATA_CREATE);
  EXPECT_TRUE(tx.instructions[0].has_mint);
}

TEST(Solana, ParseComputeBudgetUnitPrice) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  raw[pos++] = 2;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memcpy(raw + pos, SOL_COMPUTE_BUDGET_PROGRAM, 32);
  pos += 32;

  memset(raw + pos, 0xBB, 32);
  pos += 32;

  raw[pos++] = 1;
  raw[pos++] = 1; /* compute budget program */
  raw[pos++] = 0; /* no account indices */
  raw[pos++] = 9; /* data length */
  raw[pos++] = 3; /* SetComputeUnitPrice */
  raw[pos++] = 0x40;
  raw[pos++] = 0x42;
  raw[pos++] = 0x0F;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_TRUE(solana_parseTx(raw, pos, &tx));
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE);
  EXPECT_EQ(tx.instructions[0].extra_value, 1000000ULL);
}

TEST(Solana, UnknownProgram) {
  uint8_t raw[256];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 2 accounts */
  raw[pos++] = 2;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0xFF, 32);
  pos += 32; /* unknown program */

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 1 instruction */
  raw[pos++] = 1;
  raw[pos++] = 1; /* program index = 1 (unknown) */
  raw[pos++] = 1;
  raw[pos++] = 0; /* 1 account */
  raw[pos++] = 4; /* data length */
  raw[pos++] = 0xDE;
  raw[pos++] = 0xAD;
  raw[pos++] = 0xBE;
  raw[pos++] = 0xEF;

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  ASSERT_FALSE(solana_parseTx(raw, pos, &tx));
  EXPECT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
}

TEST(Solana, NullTransactionIsMalformed) {
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(nullptr, 64, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_FALSE(solana_parseTx(nullptr, 64, &tx));
}

TEST(Solana, ParseTxTooShort) {
  uint8_t raw[2] = {0, 0};
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, sizeof(raw), &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_FALSE(solana_parseTx(raw, sizeof(raw), &tx));
}

/* #550 boundary regressions, requested by independent review before PR #557
 * merged (and only added afterward, in round 4's remediation, per #583).
 * tx->accounts[] has exactly SOL_MAX_ACCOUNTS entries; num_accounts must
 * never be stored or used as a loop bound, whether it's a small overage
 * (up to 255, which would read past the array as a uint16_t loop bound) or a
 * value that silently wraps to a small/zero uint8_t (256, 512, ...), which
 * would have reintroduced the original signer-check bypass this fix closed.
 * A key list that is not all there is MALFORMED. */
TEST(Solana, RejectsAccountCountsAboveTheLimitOrWrapping) {
  /* Header (1 signer, 0 readonly signed, 1 readonly unsigned), then the
   * compact-u16 account count: one past the limit, 256 (0x80 0x02) and 512
   * (0x80 0x04). */
  const std::vector<std::vector<uint8_t>> counts = {
      {33}, {SOL_MAX_ACCOUNTS + 1}, {0x80, 0x02}, {0x80, 0x04}};
  for (const auto& count : counts) {
    std::vector<uint8_t> raw = {1, 0, 1};
    raw.insert(raw.end(), count.begin(), count.end());
    SolanaParsedTx tx;
    EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_MALFORMED)
        << (int)count.back();
  }
}

/* F-715-1: a complete oversized key list blind-signs (OPAQUE) with only the
 * signers loaded, so the fsm still requires the derived key to be a signer.
 * Legacy and v0, including counts that would wrap a uint8_t. */
TEST(Solana, OversizedAccountListsAreOpaqueWithTheSignersLoaded) {
  const std::vector<std::vector<uint8_t>> counts = {
      {SOL_MAX_ACCOUNTS + 1}, {0x80, 0x02}, {0x80, 0x04}};
  const size_t num_keys[] = {SOL_MAX_ACCOUNTS + 1, 256, 512};
  for (bool v0 : {false, true}) {
    for (size_t c = 0; c < counts.size(); c++) {
      SCOPED_TRACE(testing::Message() << "v0=" << v0 << " keys=" << num_keys[c]);
      std::vector<uint8_t> raw;
      if (v0) raw.push_back(0x80);
      raw.insert(raw.end(), {2, 0, 1}); /* two signers */
      raw.insert(raw.end(), counts[c].begin(), counts[c].end());
      for (size_t k = 0; k < num_keys[c]; k++) {
        raw.insert(raw.end(), 32, k < 3 ? (uint8_t)(0x11 * (k + 1)) : 0x77);
      }
      raw.insert(raw.end(), 32, 0xBB); /* blockhash */

      SolanaParsedTx tx;
      ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
                SOL_TX_REVIEW_OPAQUE);
      EXPECT_EQ(tx.num_accounts, 2);
      EXPECT_EQ(tx.num_static_accounts, 2);
      uint8_t key[32];
      memset(key, 0x11, sizeof(key));
      EXPECT_TRUE(solana_signerInTx(key, &tx));
      memset(key, 0x22, sizeof(key));
      EXPECT_TRUE(solana_signerInTx(key, &tx));
      memset(key, 0x33, sizeof(key)); /* third key: not a signer */
      EXPECT_FALSE(solana_signerInTx(key, &tx));

      raw.pop_back(); /* blockhash one byte short */
      EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
                SOL_TX_REVIEW_MALFORMED);
    }
  }

  /* More signers than accounts[] holds cannot fit a Solana packet. */
  std::vector<uint8_t> raw = {SOL_MAX_ACCOUNTS + 1, 0, 0, 40};
  raw.insert(raw.end(), 41 * 32, 0x11);
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_MALFORMED);
}

/* The 0xFF off-chain message envelope is never a transaction, with or
 * without the 0x00 signature-count prefix. A later version stays opaque with
 * no keys loaded: the fsm then needs the derived key inside the message. */
TEST(Solana, OffchainEnvelopeIsMalformedLaterVersionsOpaque) {
  const std::string envelope =
      std::string("\xff" "solana offchain", 16) + std::string("\0\0\x05\0hello", 9);
  std::vector<uint8_t> raw(envelope.begin(), envelope.end());
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_MALFORMED);
  raw.insert(raw.begin(), 0x00);
  EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_MALFORMED);

  for (uint8_t version : {0x82, 0xFE}) {
    std::vector<uint8_t> later = {version, 1, 0, 0};
    later.insert(later.end(), 64, 0x22);
    EXPECT_EQ(solana_inspectTx(later.data(), later.size(), &tx),
              SOL_TX_REVIEW_OPAQUE);
    EXPECT_EQ(tx.num_accounts, 0);
  }

  uint8_t key[32];
  memset(key, 0x22, sizeof(key));
  std::vector<uint8_t> msg(40, 0x00);
  EXPECT_FALSE(solana_messageCarriesKey(msg.data(), msg.size(), key));
  memset(msg.data() + 8, 0x22, 32); /* the last possible offset */
  EXPECT_TRUE(solana_messageCarriesKey(msg.data(), msg.size(), key));
  EXPECT_FALSE(solana_messageCarriesKey(msg.data(), 39, key));
}

/* Certified lookup material that cannot fit stays refused when the static
 * list alone is oversized (SRS R-1.4: honoured fully or refused). */
TEST(Solana, OversizedStaticListWithTrustedLutIsMalformed) {
  std::vector<uint8_t> raw = {0x80, 1, 0, 1, SOL_MAX_ACCOUNTS + 1};
  raw.insert(raw.end(), (SOL_MAX_ACCOUNTS + 1) * 32, 0x11);
  raw.insert(raw.end(), 32, 0xBB); /* blockhash */
  raw.insert(raw.end(), {0, 1});   /* 0 instructions, 1 lookup table */
  raw.insert(raw.end(), 32, 0x55);
  raw.insert(raw.end(), {1, 0, 0}); /* one writable index */
  const uint8_t lut[1][SOL_PUBKEY_SIZE] = {{0x44}};
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTxWithTrustedLut(raw.data(), raw.size(), lut, 1, &tx),
            SOL_TX_REVIEW_MALFORMED);
  EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
}

TEST(Solana, RejectsTrailingBytes) {
  /* Build a valid 1-instruction system transfer, then append extra bytes */
  uint8_t raw[256];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 3 accounts */
  raw[pos++] = 3;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 1 instruction */
  raw[pos++] = 1;
  raw[pos++] = 2; /* program = system */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  /* Verify the base transaction parses OK */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_TRUE(solana_parseTx(raw, pos, &tx));

  /* Append trailing garbage */
  raw[pos++] = 0xDE;
  raw[pos++] = 0xAD;

  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));
}

TEST(Solana, RejectsOOBAccountIndex) {
  /* Transaction with acct_indices[0] = 99 (> num_accounts) */
  uint8_t raw[256];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 3 accounts */
  raw[pos++] = 3;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 1 instruction */
  raw[pos++] = 1;
  raw[pos++] = 2;  /* program = system */
  raw[pos++] = 2;  /* 2 account indices */
  raw[pos++] = 99; /* OOB: only 3 accounts exist */
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));
}

TEST(Solana, RejectsExcessInstructions) {
  /* Transaction with num_instructions = 9 (max is 8) */
  uint8_t raw[256];
  size_t pos = 0;

  /* Header */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  /* 2 accounts */
  raw[pos++] = 2;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  /* Blockhash */
  memset(raw + pos, 0xBB, 32);
  pos += 32;

  /* 9 instructions (exceeds limit of 8), each minimal but well-formed:
   * program_idx + zero account indices + zero data bytes */
  raw[pos++] = 9;
  for (int i = 0; i < 9; i++) {
    raw[pos++] = 1; /* program = account 1 */
    raw[pos++] = 0; /* no account indices */
    raw[pos++] = 0; /* no data */
  }

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));

  /* A claimed instruction count with truncated bodies is malformed */
  uint8_t truncated[256];
  memcpy(truncated, raw, pos - 27);
  EXPECT_EQ(solana_inspectTx(truncated, pos - 27, &tx),
            SOL_TX_REVIEW_MALFORMED);
}

TEST(Solana, VersionedMessageNoLookupTablesIsVerified) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 0x80; /* v0 prefix */
  raw[pos++] = 1;    /* num_required_sigs */
  raw[pos++] = 0;    /* num_readonly_signed */
  raw[pos++] = 1;    /* num_readonly_unsigned */

  raw[pos++] = 3; /* static accounts */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32; /* system program */

  memset(raw + pos, 0xBB, 32);
  pos += 32; /* blockhash */

  raw[pos++] = 1; /* instructions */
  raw[pos++] = 2; /* program = system */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;  /* account indices */
  raw[pos++] = 12; /* data length */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  raw[pos++] = 0; /* zero lookup tables */

  /* A v0 message whose instructions touch only static accounts is as
   * verifiable as a legacy message — swap providers build these. */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_FALSE(tx.has_address_lookups);
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 0));
  EXPECT_FALSE(solana_certifiedLutShapeMatches(&tx, 1));
  EXPECT_TRUE(solana_parseTx(raw, pos, &tx));
  ASSERT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[0].lamports, 1000000000ULL);
  uint8_t expected_to[32];
  memset(expected_to, 0x22, 32);
  EXPECT_EQ(memcmp(tx.instructions[0].to, expected_to, 32), 0);
}

// A zero-LUT v0 message can verify, so its header must pass Solana's own
// sanitize rules first: a writable fee payer, and signer plus read-only
// unsigned ranges inside the three static keys.
TEST(Solana, VersionedMessageWithInvalidHeaderIsMalformed) {
  struct Header {
    uint8_t sigs, ro_signed, ro_unsigned;
    SolanaTxReview review;
  };
  const Header headers[] = {
      {1, 0, 1, SOL_TX_REVIEW_VERIFIED},  /* control */
      {1, 0, 2, SOL_TX_REVIEW_VERIFIED},  /* 1 + 2 == 3 static keys */
      {0, 0, 1, SOL_TX_REVIEW_MALFORMED}, /* no signer */
      {1, 1, 1, SOL_TX_REVIEW_MALFORMED}, /* no writable signer */
      {4, 0, 0, SOL_TX_REVIEW_MALFORMED}, /* more signers than keys */
      {1, 0, 3, SOL_TX_REVIEW_MALFORMED}, /* ranges overlap */
  };
  for (const Header& h : headers) {
    SCOPED_TRACE(testing::Message() << int(h.sigs) << "," << int(h.ro_signed)
                                    << "," << int(h.ro_unsigned));
    uint8_t raw[256];
    size_t pos = 0;
    raw[pos++] = 0x80; /* v0 prefix */
    raw[pos++] = h.sigs;
    raw[pos++] = h.ro_signed;
    raw[pos++] = h.ro_unsigned;
    raw[pos++] = 3; /* static accounts */
    memset(raw + pos, 0x11, 32);
    pos += 32;
    memset(raw + pos, 0x22, 32);
    pos += 32;
    memset(raw + pos, 0x00, 32); /* system program */
    pos += 32;
    memset(raw + pos, 0xBB, 32); /* blockhash */
    pos += 32;
    raw[pos++] = 1; /* instructions */
    raw[pos++] = 2; /* program = system */
    raw[pos++] = 2;
    raw[pos++] = 0;
    raw[pos++] = 1;
    raw[pos++] = 12;
    const uint8_t transfer[12] = {2, 0, 0, 0, 0x00, 0xCA, 0x9A, 0x3B};
    memcpy(raw + pos, transfer, sizeof(transfer));
    pos += sizeof(transfer);
    raw[pos++] = 0; /* zero lookup tables */
    SolanaParsedTx tx;
    EXPECT_EQ(solana_inspectTx(raw, pos, &tx), h.review);
  }
}

// Legacy messages get the same header sanitize rules as v0, before any
// review classification, including the opaque path for too many accounts.
TEST(Solana, LegacyMessageWithInvalidHeaderIsMalformed) {
  struct Header {
    uint8_t sigs, ro_signed, ro_unsigned, accounts;
    SolanaTxReview review;
  };
  const Header headers[] = {
      {1, 0, 1, 3, SOL_TX_REVIEW_VERIFIED},  /* control */
      {1, 0, 2, 3, SOL_TX_REVIEW_VERIFIED},  /* 1 + 2 == 3 static keys */
      {0, 0, 1, 3, SOL_TX_REVIEW_MALFORMED}, /* no signer */
      {1, 1, 1, 3, SOL_TX_REVIEW_MALFORMED}, /* no writable signer */
      {4, 0, 0, 3, SOL_TX_REVIEW_MALFORMED}, /* more signers than keys */
      {1, 0, 3, 3, SOL_TX_REVIEW_MALFORMED}, /* ranges overlap */
      /* F-715-1: an oversized list blind-signs, signers still checked. */
      {1, 0, 1, SOL_MAX_ACCOUNTS + 1, SOL_TX_REVIEW_OPAQUE},
      {1, 1, 1, SOL_MAX_ACCOUNTS + 1, SOL_TX_REVIEW_MALFORMED},
  };
  for (const Header& h : headers) {
    SCOPED_TRACE(testing::Message()
                 << int(h.sigs) << "," << int(h.ro_signed) << ","
                 << int(h.ro_unsigned) << "," << int(h.accounts));
    std::vector<uint8_t> raw = {h.sigs, h.ro_signed, h.ro_unsigned, h.accounts};
    raw.insert(raw.end(), 32, 0x11);
    raw.insert(raw.end(), 32, 0x22);
    for (uint8_t i = 2; i < h.accounts; i++) raw.insert(raw.end(), 32, 0x00);
    raw.insert(raw.end(), 32, 0xBB); /* blockhash */
    raw.insert(raw.end(), {1, 2, 2, 0, 1, 12, 2, 0, 0, 0});
    raw.insert(raw.end(), {0x00, 0xCA, 0x9A, 0x3B, 0, 0, 0, 0});
    SolanaParsedTx tx;
    EXPECT_EQ(h.review, solana_inspectTx(raw.data(), raw.size(), &tx));
  }
}

TEST(Solana, X402ZeroLookupV0UsdcPaymentIsVerified) {
  /* Self-contained x402 shape: sponsor fee payer + user authority, compute
   * limit, compute price, SPL TransferChecked, memo, and zero ALT entries. */
  const uint8_t usdc_mint[32] = {
      0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a, 0x3d, 0x65, 0xf3,
      0x6a, 0xab, 0xc9, 0x74, 0x31, 0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6,
      0xe0, 0xe4, 0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61};
  const uint8_t destination_ata[32] = {
      0x67, 0x30, 0x2e, 0x49, 0x18, 0x94, 0xd7, 0x49, 0x2e, 0xa6, 0xbe,
      0x4f, 0x91, 0x4e, 0xa4, 0xf4, 0x5f, 0xa1, 0x42, 0xe6, 0x45, 0x86,
      0x7c, 0x91, 0x64, 0xa2, 0x76, 0xd5, 0xdd, 0x76, 0xf0, 0x76};
  uint8_t raw[512];
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 */
  raw[pos++] = 2;    /* sponsor + token authority */
  raw[pos++] = 0;
  raw[pos++] = 3; /* compute, token and memo programs are readonly */

  raw[pos++] = 8;
  memset(raw + pos, 0x10, 32); /* sponsor / fee payer */
  pos += 32;
  memset(raw + pos, 0x20, 32); /* user token authority */
  pos += 32;
  memset(raw + pos, 0x30, 32); /* source token account */
  pos += 32;
  memcpy(raw + pos, destination_ata, 32);
  pos += 32;
  memcpy(raw + pos, usdc_mint, 32);
  pos += 32;
  memcpy(raw + pos, SOL_COMPUTE_BUDGET_PROGRAM, 32);
  pos += 32;
  memcpy(raw + pos, SOL_TOKEN_PROGRAM, 32);
  pos += 32;
  memcpy(raw + pos, SOL_MEMO_PROGRAM, 32);
  pos += 32;
  memset(raw + pos, 0xbb, 32); /* recent blockhash */
  pos += 32;

  raw[pos++] = 4; /* instructions */

  raw[pos++] = 5; /* ComputeBudget::SetComputeUnitLimit */
  raw[pos++] = 0;
  raw[pos++] = 5;
  raw[pos++] = SOL_CB_SET_COMPUTE_UNIT_LIMIT;
  raw[pos++] = 0xc0;
  raw[pos++] = 0xd4;
  raw[pos++] = 0x01;
  raw[pos++] = 0x00; /* 120000 */

  raw[pos++] = 5; /* ComputeBudget::SetComputeUnitPrice */
  raw[pos++] = 0;
  raw[pos++] = 9;
  raw[pos++] = SOL_CB_SET_COMPUTE_UNIT_PRICE;
  raw[pos++] = 0xe8;
  raw[pos++] = 0x03;
  for (int i = 0; i < 6; i++) raw[pos++] = 0; /* 1000 micro-lamports */

  raw[pos++] = 6; /* SPL Token::TransferChecked */
  raw[pos++] = 4;
  raw[pos++] = 2; /* source */
  raw[pos++] = 4; /* mint */
  raw[pos++] = 3; /* destination ATA */
  raw[pos++] = 1; /* authority */
  raw[pos++] = 10;
  raw[pos++] = SOL_TOKEN_TRANSFER_CHECKED_IX;
  raw[pos++] = 0xd0;
  raw[pos++] = 0x07;
  for (int i = 0; i < 6; i++) raw[pos++] = 0; /* amount 2000 */
  raw[pos++] = 6;                             /* decimals */

  raw[pos++] = 7; /* Memo */
  raw[pos++] = 1;
  raw[pos++] = 1; /* authority signer */
  const char* x402_memo = "00112233445566778899aabbccddeeff";
  const size_t x402_memo_len = strlen(x402_memo);
  raw[pos++] = (uint8_t)x402_memo_len;
  memcpy(raw + pos, x402_memo, x402_memo_len);
  pos += x402_memo_len;

  raw[pos++] = 0; /* zero address-lookup tables */

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_instructions, 4);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT);
  EXPECT_EQ(tx.instructions[1].type, SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE);
  ASSERT_EQ(tx.instructions[2].type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
  EXPECT_EQ(tx.instructions[2].amount, 2000);
  EXPECT_EQ(tx.instructions[2].extra_u8, 6);
  EXPECT_EQ(memcmp(tx.instructions[2].mint, usdc_mint, 32), 0);
  EXPECT_EQ(memcmp(tx.instructions[2].to, destination_ata, 32), 0);
  EXPECT_EQ(tx.instructions[3].type, SOL_INSTR_MEMO);
}

TEST(Solana, VersionedMessageWithUnreferencedLookupTableIsOpaque) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 0x80; /* v0 prefix */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  raw[pos++] = 3;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  memset(raw + pos, 0xBB, 32);
  pos += 32;

  raw[pos++] = 1;
  raw[pos++] = 2;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;      /* table key */
  raw[pos++] = 1; /* writable indexes count */
  raw[pos++] = 0; /* writable index */
  raw[pos++] = 2; /* readonly indexes count */
  raw[pos++] = 1;
  raw[pos++] = 2;

  /* x402 clear-sign support is deliberately zero-LUT only. Even an
   * unreferenced table keeps the message behind the opaque AdvancedMode gate
   * until the device can resolve and authenticate lookup-table state. */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));
}

/* SRS R-5.1: more lookup entries than a certified proof may bind still makes
 * an UNcertified message opaque, but its tail must be parsed first -- a
 * malformed message is refused, never handed to the blind-sign path. */
/* The certified LUT proof, built here from its documented preimage rather
 * than by the code under test: "KeepKeySolanaTxAccounts/1" || sha256(message)
 * || count(le32) || keys, signed by a delegate the (test) root certified for
 * Solana. It binds the message, the keys, their order and their count. */
TEST(Solana, CertifiedLookupProofBindsMessageKeysOrderAndScope) {
  static const uint8_t root_priv[32] = {
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
      0xcc, 0xdd, 0xee, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11};
  static const uint8_t delegate_priv[32] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                            7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                            7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
  uint8_t root_pub[33], delegate_pub[33];
  ecdsa_get_public_key33(&secp256k1, root_priv, root_pub);
  ecdsa_get_public_key33(&secp256k1, delegate_priv, delegate_pub);
  clearsign_root_set_test_root(root_pub);

  auto mint = [&](uint32_t scope) {
    return rootCert(root_priv, delegate_pub, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
                    scope, 1818806400u, "Test Delegate");
  };
  const std::vector<uint8_t> cert = mint(CLEARSIGN_SCOPE_SOLANA);

  const std::vector<uint8_t> message = {1, 0, 1, 2, 0xAA, 0xBB, 0xCC};
  uint8_t keys[2][32];
  memset(keys[0], 0x41, 32);
  memset(keys[1], 0x42, 32);
  std::vector<uint8_t> pre((const uint8_t*)"KeepKeySolanaTxAccounts/1",
                           (const uint8_t*)"KeepKeySolanaTxAccounts/1" + 25);
  uint8_t h[32];
  sha256_Raw(message.data(), message.size(), h);
  pre.insert(pre.end(), h, h + 32);
  pre.insert(pre.end(), {2, 0, 0, 0});
  pre.insert(pre.end(), keys[0], keys[0] + 32);
  pre.insert(pre.end(), keys[1], keys[1] + 32);
  uint8_t digest[32], sig[64];
  sha256_Raw(pre.data(), pre.size(), digest);
  ASSERT_EQ(
      0, ecdsa_sign_digest(&secp256k1, delegate_priv, digest, sig, NULL, NULL));

  auto ok = [&](const std::vector<uint8_t>& raw, const uint8_t (*k)[32],
                size_t n, const std::vector<uint8_t>& c, const uint8_t* sg) {
    return solana_lut_accounts_certified(raw.data(), raw.size(), k, n, c.data(),
                                         c.size(), sg, 64);
  };
  EXPECT_TRUE(ok(message, keys, 2, cert, sig));
  std::vector<uint8_t> unsigned_tx(1, 0); /* zero signature count prefix */
  unsigned_tx.insert(unsigned_tx.end(), message.begin(), message.end());
  EXPECT_TRUE(ok(unsigned_tx, keys, 2, cert, sig));

  std::vector<uint8_t> other = message;
  other.back() ^= 1;
  EXPECT_FALSE(ok(other, keys, 2, cert, sig)) << "another message";
  uint8_t swapped[2][32];
  memcpy(swapped[0], keys[1], 32);
  memcpy(swapped[1], keys[0], 32);
  EXPECT_FALSE(ok(message, swapped, 2, cert, sig)) << "reordered keys";
  EXPECT_FALSE(ok(message, keys, 1, cert, sig)) << "dropped key";
  EXPECT_FALSE(ok(message, keys, 2, mint(1), sig)) << "EVM-scoped certificate";
  uint8_t bad[64];
  memcpy(bad, sig, 64);
  bad[10] ^= 1;
  EXPECT_FALSE(ok(message, keys, 2, cert, bad)) << "altered signature";

  clearsign_root_set_test_root(NULL);
}

TEST(Solana, OversizedLookupSectionStillRefusesAMalformedTail) {
  uint8_t raw[256];
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 prefix */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 3; /* static accounts: payer, recipient, system program */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 1; /* one system transfer, static accounts only */
  raw[pos++] = 2;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  const uint8_t transfer[12] = {2, 0, 0, 0, 0x00, 0xCA, 0x9A, 0x3B};
  memcpy(raw + pos, transfer, sizeof(transfer));
  pos += sizeof(transfer);
  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = SOL_MAX_LUT_ACCOUNTS + 1; /* writable indexes */
  for (int i = 0; i <= SOL_MAX_LUT_ACCOUNTS; i++) raw[pos++] = (uint8_t)i;
  raw[pos++] = 0; /* readonly indexes */

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  raw[pos] = 0xEE; /* one trailing byte */
  EXPECT_EQ(solana_inspectTx(raw, pos + 1, &tx), SOL_TX_REVIEW_MALFORMED);
}

TEST(Solana, VersionedInstructionUsingLookupAccountIsOpaque) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 0x80; /* v0 prefix */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  raw[pos++] = 3; /* static accounts */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  memset(raw + pos, 0xBB, 32);
  pos += 32;

  raw[pos++] = 1; /* instructions */
  raw[pos++] = 2; /* program = system (static) */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 3; /* index 3 = first lookup-table account */
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 0;

  /* The recipient lives in a lookup table the device cannot resolve —
   * must be opaque (blind-signable under AdvancedMode), NOT malformed,
   * and NEVER verified. */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));

  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  memset(resolved[0], 0x44, SOL_PUBKEY_SIZE);
  ASSERT_EQ(solana_inspectTxWithTrustedLut(raw, pos, resolved, 1, &tx),
            SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_accounts, 4);
  EXPECT_EQ(memcmp(tx.instructions[0].to, resolved[0], SOL_PUBKEY_SIZE), 0);

  /* The signed lookup section requests exactly one key. A certified host may
   * not append a second key and shift account meanings. */
  uint8_t surplus[2][SOL_PUBKEY_SIZE];
  memset(surplus, 0x45, sizeof(surplus));
  EXPECT_EQ(solana_inspectTxWithTrustedLut(raw, pos, surplus, 2, &tx),
            SOL_TX_REVIEW_MALFORMED);
}

// Three static keys (payer, recipient, system program) and one SystemTransfer
// whose program and recipient indices the caller chooses. `instructions`
// repeats it, so a count past SOL_MAX_INSTRUCTIONS walks the unretained path.
// `loaded` is the number of accounts one lookup table loads (-1: no table).
static std::vector<uint8_t> v0_transfer(uint8_t program, uint8_t to, int loaded,
                                        uint8_t instructions = 1) {
  std::vector<uint8_t> raw = {0x80, 1, 0, 1, 3};
  for (uint8_t fill : {0x11, 0x22, 0x00, 0xBB}) raw.insert(raw.end(), 32, fill);
  raw.push_back(instructions);
  for (uint8_t i = 0; i < instructions; i++) {
    raw.insert(raw.end(), {program, 2, 0, to, 12, 2, 0, 0, 0});
    raw.insert(raw.end(), {0x00, 0xCA, 0x9A, 0x3B, 0, 0, 0, 0});
  }
  if (loaded < 0) {
    raw.push_back(0);
  } else {
    raw.push_back(1);
    raw.insert(raw.end(), 32, 0x55);
    raw.push_back((uint8_t)loaded);
    for (int i = 0; i < loaded; i++) raw.push_back((uint8_t)i);
    raw.push_back(0);
  }
  return raw;
}

namespace {
SolanaSignTx review_request(bool v0, int loaded = -1) {
  auto raw = v0_transfer(2, 1, loaded);
  if (!v0) {
    raw.erase(raw.begin());
    raw.pop_back();
  }
  SolanaSignTx msg = {};
  const uint32_t path[] = {0x8000002c, 0x800001f5, 0x80000000, 0x80000000};
  msg.address_n_count = 4;
  memcpy(msg.address_n, path, sizeof(path));
  msg.has_raw_tx = true;
  msg.raw_tx.size = raw.size();
  memcpy(msg.raw_tx.bytes, raw.data(), raw.size());
  return msg;
}

bool review_digest(const SolanaSignTx& msg, uint8_t* out, uint8_t cluster = 1,
                   uint8_t key = 0x11) {
  SolanaParsedTx parsed = {};
  const auto classification =
      solana_inspectTx(msg.raw_tx.bytes, msg.raw_tx.size, &parsed);
  uint8_t signer[32], genesis[32] = {cluster};
  memset(signer, key, sizeof(signer));
  return solana_review_commitment(&msg, &parsed, classification, false, false,
                                  signer, genesis, out);
}
}  // namespace

TEST(SolanaReview, NanopbRoundTripPreservesCommitmentAcrossPhases) {
  SolanaReviewStart start = {}, reviewed = {};
  SolanaReviewFinish finish = {}, refreshed = {};
  start.transaction = review_request(true);
  start.genesis_hash.size = 32;
  start.genesis_hash.bytes[0] = 1;
  finish.transaction = start.transaction;
  finish.transaction.raw_tx.bytes[101]++;
  finish.genesis_hash.size = 32;
  finish.genesis_hash.bytes[0] = 1;
  finish.challenge.size = 32;
  finish.challenge.bytes[0] = 0xab;

  auto roundtrip = [](const pb_field_t* fields, const void* src, void* dst) {
    uint8_t buf[SolanaReviewFinish_size] = {};
    auto writer = pb_ostream_from_buffer(buf, sizeof(buf));
    if (!pb_encode(&writer, fields, src)) return false;
    auto reader = pb_istream_from_buffer(buf, writer.bytes_written);
    return pb_decode(&reader, fields, dst);
  };
  ASSERT_TRUE(roundtrip(SolanaReviewStart_fields, &start, &reviewed));
  ASSERT_TRUE(roundtrip(SolanaReviewFinish_fields, &finish, &refreshed));
  ASSERT_EQ(32u, refreshed.challenge.size);
  EXPECT_EQ(0xab, refreshed.challenge.bytes[0]);
  uint8_t first[32], second[32];
  ASSERT_TRUE(review_digest(reviewed.transaction, first));
  ASSERT_TRUE(review_digest(refreshed.transaction, second));
  EXPECT_EQ(0, memcmp(first, second, 32));
  ASSERT_TRUE(solana_review_arm(first, refreshed.challenge.bytes,
                                reviewed.transaction.raw_tx.bytes + 101, 0));
  ASSERT_TRUE(solana_review_take(refreshed.challenge.bytes, 32, 1));
  EXPECT_TRUE(solana_review_matches(
      second, refreshed.transaction.raw_tx.bytes + 101, 2));
  solana_review_abort();
}

TEST(SolanaReview, BareLegacyAndV0BindEveryByteExceptParsedBlockhash) {
  uint8_t expected[32], candidate[32];
  for (const bool v0 : {false, true}) {
    auto msg = review_request(v0);
    const size_t hash = v0 ? 101 : 100;
    ASSERT_TRUE(review_digest(msg, expected));
    for (size_t i = 0; i < msg.raw_tx.size; ++i) {
      SCOPED_TRACE(i);
      msg.raw_tx.bytes[i] ^= 1;
      const bool same =
          review_digest(msg, candidate) && !memcmp(candidate, expected, 32);
      EXPECT_EQ(i >= hash && i < hash + 32, same);
      msg.raw_tx.bytes[i] ^= 1;
    }
    EXPECT_FALSE(review_digest(msg, candidate, 1, 0x22));
    EXPECT_FALSE(review_digest(msg, candidate, 0));
    ASSERT_TRUE(review_digest(msg, candidate, 2));
    EXPECT_NE(0, memcmp(candidate, expected, 32));
    msg.address_n[2]++;
    ASSERT_TRUE(review_digest(msg, candidate));
    EXPECT_NE(0, memcmp(candidate, expected, 32));
    msg.address_n[2]--;
    msg.token_recipient_owner_count = 1;
    msg.token_recipient_owner[0].size = 32;
    ASSERT_TRUE(review_digest(msg, candidate));
    EXPECT_NE(0, memcmp(candidate, expected, 32));
  }
}

TEST(SolanaReview, RejectsNonceWrappersOpaqueAndRuntimeMaterial) {
  uint8_t digest[32];
  auto msg = review_request(false);
  msg.raw_tx.bytes[0] = 2;
  EXPECT_FALSE(review_digest(msg, digest));
  msg = review_request(true);
  msg.raw_tx.bytes[0] = 0x81;
  EXPECT_FALSE(review_digest(msg, digest));
  msg = review_request(false);
  memmove(msg.raw_tx.bytes + 1, msg.raw_tx.bytes, msg.raw_tx.size++);
  msg.raw_tx.bytes[0] = 0;
  EXPECT_FALSE(review_digest(msg, digest));

  msg = review_request(false);
  const uint8_t advance[] = {2, 3, 1, 2, 0, 4, 4, 0, 0, 0};
  memcpy(msg.raw_tx.bytes + 133, advance, sizeof(advance));
  msg.raw_tx.size = 133 + sizeof(advance);
  SolanaParsedTx parsed = {};
  ASSERT_TRUE(solana_parseTx(msg.raw_tx.bytes, msg.raw_tx.size, &parsed));
  ASSERT_EQ(parsed.instructions[0].type, SOL_INSTR_SYSTEM_ADVANCE_NONCE);
  EXPECT_FALSE(review_digest(msg, digest));

  msg = review_request(false);
  msg.raw_tx.bytes[68] = 0x77;
  EXPECT_FALSE(review_digest(msg, digest));
  msg = review_request(false);
  msg.has_schema_signer_key_id = true;
  EXPECT_FALSE(review_digest(msg, digest));
  msg = review_request(false);
  msg.token_info_count = 1;
  msg.token_info[0].has_signer_key_id = true;
  EXPECT_FALSE(review_digest(msg, digest));
  msg = review_request(true, 1);
  msg.lut_account_count = 1;
  msg.lut_account[0].size = 32;
  EXPECT_FALSE(review_digest(msg, digest));
}

/* Tests only the comparison AFTER attestation verification. The separate
 * CertifiedLookupProofBindsMessageKeysOrderAndScope test covers the verifier.
 */
TEST(SolanaReview, OnlyVerifiedLutSignatureMayChangeInCertifiedMetadata) {
  uint8_t signer[32], genesis[32] = {1}, digest[32], updated[32];
  memset(signer, 0x11, sizeof(signer));
  auto msg = review_request(true, 1);
  msg.has_clearsign_certificate = true;
  msg.clearsign_certificate.size = 139;
  msg.has_schema_payload = msg.has_schema_signature = true;
  msg.schema_payload.size = 20;
  msg.schema_signature.size = 64;
  msg.has_schema_signer_key_id = msg.has_lut_signer_key_id = true;
  msg.schema_signer_key_id = msg.lut_signer_key_id = METADATA_KEYID_DELEGATE;
  msg.has_lut_signature = true;
  msg.lut_signature.size = 64;
  msg.lut_account_count = 1;
  msg.lut_account[0].size = 32;
  msg.lut_account[0].bytes[0] = 0x42;
  SolanaParsedTx tx = {};
  const auto unresolved =
      solana_inspectTx(msg.raw_tx.bytes, msg.raw_tx.size, &tx);
  EXPECT_FALSE(solana_review_commitment(&msg, &tx, unresolved, true, false,
                                        signer, genesis, digest));
  auto compute = [&](uint8_t* output, bool compact = false) {
    uint8_t keys[1][32];
    memcpy(keys[0], msg.lut_account[0].bytes, 32);
    auto review = solana_inspectTxWithTrustedLut(msg.raw_tx.bytes,
                                                 msg.raw_tx.size, keys, 1, &tx);
    return solana_review_commitment(&msg, &tx, review, true, compact, signer,
                                    genesis, output);
  };
  ASSERT_TRUE(compute(digest));
  ASSERT_TRUE(compute(updated, true));
  EXPECT_NE(0, memcmp(updated, digest, 32));
  msg.raw_tx.bytes[101]++;
  msg.lut_signature.bytes[63]++;
  ASSERT_TRUE(compute(updated));
  EXPECT_EQ(0, memcmp(updated, digest, 32));
  for (auto* field :
       {msg.lut_account[0].bytes, msg.schema_signature.bytes,
        msg.schema_payload.bytes, msg.clearsign_certificate.bytes}) {
    field[0]++;
    ASSERT_TRUE(compute(updated));
    EXPECT_NE(0, memcmp(updated, digest, 32));
    field[0]--;
  }
  msg.lut_signature.size = 63;
  EXPECT_FALSE(compute(updated));
  msg.lut_signature.size = 64;
  msg.has_lut_signature = false;
  EXPECT_FALSE(compute(updated));
  msg.has_lut_signature = true;
  msg.has_clearsign_certificate = false;
  EXPECT_FALSE(compute(updated));
}

TEST(SolanaReview, ChallengeIsOneUseEvenOnFailureAndClockWrap) {
  const uint8_t zero[32] = {}, challenge[32] = {1}, digest[32] = {2};
  const uint8_t old_hash[32] = {3}, new_hash[32] = {4};
  const uint32_t start = UINT32_MAX - 100;
  for (const uint8_t* invalid : {zero, old_hash}) {
    ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
    ASSERT_TRUE(solana_review_take(challenge, 32, start));
    EXPECT_FALSE(solana_review_matches(digest, invalid, start + 1));
    EXPECT_FALSE(solana_review_active());
  }
  EXPECT_FALSE(solana_review_arm(digest, zero, old_hash, start));
  ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
  EXPECT_FALSE(solana_review_take(challenge, 31, start));
  EXPECT_FALSE(solana_review_take(challenge, 32, start));
  ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
  EXPECT_FALSE(solana_review_take(digest, 32, start));
  EXPECT_FALSE(solana_review_active());
  ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
  EXPECT_TRUE(solana_review_take(challenge, 32, start + 101));
  EXPECT_TRUE(solana_review_matches(digest, new_hash, start + 102));
  EXPECT_FALSE(solana_review_take(challenge, 32, start + 103));
  EXPECT_FALSE(solana_review_active());
  ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
  EXPECT_TRUE(solana_review_take(challenge, 32, start));
  EXPECT_FALSE(solana_review_matches(challenge, new_hash, start + 1));
  EXPECT_FALSE(solana_review_matches(digest, new_hash, start + 2));
  ASSERT_TRUE(solana_review_arm(digest, challenge, old_hash, start));
  EXPECT_FALSE(
      solana_review_take(challenge, 32, start + SOLANA_REVIEW_TIMEOUT_MS));
  EXPECT_FALSE(solana_review_active());
}

// An operand may name a lookup-table account, but only one that a table
// actually loads; past static + loaded keys the account does not exist.
TEST(Solana, VersionedOperandPastLoadedAccountsIsMalformed) {
  struct Case {
    uint8_t to;
    int loaded;
    uint8_t instructions;
    SolanaTxReview review;
  };
  const Case cases[] = {
      {1, -1, 1, SOL_TX_REVIEW_VERIFIED}, /* control: static recipient */
      {3, 1, 1, SOL_TX_REVIEW_OPAQUE},    /* control: first loaded account */
      {4, 2, 1, SOL_TX_REVIEW_OPAQUE},    /* control: last loaded account */
      {3, -1, 1, SOL_TX_REVIEW_MALFORMED},
      {3, 0, 1, SOL_TX_REVIEW_MALFORMED},
      {4, 1, 1, SOL_TX_REVIEW_MALFORMED},
      {255, 2, 1, SOL_TX_REVIEW_MALFORMED},
      /* Also checked for instructions too many to retain. */
      {3, -1, SOL_MAX_INSTRUCTIONS + 1, SOL_TX_REVIEW_MALFORMED},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(testing::Message()
                 << int(c.to) << "," << c.loaded << "," << int(c.instructions));
    const auto raw = v0_transfer(2, c.to, c.loaded, c.instructions);
    SolanaParsedTx tx;
    EXPECT_EQ(c.review, solana_inspectTx(raw.data(), raw.size(), &tx));
  }
}

// A program id must be a static key; lookup tables supply operands only.
TEST(Solana, VersionedProgramIndexMustBeStatic) {
  SolanaParsedTx tx;
  auto raw = v0_transfer(2, 1, 1); /* control: static system program */
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  raw = v0_transfer(3, 1, 1); /* program = the loaded account */
  EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  raw = v0_transfer(3, 1, 1, SOL_MAX_INSTRUCTIONS + 1);
  EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
}

// The KKSOLSW1 annotation is offered only when the message's lookup tables
// load accounts, so the parser reports how many they load.
TEST(Solana, ParserCountsLookupLoadedAccounts) {
  uint8_t raw[256];
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 prefix */
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 2; /* static accounts */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32); /* system program */
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 1; /* instructions */
  raw[pos++] = 1; /* program = system */
  raw[pos++] = 2;
  raw[pos++] = 0;
  const size_t recipient_at = pos;
  raw[pos++] = 2; /* first loaded address */
  raw[pos++] = 12;
  const uint8_t transfer[12] = {2, 0, 0, 0, 0x00, 0xCA, 0x9A, 0x3B};
  memcpy(raw + pos, transfer, sizeof(transfer));
  pos += sizeof(transfer);
  const size_t lut_count_at = pos;
  raw[pos++] = 1; /* one table: two writable, one readonly */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 1;
  raw[pos++] = 2;
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(3u, tx.num_loaded_accounts);

  /* The same transfer to a static account, with no lookup table, is a valid
   * v0 message that loads nothing. */
  raw[recipient_at] = 1;
  raw[lut_count_at] = 0;
  ASSERT_EQ(solana_inspectTx(raw, lut_count_at + 1, &tx),
            SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(0u, tx.num_loaded_accounts);
}

// A lookup-account attestation is shown only when it attests as many accounts
// as the message loads: a partial or padded list would mislead. Only the count
// is checked here; the account keys are bound by the attestation signature
// check, solana_lut_accounts_trusted().
TEST(Solana, LookupAttestationMustCoverEveryLoadedAccount) {
  SolanaParsedTx tx;
  memset(&tx, 0, sizeof(tx));
  tx.num_loaded_accounts = 3;
  EXPECT_TRUE(solana_lut_attestation_complete(&tx, 3));
  EXPECT_FALSE(solana_lut_attestation_complete(&tx, 1));
  EXPECT_FALSE(solana_lut_attestation_complete(&tx, 4));
  EXPECT_FALSE(solana_lut_attestation_complete(&tx, 0));
  tx.num_loaded_accounts = 0;
  EXPECT_FALSE(solana_lut_attestation_complete(&tx, 0));
}

TEST(Solana, MemoBodyCaptured) {
  /* Legacy tx: system transfer + memo instruction (THORChain-style swap
   * memo). The parser must expose the memo bytes for display. */
  const char* memo = "=:ETH.ETH:0x1234:0/1/0:kk:75";
  uint8_t raw[512];
  size_t pos = 0;

  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 2; /* system + memo programs readonly */

  raw[pos++] = 4; /* accounts: sender, recipient, system, memo */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32); /* system program */
  pos += 32;
  memcpy(raw + pos, SOL_MEMO_PROGRAM, 32);
  pos += 32;

  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;

  raw[pos++] = 2; /* two instructions */

  /* transfer */
  raw[pos++] = 2;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xCA;
  raw[pos++] = 0x9A;
  raw[pos++] = 0x3B;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;
  raw[pos++] = 0x00;

  /* memo */
  raw[pos++] = 3; /* program = memo */
  raw[pos++] = 0; /* no accounts */
  raw[pos++] = (uint8_t)strlen(memo);
  memcpy(raw + pos, memo, strlen(memo));
  pos += strlen(memo);

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_instructions, 2);
  EXPECT_EQ(tx.instructions[1].type, SOL_INSTR_MEMO);
  ASSERT_EQ(tx.instructions[1].data_len, strlen(memo));
  EXPECT_EQ(memcmp(tx.instructions[1].data, memo, strlen(memo)), 0);
}

static size_t BuildMemoTx(uint8_t* raw, const uint8_t* memo, size_t memo_len) {
  size_t pos = 0;
  raw[pos++] = 1; /* one required signer */
  raw[pos++] = 0;
  raw[pos++] = 1; /* memo program is readonly */
  raw[pos++] = 2; /* signer + memo program */
  memset(raw + pos, 0x11, SOL_PUBKEY_SIZE);
  pos += SOL_PUBKEY_SIZE;
  memcpy(raw + pos, SOL_MEMO_PROGRAM, SOL_PUBKEY_SIZE);
  pos += SOL_PUBKEY_SIZE;
  memset(raw + pos, 0xbb, SOL_PUBKEY_SIZE);
  pos += SOL_PUBKEY_SIZE;
  raw[pos++] = 1; /* one instruction */
  raw[pos++] = 1; /* memo program */
  raw[pos++] = 0; /* no account indices */
  raw[pos++] = (uint8_t)memo_len;
  memcpy(raw + pos, memo, memo_len);
  pos += memo_len;
  return pos;
}

TEST(Solana, MemoRetainsEverySignedByteForReview) {
  uint8_t memo_a[80];
  uint8_t memo_b[80];
  memset(memo_a, 'A', sizeof(memo_a));
  memcpy(memo_b, memo_a, sizeof(memo_b));
  memo_b[64] = 'B'; /* same length and first 32 bytes, different signed tail */

  uint8_t raw_a[256];
  uint8_t raw_b[256];
  const size_t len_a = BuildMemoTx(raw_a, memo_a, sizeof(memo_a));
  const size_t len_b = BuildMemoTx(raw_b, memo_b, sizeof(memo_b));
  ASSERT_EQ(len_a, len_b);

  SolanaParsedTx tx_a;
  SolanaParsedTx tx_b;
  ASSERT_EQ(solana_inspectTx(raw_a, len_a, &tx_a), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(solana_inspectTx(raw_b, len_b, &tx_b), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx_a.instructions[0].type, SOL_INSTR_MEMO);
  ASSERT_EQ(tx_b.instructions[0].type, SOL_INSTR_MEMO);
  ASSERT_EQ(tx_a.instructions[0].data_len, sizeof(memo_a));
  ASSERT_EQ(tx_b.instructions[0].data_len, sizeof(memo_b));
  EXPECT_EQ(0, memcmp(tx_a.instructions[0].data, memo_a, sizeof(memo_a)));
  EXPECT_EQ(0, memcmp(tx_b.instructions[0].data, memo_b, sizeof(memo_b)));
  EXPECT_NE(0, memcmp(tx_a.instructions[0].data, tx_b.instructions[0].data,
                      sizeof(memo_a)));
}

TEST(Solana, CreateAccountRetainsEveryDisplayedSecurityField) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 3;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0, 32);
  pos += 32;
  memset(raw + pos, 0xbb, 32);
  pos += 32;

  raw[pos++] = 1;
  raw[pos++] = 2;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 52;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0xca;
  raw[pos++] = 0x9a;
  raw[pos++] = 0x3b;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0x00;
  raw[pos++] = 0x02;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 0;
  memset(raw + pos, 0x33, 32);
  pos += 32;

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_CREATE_ACCOUNT);
  EXPECT_EQ(tx.instructions[0].lamports, 1000000000ULL);
  EXPECT_EQ(tx.instructions[0].extra_value, 512ULL);
  EXPECT_EQ(0, memcmp(tx.instructions[0].to, raw + 4 + 32, 32));
  uint8_t owner[32];
  memset(owner, 0x33, sizeof(owner));
  EXPECT_EQ(0, memcmp(tx.instructions[0].extra, owner, sizeof(owner)));

  uint8_t prefixed[257];
  prefixed[0] = 0;
  memcpy(prefixed + 1, raw, pos);
  EXPECT_EQ(solana_inspectTx(prefixed, pos + 1, &tx), SOL_TX_REVIEW_VERIFIED);

  HDNode node = {};
  node.private_key[0] = 1;
  ed25519_publickey(node.private_key, node.public_key + 1);
  SolanaSignTx msg = {};
  msg.has_raw_tx = true;
  msg.raw_tx.size = pos + 1;
  memcpy(msg.raw_tx.bytes, prefixed, msg.raw_tx.size);
  SolanaSignedTx resp = {};
  ASSERT_TRUE(solana_signTx(&node, &msg, &resp));
  EXPECT_EQ(0, ed25519_sign_open(raw, pos, node.public_key + 1,
                                 resp.signature.bytes));
  EXPECT_NE(0, ed25519_sign_open(prefixed, pos + 1, node.public_key + 1,
                                 resp.signature.bytes));
}

TEST(Solana, MalformedVersionedLookupTableRejects) {
  uint8_t raw[256];
  size_t pos = 0;

  raw[pos++] = 0x80;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 1;

  raw[pos++] = 3;
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memset(raw + pos, 0x00, 32);
  pos += 32;

  memset(raw + pos, 0xBB, 32);
  pos += 32;

  raw[pos++] = 0; /* zero instructions */
  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 16);
  pos += 16; /* truncated table key */

  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_FALSE(solana_parseTx(raw, pos, &tx));
}

/* =====================================================================
 *  Review-round-12 regression tests: the forced-opaque set and the
 *  canonical-shape guards. A future refactor that silently drops any of
 *  these gates fails here, not in the field.
 * ===================================================================== */

/* Build a single-instruction tx over `program`, with `n_accounts` distinct
 * accounts fed to the instruction, plus a fee-payer signer and the program
 * account. instr_data holds the opcode + operands. Returns the byte length. */
static size_t build_single_instr_tx(uint8_t* raw, const uint8_t* program,
                                    int n_accounts, const uint8_t* instr_data,
                                    uint8_t data_len) {
  size_t pos = 0;
  raw[pos++] = 1; /* num_required_sigs */
  raw[pos++] = 0; /* num_readonly_signed */
  raw[pos++] = 1; /* num_readonly_unsigned (program) */
  const int total_accts = n_accounts + 1 /* program */;
  raw[pos++] = (uint8_t)total_accts;     /* compact-u16 account count */
  for (int i = 0; i < n_accounts; i++) { /* instruction accounts */
    if (memcmp(program, SOL_ATA_PROGRAM, SOL_PUBKEY_SIZE) == 0 && i == 4) {
      memcpy(raw + pos, SOL_SYSTEM_PROGRAM, SOL_PUBKEY_SIZE);
    } else if (memcmp(program, SOL_ATA_PROGRAM, SOL_PUBKEY_SIZE) == 0 &&
               i == 5) {
      memcpy(raw + pos, SOL_TOKEN_PROGRAM, SOL_PUBKEY_SIZE);
    } else {
      memset(raw + pos, 0x11 + i, 32);
    }
    pos += 32;
  }
  memcpy(raw + pos, program, 32); /* program account (last) */
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* recent blockhash */
  pos += 32;
  raw[pos++] = 1;                        /* 1 instruction */
  raw[pos++] = (uint8_t)n_accounts;      /* program index (last account) */
  raw[pos++] = (uint8_t)n_accounts;      /* account-index count */
  for (int i = 0; i < n_accounts; i++) { /* account indices 0..n-1 */
    raw[pos++] = (uint8_t)i;
  }
  raw[pos++] = data_len;
  memcpy(raw + pos, instr_data, data_len);
  pos += data_len;
  return pos;
}

static void expect_repeated_pubkey(const uint8_t key[SOL_PUBKEY_SIZE],
                                   uint8_t byte) {
  for (size_t i = 0; i < SOL_PUBKEY_SIZE; i++) EXPECT_EQ(byte, key[i]);
}

TEST(Solana, PrefixedMessageReviewAndSignatureUseIdenticalSlice) {
  uint8_t transfer[12] = {SOL_SYS_TRANSFER};
  transfer[4] = 42;
  uint8_t prefixed[513] = {0};
  const size_t message_len = build_single_instr_tx(
      prefixed + 1, SOL_SYSTEM_PROGRAM, 2, transfer, sizeof(transfer));

  SolanaParsedTx parsed;
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
            solana_inspectTx(prefixed, message_len + 1, &parsed));

  uint8_t seed[32] = {1};
  HDNode node = {0};
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), ED25519_NAME, &node));
  hdnode_fill_public_key(&node);

  SolanaSignTx request = SolanaSignTx_init_zero;
  request.has_raw_tx = true;
  request.raw_tx.size = message_len + 1;
  memcpy(request.raw_tx.bytes, prefixed, request.raw_tx.size);
  SolanaSignedTx response = SolanaSignedTx_init_zero;
  ASSERT_TRUE(solana_signTx(&node, &request, &response));
  ASSERT_TRUE(response.has_signature);
  ASSERT_EQ(SOL_SIG_SIZE, response.signature.size);

  /* The optional 0x00 is an unsigned-transaction signature-count prefix, not
   * part of the serialized message Solana signs. The reviewed slice verifies;
   * the old, unsliced byte string must not. */
  EXPECT_EQ(0, ed25519_sign_open(prefixed + 1, message_len, node.public_key + 1,
                                 response.signature.bytes));
  EXPECT_NE(0, ed25519_sign_open(prefixed, message_len + 1, node.public_key + 1,
                                 response.signature.bytes));
  memzero(&node, sizeof(node));
}

TEST(Solana, SplAffectedIdentitiesAreCanonicalReviewMaterial) {
  struct Case {
    uint8_t opcode;
    uint8_t account_count;
    SolanaInstrType type;
    int from_account;
    int to_account;
    int mint_account;
  };
  const Case cases[] = {
      {SOL_TOKEN_BURN_IX, 3, SOL_INSTR_TOKEN_BURN, 0, -1, 1},
      {SOL_TOKEN_CLOSE_ACCOUNT_IX, 3, SOL_INSTR_TOKEN_CLOSE_ACCOUNT, 0, 1, -1},
      {SOL_TOKEN_FREEZE_ACCOUNT_IX, 3, SOL_INSTR_TOKEN_FREEZE_ACCOUNT, 0, -1,
       1},
      {SOL_TOKEN_THAW_ACCOUNT_IX, 3, SOL_INSTR_TOKEN_THAW_ACCOUNT, 0, -1, 1},
      {SOL_TOKEN_SYNC_NATIVE_IX, 1, SOL_INSTR_TOKEN_SYNC_NATIVE, 0, -1, -1},
  };

  for (const Case& test_case : cases) {
    uint8_t data[9] = {test_case.opcode};
    const uint8_t data_len = test_case.opcode == SOL_TOKEN_BURN_IX ? 9 : 1;
    data[1] = 42;
    uint8_t raw[512];
    const size_t len = build_single_instr_tx(
        raw, SOL_TOKEN_PROGRAM, test_case.account_count, data, data_len);
    SolanaParsedTx tx;
    ASSERT_EQ(test_case.opcode == SOL_TOKEN_BURN_IX ? SOL_TX_REVIEW_OPAQUE
                                                    : SOL_TX_REVIEW_VERIFIED,
              solana_inspectTx(raw, len, &tx));
    ASSERT_EQ(1, tx.num_instructions);
    const SolanaParsedInstruction& pi = tx.instructions[0];
    EXPECT_EQ(test_case.type, pi.type);
    if (test_case.from_account >= 0) {
      expect_repeated_pubkey(pi.from, 0x11 + test_case.from_account);
    }
    if (test_case.to_account >= 0) {
      expect_repeated_pubkey(pi.to, 0x11 + test_case.to_account);
    }
    if (test_case.mint_account >= 0) {
      ASSERT_TRUE(pi.has_mint);
      expect_repeated_pubkey(pi.mint, 0x11 + test_case.mint_account);
    }

    /* Removing the last required identity must never leave a VERIFIED
     * instruction whose confirmation would display a zero-filled key. */
    const size_t short_len = build_single_instr_tx(
        raw, SOL_TOKEN_PROGRAM, test_case.account_count - 1, data, data_len);
    /* With no account left the program would be the fee payer: the header
     * itself is invalid, which is refused outright. */
    EXPECT_EQ(test_case.account_count == 1 ? SOL_TX_REVIEW_MALFORMED
                                           : SOL_TX_REVIEW_OPAQUE,
              solana_inspectTx(raw, short_len, &tx));
  }
}

TEST(Solana, StakeAffectedIdentitiesAreCanonicalReviewMaterial) {
  struct Case {
    uint8_t opcode;
    uint8_t account_count;
    uint8_t data_len;
    SolanaInstrType type;
    int from_account;
    int to_account;
  };
  const Case cases[] = {
      {SOL_STAKE_DELEGATE_IX, 6, 4, SOL_INSTR_STAKE_DELEGATE, 0, 1},
      {SOL_STAKE_SPLIT_IX, 3, 12, SOL_INSTR_STAKE_SPLIT, 0, 1},
      {SOL_STAKE_DEACTIVATE_IX, 3, 4, SOL_INSTR_STAKE_DEACTIVATE, 0, -1},
      {SOL_STAKE_MERGE_IX, 5, 4, SOL_INSTR_STAKE_MERGE, 1, 0},
  };

  for (const Case& test_case : cases) {
    uint8_t data[12] = {test_case.opcode};
    data[4] = 42; /* Split amount; ignored by the other cases. */
    uint8_t raw[512];
    const size_t len =
        build_single_instr_tx(raw, SOL_STAKE_PROGRAM, test_case.account_count,
                              data, test_case.data_len);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED, solana_inspectTx(raw, len, &tx));
    const SolanaParsedInstruction& pi = tx.instructions[0];
    EXPECT_EQ(test_case.type, pi.type);
    expect_repeated_pubkey(pi.from, 0x11 + test_case.from_account);
    if (test_case.to_account >= 0) {
      expect_repeated_pubkey(pi.to, 0x11 + test_case.to_account);
    }

    const size_t short_len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM,
                                                   test_case.account_count - 1,
                                                   data, test_case.data_len);
    EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, short_len, &tx));
  }
}

TEST(Solana, CheckedMintAndBurnPreserveSignedDecimalsAndCanonicalShape) {
  const uint8_t opcodes[] = {SOL_TOKEN_MINT_TO_CHECKED_IX,
                             SOL_TOKEN_BURN_CHECKED_IX};
  const uint8_t decimals[] = {0, 6, 18};
  for (uint8_t opcode : opcodes) {
    for (uint8_t decimal : decimals) {
      uint8_t data[10] = {opcode, 0x00, 0xca, 0x9a, 0x3b};
      data[9] = decimal;
      uint8_t raw[512];
      size_t len =
          build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, data, sizeof(data));
      SolanaParsedTx tx;
      ASSERT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
      const SolanaParsedInstruction& pi = tx.instructions[0];
      EXPECT_EQ(decimal, pi.extra_u8);
      EXPECT_EQ(UINT64_C(1000000000), pi.amount);

      len =
          build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, data, sizeof(data));
      EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
    }
  }

  /* Checked forms without the signed decimals byte, or with trailing bytes,
   * are not canonical and cannot borrow the checked review screen. */
  uint8_t short_data[9] = {SOL_TOKEN_MINT_TO_CHECKED_IX};
  uint8_t long_data[11] = {SOL_TOKEN_BURN_CHECKED_IX};
  uint8_t raw[512];
  SolanaParsedTx tx;
  size_t len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, short_data,
                                     sizeof(short_data));
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, long_data,
                              sizeof(long_data));
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
}

TEST(Solana, UncheckedMintAndBurnDoNotFabricateDecimals) {
  const uint8_t opcodes[] = {SOL_TOKEN_MINT_TO_IX, SOL_TOKEN_BURN_IX};
  for (uint8_t opcode : opcodes) {
    uint8_t data[9] = {opcode, 42};
    uint8_t raw[512];
    const size_t len =
        build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, data, sizeof(data));
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
    EXPECT_EQ(0, tx.instructions[0].extra_u8);
    EXPECT_EQ(42, tx.instructions[0].amount);
  }
}

TEST(Solana, SystemReviewRequiresAndPreservesAffectedAccounts) {
  struct Case {
    uint8_t opcode;
    uint8_t account_count;
    uint8_t data_len;
    SolanaInstrType type;
    int to_account;
  };
  const Case cases[] = {
      {SOL_SYS_TRANSFER, 2, 12, SOL_INSTR_SYSTEM_TRANSFER, 1},
      {SOL_SYS_ADVANCE_NONCE, 3, 4, SOL_INSTR_SYSTEM_ADVANCE_NONCE, -1},
      {SOL_SYS_WITHDRAW_NONCE, 5, 12, SOL_INSTR_SYSTEM_WITHDRAW_NONCE, 1},
      {SOL_SYS_INITIALIZE_NONCE, 3, 36, SOL_INSTR_SYSTEM_INITIALIZE_NONCE, -1},
      {SOL_SYS_AUTHORIZE_NONCE, 2, 36, SOL_INSTR_SYSTEM_AUTHORIZE_NONCE, -1},
      {SOL_SYS_ASSIGN, 1, 36, SOL_INSTR_SYSTEM_ASSIGN, -1},
      {SOL_SYS_ALLOCATE, 1, 12, SOL_INSTR_SYSTEM_ALLOCATE, -1},
  };

  for (const Case& test_case : cases) {
    uint8_t data[36] = {test_case.opcode};
    memset(data + 4, 0x77, sizeof(data) - 4);
    uint8_t raw[512];
    size_t len =
        build_single_instr_tx(raw, SOL_SYSTEM_PROGRAM, test_case.account_count,
                              data, test_case.data_len);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED, solana_inspectTx(raw, len, &tx));
    const SolanaParsedInstruction& pi = tx.instructions[0];
    EXPECT_EQ(test_case.type, pi.type);
    expect_repeated_pubkey(pi.from, 0x11);
    if (test_case.to_account >= 0) {
      expect_repeated_pubkey(pi.to, 0x11 + test_case.to_account);
    }
    if (test_case.type == SOL_INSTR_SYSTEM_INITIALIZE_NONCE) {
      expect_repeated_pubkey(pi.authority, 0x77);
    } else if (test_case.type == SOL_INSTR_SYSTEM_AUTHORIZE_NONCE ||
               test_case.type == SOL_INSTR_SYSTEM_ASSIGN) {
      expect_repeated_pubkey(pi.extra, 0x77);
    }

    len = build_single_instr_tx(raw, SOL_SYSTEM_PROGRAM,
                                test_case.account_count - 1, data,
                                test_case.data_len);
    /* With no account left the program would be the fee payer: the header
     * itself is invalid, which is refused outright. */
    EXPECT_EQ(test_case.account_count == 1 ? SOL_TX_REVIEW_MALFORMED
                                           : SOL_TX_REVIEW_OPAQUE,
              solana_inspectTx(raw, len, &tx));
  }
}

TEST(Solana, RemainingStakeAndVoteReviewsBindCanonicalAccounts) {
  struct Case {
    const uint8_t* program;
    uint8_t opcode;
    uint8_t account_count;
    uint8_t data_len;
    SolanaInstrType type;
    int to_account;
    bool authority_is_account_two;
  };
  const Case cases[] = {
      {SOL_STAKE_PROGRAM, SOL_STAKE_WITHDRAW_IX, 5, 12,
       SOL_INSTR_STAKE_WITHDRAW, 1, false},
      {SOL_STAKE_PROGRAM, SOL_STAKE_AUTHORIZE_IX, 3, 40,
       SOL_INSTR_STAKE_AUTHORIZE, -1, true},
      {SOL_VOTE_PROGRAM, SOL_VOTE_AUTHORIZE_IX, 3, 40, SOL_INSTR_VOTE_AUTHORIZE,
       -1, true},
      {SOL_VOTE_PROGRAM, SOL_VOTE_WITHDRAW_IX, 3, 12, SOL_INSTR_VOTE_WITHDRAW,
       1, false},
      {SOL_VOTE_PROGRAM, SOL_VOTE_UPDATE_VALIDATOR_IX, 3, 4,
       SOL_INSTR_VOTE_UPDATE_VALIDATOR, -1, true},
      {SOL_VOTE_PROGRAM, SOL_VOTE_UPDATE_COMMISSION_IX, 2, 5,
       SOL_INSTR_VOTE_UPDATE_COMMISSION, -1, false},
  };

  for (const Case& test_case : cases) {
    uint8_t data[40] = {test_case.opcode};
    if (test_case.data_len == 40) memset(data + 4, 0x77, 32);
    uint8_t raw[512];
    size_t len =
        build_single_instr_tx(raw, test_case.program, test_case.account_count,
                              data, test_case.data_len);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED, solana_inspectTx(raw, len, &tx));
    const SolanaParsedInstruction& pi = tx.instructions[0];
    EXPECT_EQ(test_case.type, pi.type);
    expect_repeated_pubkey(pi.from, 0x11);
    if (test_case.to_account >= 0) {
      expect_repeated_pubkey(pi.to, 0x11 + test_case.to_account);
    }
    if (test_case.authority_is_account_two) {
      expect_repeated_pubkey(pi.authority, 0x13);
    }
    if (test_case.type == SOL_INSTR_VOTE_UPDATE_VALIDATOR) {
      expect_repeated_pubkey(pi.extra, 0x12);
    }

    len = build_single_instr_tx(raw, test_case.program,
                                test_case.account_count - 1, data,
                                test_case.data_len);
    EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
  }
}

TEST(Solana, RevokeAndAtaReviewsRequireEveryDisplayedIdentity) {
  uint8_t raw[512];
  SolanaParsedTx tx;

  const uint8_t revoke[] = {SOL_TOKEN_REVOKE_IX};
  size_t len =
      build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, revoke, sizeof(revoke));
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED, solana_inspectTx(raw, len, &tx));
  EXPECT_EQ(SOL_INSTR_TOKEN_REVOKE, tx.instructions[0].type);
  expect_repeated_pubkey(tx.instructions[0].from, 0x11);
  len =
      build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 1, revoke, sizeof(revoke));
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));

  const uint8_t ata_create[] = {0};
  len = build_single_instr_tx(raw, SOL_ATA_PROGRAM, 6, ata_create,
                              sizeof(ata_create));
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED, solana_inspectTx(raw, len, &tx));
  const SolanaParsedInstruction& pi = tx.instructions[0];
  EXPECT_EQ(SOL_INSTR_ATA_CREATE, pi.type);
  expect_repeated_pubkey(pi.from, 0x11);
  expect_repeated_pubkey(pi.to, 0x12);
  expect_repeated_pubkey(pi.authority, 0x13);
  ASSERT_TRUE(pi.has_mint);
  expect_repeated_pubkey(pi.mint, 0x14);
  len = build_single_instr_tx(raw, SOL_ATA_PROGRAM, 5, ata_create,
                              sizeof(ata_create));
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
}

/* Legacy SPL TransferChecked with the canonical 10-byte data (opcode + amount
 * + decimals) and all four accounts clear-signs. */
TEST(Solana, TransferCheckedCanonicalIsVerified) {
  uint8_t d[10] = {
      SOL_TOKEN_TRANSFER_CHECKED_IX, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 6};
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, d, sizeof(d));
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
}

/* A 9-byte TransferChecked (no decimals byte) is non-canonical: it must NOT
 * classify VERIFIED (which would skip the mint screen) — force opaque. */
TEST(Solana, TransferCheckedShortDataIsOpaque) {
  uint8_t d[9] = {SOL_TOKEN_TRANSFER_CHECKED_IX, 0x40, 0x42, 0x0F, 0, 0, 0, 0};
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, d, sizeof(d));
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* A TransferChecked with fewer than 4 accounts would read a zeroed mint /
 * destination (displayed as 1111..) — force opaque instead of clear-signing a
 * fabricated recipient. */
TEST(Solana, TransferCheckedShortAccountsIsOpaque) {
  uint8_t d[10] = {
      SOL_TOKEN_TRANSFER_CHECKED_IX, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 6};
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, d, sizeof(d));
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* Token-2022 TransferChecked with exactly [source, mint, dest, authority]
 * clear-signs: a transfer hook would need accounts after those four. */
TEST(Solana, Token2022TransferCheckedFourAccountsIsVerified) {
  const uint8_t d[10] = {
      SOL_TOKEN_TRANSFER_CHECKED_IX, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 0, 6};
  uint8_t raw[512];
  size_t pos =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, sizeof(d));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  const SolanaParsedInstruction& pi = tx.instructions[0];
  EXPECT_EQ(pi.type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
  EXPECT_EQ(pi.amount, 1000000ULL);
  EXPECT_EQ(pi.extra_u8, 6);
  EXPECT_EQ(pi.extra_value, 0ULL);
  EXPECT_EQ(pi.data_len, 10);
  expect_repeated_pubkey(pi.from, 0x11);
  expect_repeated_pubkey(pi.mint, 0x12);
  expect_repeated_pubkey(pi.to, 0x13);
  expect_repeated_pubkey(pi.authority, 0x14);
  EXPECT_EQ(memcmp(pi.program_id, SOL_TOKEN_2022_PROGRAM, SOL_PUBKEY_SIZE), 0);
}

/* A fifth account may be a transfer hook (program, validation PDA, extras) or
 * a multisig signer; the device cannot tell which, so it stays opaque. Legacy
 * SPL has no hooks and keeps accepting multisig signers. */
TEST(Solana, Token2022TransferCheckedExtraAccountsAreOpaque) {
  const uint8_t d[10] = {
      SOL_TOKEN_TRANSFER_CHECKED_IX, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 0, 6};
  uint8_t raw[512];
  SolanaParsedTx tx;
  for (int n = 5; n <= 7; n++) {
    size_t pos =
        build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, n, d, sizeof(d));
    EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE) << n;
    pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, n, d, sizeof(d));
    EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED) << n;
  }
  size_t pos =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 3, d, sizeof(d));
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* TransferCheckedWithFee: 26, 1, amount(8), decimals(1), fee(8). The fee is
 * parsed so the confirmation can show it. */
static const uint8_t kCheckedFee[19] = {
    SOL_TOKEN_TRANSFER_FEE_IX, SOL_TOKEN_TRANSFER_CHECKED_WITH_FEE,
    0x40, 0x42, 0x0F, 0, 0, 0, 0, 0, 6, 0x10, 0x27};

TEST(Solana, Token2022TransferCheckedWithFeeIsVerifiedWithFee) {
  uint8_t raw[512];
  size_t pos =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, kCheckedFee, sizeof(kCheckedFee));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  const SolanaParsedInstruction& pi = tx.instructions[0];
  EXPECT_EQ(pi.type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
  EXPECT_EQ(pi.amount, 1000000ULL);
  EXPECT_EQ(pi.extra_u8, 6);
  EXPECT_EQ(pi.extra_value, 10000ULL);
  EXPECT_EQ(pi.data_len, 19);
  expect_repeated_pubkey(pi.mint, 0x12);
  expect_repeated_pubkey(pi.to, 0x13);
}

/* Token-2022 withholds at most the amount and fails the transfer on any other
 * fee, so a signed fee above the amount would draw a screen that cannot be
 * true: opaque. A fee equal to the amount is the real upper bound. */
TEST(Solana, Token2022TransferCheckedWithFeeAboveAmountIsOpaque) {
  uint8_t d[19] = {SOL_TOKEN_TRANSFER_FEE_IX,
                   SOL_TOKEN_TRANSFER_CHECKED_WITH_FEE,
                   1, 0, 0, 0, 0, 0, 0, 0,
                   6,
                   0xE8, 0x03, 0, 0, 0, 0, 0, 0};
  uint8_t raw[512];
  SolanaParsedTx tx;
  size_t pos =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, sizeof(d));
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
  d[11] = 1; /* fee 1 == amount 1 */
  d[12] = 0;
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, sizeof(d));
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].amount, 1ULL);
  EXPECT_EQ(tx.instructions[0].extra_value, 1ULL);
}

/* Only the exact fee form clear-signs: other lengths, other sub-instructions,
 * extra accounts, and the opcode under legacy SPL (which has no fee
 * extension) are opaque. */
TEST(Solana, TransferFeeNonCanonicalFormsAreOpaque) {
  uint8_t d[20] = {SOL_TOKEN_TRANSFER_FEE_IX,
                   SOL_TOKEN_TRANSFER_CHECKED_WITH_FEE, 0x40, 0x42, 0x0F,
                   0, 0, 0, 0, 0, 6};
  uint8_t raw[512];
  SolanaParsedTx tx;
  size_t pos;
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, 18);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, 20);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 5, d, 19);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, d, 19);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  d[1] = 0; /* InitializeTransferFeeConfig */
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, d, 19);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

TEST(Solana, Token2022VerifiesRevokeAndCloseButBareFeeExtensionIsOpaque) {
  const uint8_t revoke[1] = {SOL_TOKEN_REVOKE_IX};
  const uint8_t close[1] = {SOL_TOKEN_CLOSE_ACCOUNT_IX};
  uint8_t raw[512];
  SolanaParsedTx tx;
  size_t pos =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 2, revoke, 1);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  pos = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, revoke, 1);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 3, close, 1);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
  const uint8_t extension[] = {26};
  pos = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 3, extension, 1);
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* StakeAuthorize needs >= 40 data bytes (type(4) + new-authority(32) +
 * role(4)); a 36-byte encoding would read the role word out of bounds, so it
 * must not be accepted as a canonical authorize. */
TEST(Solana, StakeAuthorizeShortDataIsOpaque) {
  uint8_t d[36] = {SOL_STAKE_AUTHORIZE_IX, 0, 0, 0};
  memset(d + 4, 0x77, 32); /* new authority, role word missing */
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 3, d, sizeof(d));
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* The same StakeAuthorize with the full 40-byte canonical encoding clear-signs
 * (role = staker), proving the rejection above is the length guard. */
TEST(Solana, StakeAuthorizeCanonicalIsVerified) {
  uint8_t d[40] = {SOL_STAKE_AUTHORIZE_IX, 0, 0, 0};
  memset(d + 4, 0x77, 32); /* new authority */
  /* d[36..39] = role 0 (staker), already zero */
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 3, d, sizeof(d));
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_VERIFIED);
}

/* The runtime rejects a transaction with two SetComputeUnitLimit (or two
 * SetComputeUnitPrice) instructions. Displaying only one of them would
 * describe a transaction that cannot run, so the parser refuses it. */
TEST(Solana, DuplicateComputeBudgetInstructionIsMalformed) {
  for (uint8_t kind = 0; kind < 2; kind++) {
    const bool price = kind == 1;
    uint8_t data[9] = {price ? (uint8_t)SOL_CB_SET_COMPUTE_UNIT_PRICE
                             : (uint8_t)SOL_CB_SET_COMPUTE_UNIT_LIMIT,
                       1};
    const uint8_t data_len = price ? 9 : 5;
    for (uint8_t copies = 1; copies <= 2; copies++) {
      uint8_t raw[256];
      size_t pos = 0;
      raw[pos++] = 1; /* num_required_sigs */
      raw[pos++] = 0; /* num_readonly_signed */
      raw[pos++] = 1; /* num_readonly_unsigned */
      raw[pos++] = 2; /* payer, ComputeBudget program */
      memset(raw + pos, 0x11, SOL_PUBKEY_SIZE);
      pos += SOL_PUBKEY_SIZE;
      memcpy(raw + pos, SOL_COMPUTE_BUDGET_PROGRAM, SOL_PUBKEY_SIZE);
      pos += SOL_PUBKEY_SIZE;
      memset(raw + pos, 0xBB, SOL_PUBKEY_SIZE); /* recent blockhash */
      pos += SOL_PUBKEY_SIZE;
      raw[pos++] = copies;
      for (uint8_t c = 0; c < copies; c++) {
        raw[pos++] = 1; /* program index */
        raw[pos++] = 0; /* no accounts */
        raw[pos++] = data_len;
        memcpy(raw + pos, data, data_len);
        pos += data_len;
      }
      SolanaParsedTx tx;
      EXPECT_EQ(solana_inspectTx(raw, pos, &tx),
                copies == 2 ? SOL_TX_REVIEW_MALFORMED : SOL_TX_REVIEW_VERIFIED)
          << "kind=" << (int)kind << " copies=" << (int)copies;
      EXPECT_EQ(solana_parseTx(raw, pos, &tx), copies == 1)
          << "kind=" << (int)kind << " copies=" << (int)copies;
    }
  }
}

/* Never render a nonzero amount as zero. The assembly's formatter also trims
 * trailing zeros, so exact-decimal cases read "1 tokens", not "1.000000000". */
TEST(Solana, FormatTokenAmountNeverShowsZeroForNonzero) {
  char buf[64];

  solana_formatTokenAmount(buf, sizeof(buf), 1, "tokens", 0);
  EXPECT_STREQ(buf, "1 tokens");

  /* amount=1 decimals=18 used to render "0 tokens" while the signed
     instruction moved one base unit. */
  solana_formatTokenAmount(buf, sizeof(buf), 1, "tokens", 18);
  EXPECT_STREQ(buf, "1 base units (18 decimals) tokens");

  /* One digit past the display limit, and that digit is nonzero. */
  solana_formatTokenAmount(buf, sizeof(buf), 1, "tokens", 10);
  EXPECT_STREQ(buf, "1 base units (10 decimals) tokens");

  /* Dropped digit is zero: the decimal form is exact and still used. */
  solana_formatTokenAmount(buf, sizeof(buf), 10, "tokens", 10);
  EXPECT_STREQ(buf, "0.000000001 tokens");

  /* Nine decimals: nothing is dropped. */
  solana_formatTokenAmount(buf, sizeof(buf), 1, "tokens", 9);
  EXPECT_STREQ(buf, "0.000000001 tokens");

  solana_formatTokenAmount(buf, sizeof(buf), 1000000000000000000ULL, "tokens",
                           18);
  EXPECT_STREQ(buf, "1 tokens");

  /* Zero is zero at any scale in range. */
  solana_formatTokenAmount(buf, sizeof(buf), 0, "tokens", 18);
  EXPECT_STREQ(buf, "0 tokens");

  /* decimals is an unrestricted uint8_t: beyond 18 keep the signed scale. */
  solana_formatTokenAmount(buf, sizeof(buf), 1, "tokens", 19);
  EXPECT_STREQ(buf, "1 base units (19 decimals) tokens");

  solana_formatTokenAmount(buf, sizeof(buf), UINT64_MAX, "tokens", 255);
  EXPECT_STREQ(buf, "18446744073709551615 base units (255 decimals) tokens");
}

TEST(Solana, OversizedAccountCountsFailClosedBeforeAccountArrayAccess) {
  /* These messages end immediately after the count. A key list that is not
   * all there is MALFORMED (F-715-1: only a complete oversized list is opaque,
   * with its signers loaded), and the count is never recorded: a parser that
   * stored it either put SOL_MAX_ACCOUNTS + 1 into an 8-bit loop bound (OOB
   * past accounts[]) or wrapped 256 to zero. */
  const uint8_t legacy_33[] = {1, 0, 0, SOL_MAX_ACCOUNTS + 1};
  const uint8_t legacy_256[] = {1, 0, 0, 0x80, 0x02};
  const uint8_t versioned_33[] = {0x80, 1, 0, 0, SOL_MAX_ACCOUNTS + 1};
  const uint8_t versioned_256[] = {0x80, 1, 0, 0, 0x80, 0x02};

  const struct {
    const uint8_t* raw;
    size_t len;
  } cases[] = {{legacy_33, sizeof(legacy_33)},
               {legacy_256, sizeof(legacy_256)},
               {versioned_33, sizeof(versioned_33)},
               {versioned_256, sizeof(versioned_256)}};

  for (const auto& test_case : cases) {
    SolanaParsedTx tx;
    memset(&tx, 0xa5, sizeof(tx));
    EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
              solana_inspectTx(test_case.raw, test_case.len, &tx));
    EXPECT_EQ(0, tx.num_accounts);
  }
}

/* A recognised instruction whose data is LONGER than its on-chain layout must
 * not decode: the tail would be signed but never displayed, and has_unknown
 * would stay unset so the tx would classify VERIFIED. */
TEST(Solana, OverlongFixedLayoutInstructionIsOpaque) {
  SolanaParsedTx tx;
  uint8_t raw[512];
  size_t len;

  static const uint8_t kExact[10] = {12, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 0, 6};
  len =
      build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, kExact, sizeof(kExact));
  ASSERT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);

  static const uint8_t kOverlong[11] = {12, 0x40, 0x42, 0x0F, 0,   0,
                                        0,  0,    0,    6,    0xAB};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, kOverlong,
                              sizeof(kOverlong));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* Unchecked Transfer is exactly 9 bytes; 10 is UNKNOWN. */
  static const uint8_t kTransfer10[10] = {3, 0x40, 0x42, 0x0F, 0,
                                          0, 0,    0,    0,    0x99};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 4, kTransfer10,
                              sizeof(kTransfer10));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* Revoke is a tag and nothing else. */
  static const uint8_t kRevoke[1] = {5};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, kRevoke,
                              sizeof(kRevoke));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_REVOKE);

  static const uint8_t kRevokePadded[2] = {5, 0x00};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, kRevokePadded,
                              sizeof(kRevokePadded));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* SetAuthority: COption discriminant and length must agree. Well-formed
     shapes decode (and are forced opaque); mismatches are UNKNOWN. */
  static const uint8_t kSetAuthNone[3] = {6, 2, 0};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, kSetAuthNone,
                              sizeof(kSetAuthNone));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_SET_AUTHORITY);

  uint8_t set_auth_some[35] = {6, 2, 1};
  memset(set_auth_some + 3, 0x77, 32);
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, set_auth_some,
                              sizeof(set_auth_some));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_SET_AUTHORITY);

  static const uint8_t kSetAuthSomeNoKey[3] = {6, 2, 1};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, kSetAuthSomeNoKey,
                              sizeof(kSetAuthSomeNoKey));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  uint8_t set_auth_none_with_key[35] = {6, 2, 0};
  memset(set_auth_none_with_key + 3, 0x77, 32);
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, set_auth_none_with_key,
                              sizeof(set_auth_none_with_key));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* System Transfer is exactly 12 bytes. */
  uint8_t sys_ok[12] = {SOL_SYS_TRANSFER, 0, 0, 0, 1};
  len =
      build_single_instr_tx(raw, SOL_SYSTEM_PROGRAM, 2, sys_ok, sizeof(sys_ok));
  ASSERT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_TRANSFER);

  uint8_t sys_long[13] = {SOL_SYS_TRANSFER, 0, 0, 0, 1};
  len = build_single_instr_tx(raw, SOL_SYSTEM_PROGRAM, 2, sys_long,
                              sizeof(sys_long));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* Stake Authorize is exactly 40 bytes. */
  uint8_t stake_long[41] = {SOL_STAKE_AUTHORIZE_IX, 0, 0, 0};
  len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 3, stake_long,
                              sizeof(stake_long));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* Compute-budget SetComputeUnitLimit is exactly 5 bytes. */
  static const uint8_t kCbLong[6] = {
      SOL_CB_SET_COMPUTE_UNIT_LIMIT, 1, 0, 0, 0, 0xEE};
  len = build_single_instr_tx(raw, SOL_COMPUTE_BUDGET_PROGRAM, 1, kCbLong,
                              sizeof(kCbLong));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
}

/* A recognised instruction with fewer accounts than its layout needs would
 * display a zeroed address: it must be UNKNOWN and force opaque. */
TEST(Solana, TokenMintAndBurnRemainOpaqueWithoutOpcodeBoundDisplay) {
  uint8_t raw[512];
  SolanaParsedTx tx;

  static const uint8_t kMintUnchecked[9] = {7, 1, 0, 0, 0, 0, 0, 0, 0};
  size_t len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, kMintUnchecked,
                                     sizeof(kMintUnchecked));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_MINT_TO);

  static const uint8_t kMintChecked[10] = {14, 1, 0, 0, 0, 0, 0, 0, 0, 6};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, kMintChecked,
                              sizeof(kMintChecked));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_MINT_TO);
  EXPECT_EQ(tx.instructions[0].extra_u8, 6);

  static const uint8_t kBurnUnchecked[9] = {8, 1, 0, 0, 0, 0, 0, 0, 0};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, kBurnUnchecked,
                              sizeof(kBurnUnchecked));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_BURN);

  static const uint8_t kBurnChecked[10] = {15, 1, 0, 0, 0, 0, 0, 0, 0, 6};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 3, kBurnChecked,
                              sizeof(kBurnChecked));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_BURN);
  EXPECT_EQ(tx.instructions[0].extra_u8, 6);
}

TEST(Solana, RecognizedInstructionMissingAccountsIsOpaque) {
  SolanaParsedTx tx;
  uint8_t raw[512];
  size_t len;

  /* System Transfer with only the source account. */
  uint8_t sys[12] = {SOL_SYS_TRANSFER, 0, 0, 0, 1};
  len = build_single_instr_tx(raw, SOL_SYSTEM_PROGRAM, 1, sys, sizeof(sys));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  /* Stake Delegate needs 6 accounts. */
  static const uint8_t kDelegate[4] = {SOL_STAKE_DELEGATE_IX, 0, 0, 0};
  len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 5, kDelegate,
                              sizeof(kDelegate));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
  len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 6, kDelegate,
                              sizeof(kDelegate));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_STAKE_DELEGATE);

  /* Token Close needs 3 accounts, Revoke 2. */
  static const uint8_t kClose[1] = {SOL_TOKEN_CLOSE_ACCOUNT_IX};
  len =
      build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, kClose, sizeof(kClose));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);

  static const uint8_t kRevoke[1] = {SOL_TOKEN_REVOKE_IX};
  len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 1, kRevoke,
                              sizeof(kRevoke));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
}

/* Authorize reads the current authority from account 2 (stake/vote, clock
 * sysvar, authority) -- not the clock sysvar at account 1 -- and an
 * authorize-type outside {0,1} is not decoded. */
TEST(Solana, AuthorizeUsesAuthorityNotClockSysvar) {
  SolanaParsedTx tx;
  uint8_t raw[512];
  uint8_t expected[32];
  memset(expected, 0x13, sizeof(expected)); /* account 2 in the helper */

  uint8_t d[40] = {SOL_STAKE_AUTHORIZE_IX, 0, 0, 0};
  memset(d + 4, 0x77, 32);
  size_t len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 3, d, sizeof(d));
  ASSERT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(0,
            memcmp(tx.instructions[0].authority, expected, sizeof(expected)));

  uint8_t v[40] = {SOL_VOTE_AUTHORIZE_IX, 0, 0, 0};
  memset(v + 4, 0x77, 32);
  len = build_single_instr_tx(raw, SOL_VOTE_PROGRAM, 3, v, sizeof(v));
  ASSERT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(0,
            memcmp(tx.instructions[0].authority, expected, sizeof(expected)));

  /* Unknown authorize type. */
  d[36] = 2;
  len = build_single_instr_tx(raw, SOL_STAKE_PROGRAM, 3, d, sizeof(d));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
  v[36] = 2;
  len = build_single_instr_tx(raw, SOL_VOTE_PROGRAM, 3, v, sizeof(v));
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
}

/* ── KKSOLSC1 reusable instruction schemas ────────────────────────────
 *
 * Vector is the real Relay bridge deposit captured from api.relay.link on
 * 2026-07-27: program 99vQwtBwYtrqqD9YSXbdum3KBdxPAVxYTaQ3cfnJSrN2, 48 bytes
 * of data = 8-byte discriminator + u64 amount + 32-byte order id. The amount
 * word tracked the requested input exactly across three different quotes.
 */
static const uint8_t kRelayDisc[8] = {0x0d, 0x9e, 0x0d, 0xdf,
                                      0x5f, 0xd5, 0x1c, 0x06};

/* Build a KKSOLSC1 payload: one u64 arg ("Amount") and one account ("Vault").
 */
static size_t build_relay_schema(
    uint8_t* out, const uint8_t* program, uint8_t n_args = 1,
    uint8_t account_index = 0,
    SolanaSchemaArgType amount_type = SOL_SCHEMA_ARG_U64) {
  size_t p = 0;
  memcpy(out + p, "KKSOLSC1", 8);
  p += 8;
  out[p++] = 1; /* version */
  memcpy(out + p, program, 32);
  p += 32;
  out[p++] = 8; /* disc_len */
  memcpy(out + p, kRelayDisc, 8);
  p += 8;
  out[p++] = 5;
  memcpy(out + p, "Relay", 5);
  p += 5; /* program name */
  out[p++] = 7;
  memcpy(out + p, "deposit", 7);
  p += 7; /* instruction name */
  out[p++] = n_args;
  if (n_args >= 1) {
    out[p++] = amount_type;
    out[p++] = 6;
    memcpy(out + p, "Amount", 6);
    p += 6;
  }
  if (n_args >= 2) {
    out[p++] = SOL_SCHEMA_ARG_OPAQUE32;
    out[p++] = 5;
    memcpy(out + p, "Order", 5);
    p += 5;
  }
  out[p++] = 1; /* one displayed account */
  out[p++] = account_index;
  out[p++] = 5;
  memcpy(out + p, "Vault", 5);
  p += 5;
  return p;
}

static std::vector<uint8_t> solana_unhex(const std::string& hex) {
  std::vector<uint8_t> out;
  if ((hex.size() & 1U) != 0) return out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    const auto nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    const int hi = nibble(hex[i]);
    const int lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back((uint8_t)((hi << 4) | lo));
  }
  return out;
}

/* Relay's instruction data: discriminator + amount + 32-byte order id. */
static void build_relay_data(uint8_t* d, uint64_t amount) {
  memcpy(d, kRelayDisc, 8);
  for (int i = 0; i < 8; i++) d[8 + i] = (uint8_t)(amount >> (8 * i));
  memset(d + 16, 0xAB, 32);
}

TEST(Solana, SchemaParsesCanonicalPayload) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  EXPECT_EQ(s.disc_len, 8);
  EXPECT_EQ(s.num_args, 2);
  EXPECT_EQ(s.num_accounts, 1);
  EXPECT_STREQ(s.program_name, "Relay");
  EXPECT_STREQ(s.instruction_name, "deposit");
  EXPECT_STREQ(s.args[0].label, "Amount");
  for (size_t cut = 0; cut < len; cut++) {
    EXPECT_FALSE(solana_parseInstrSchema(blob, cut, &s)) << cut;
  }
}

TEST(Solana, SchemaV2ParsesTokenDurationAndEightArgs) {
  uint8_t blob[256] = {};
  size_t p = 0;
  memcpy(blob + p, "KKSOLSC1", 8);
  p += 8;
  blob[p++] = 2;
  memset(blob + p, 0x42, 32);
  p += 32;
  blob[p++] = 1;
  blob[p++] = 0xaa;
  blob[p++] = 1;
  blob[p++] = 'P';
  blob[p++] = 1;
  blob[p++] = 'I';
  blob[p++] = 8;
  for (uint8_t i = 0; i < 8; i++) {
    blob[p++] = i == 0   ? SOL_SCHEMA_ARG_TOKEN_AMOUNT
                : i == 1 ? SOL_SCHEMA_ARG_DURATION
                         : SOL_SCHEMA_ARG_U8;
    blob[p++] = 1;
    blob[p++] = (uint8_t)('A' + i);
    if (i == 0) blob[p++] = 1;
  }
  blob[p++] = 0;

  SolanaInstrSchema schema{};
  ASSERT_TRUE(solana_parseInstrSchema(blob, p, &schema));
  EXPECT_EQ(schema.num_args, 8);
  EXPECT_EQ(schema.args[0].type, SOL_SCHEMA_ARG_TOKEN_AMOUNT);
  EXPECT_EQ(schema.args[0].mint_account, 1);
  EXPECT_EQ(schema.args[1].type, SOL_SCHEMA_ARG_DURATION);

  for (size_t cut = 0; cut < p; cut++) {
    EXPECT_FALSE(solana_parseInstrSchema(blob, cut, &schema)) << cut;
  }

  blob[8] = 1;
  EXPECT_FALSE(solana_parseInstrSchema(blob, p, &schema));
}

TEST(Solana, SchemaRejectsTrailingBytes) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  blob[len] = 0x00; /* one byte too many */
  SolanaInstrSchema s;
  EXPECT_FALSE(solana_parseInstrSchema(blob, len + 1, &s));
}

TEST(Solana, SchemaRejectsUnsafeLabel) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 1);
  /* Corrupt the "Amount" label with a format specifier. */
  for (size_t i = 0; i + 6 <= len; i++) {
    if (memcmp(blob + i, "Amount", 6) == 0) {
      blob[i] = '%';
      break;
    }
  }
  SolanaInstrSchema s;
  EXPECT_FALSE(solana_parseInstrSchema(blob, len, &s));
}

/* The core safety property: a schema that does not account for every byte of
 * the instruction data must NOT apply. Here the data is Relay's real 48 bytes
 * but the schema declares only the 8-byte amount, leaving 32 bytes unexplained.
 */
TEST(Solana, SchemaRejectsIncompleteCoverage) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, program, 2, d, sizeof(d));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);

  uint8_t blob[256];
  size_t len =
      build_relay_schema(blob, program, 1); /* amount only: 8+8 != 48 */
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* Full coverage (8 disc + 8 amount + 32 order = 48) applies, and the amount is
 * readable straight out of the signed bytes. */
TEST(Solana, SchemaAppliesWithFullCoverage) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, program, 2, d, sizeof(d));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);

  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaApplies(&s, &tx, &idx));
  EXPECT_EQ(idx, 0);

  uint64_t amount = 0;
  const SolanaParsedInstruction* ix = &tx.instructions[idx];
  for (int i = 0; i < 8; i++) {
    amount |= ((uint64_t)ix->data[s.disc_len + i]) << (8 * i);
  }
  EXPECT_EQ(amount, 526490980ULL);
}

/* Exact message bytes from the real Relay SOL->ETH quote captured
 * 2026-08-24 America/Chicago. The outer signature vector was removed because
 * SolanaSignTx receives the message itself. This is v0 but self-contained:
 * all five accounts are static and the trailing lookup-table count is zero.
 * It is the production shape that exposed the erroneous assumption that every
 * certified Relay schema also needs a LUT proof. */
TEST(Solana, RealRelayV0NoLookupFixtureAcceptsCompleteSchema) {
  const std::vector<uint8_t> raw = solana_unhex(
      "8001000305ec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2"
      "edc164300f66963b37e581dc14a0f573eeede8e54a257d83d082c54ab208cbff"
      "d1dc2a70ca792689378ecd51d80406eb0caa3b62795beb10b6c5dc96bc2e0df0"
      "3cbfee1abfbe3e6d285d2ee963351b6deeb0a1e96c881435ccd450b2645f24cc"
      "27960bee47000000000000000000000000000000000000000000000000000000"
      "0000000000d96db9f622f840ffda97430208ddbc7950d2c1ea45ecc9c2933151"
      "c02963f3860102050300000104300d9e0ddf5fd51c06f075633b000000000370"
      "4dea2a5eb9cf98e2f625a96080df1f0c5c24ccec3a6d8827b3ab25c0b11800");
  ASSERT_EQ(raw.size(), 255U);

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(tx.has_address_lookups);
  ASSERT_EQ(tx.num_accounts, 5);
  ASSERT_EQ(tx.num_instructions, 1);
  const SolanaParsedInstruction* instr = &tx.instructions[0];
  EXPECT_FALSE(instr->external);
  ASSERT_EQ(instr->num_acct_indices, 5);
  EXPECT_EQ(instr->acct_indices[3], 1); /* Vault is signed static account 1. */
  uint64_t amount = 0;
  for (int i = 0; i < 8; i++) {
    amount |= ((uint64_t)instr->data[8 + i]) << (8 * i);
  }
  EXPECT_EQ(amount, 996374000ULL);

  uint8_t schema_blob[256];
  const size_t schema_len = build_relay_schema(schema_blob, instr->program_id,
                                               2, 3, SOL_SCHEMA_ARG_LAMPORTS);
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(schema_blob, schema_len, &schema));
  ASSERT_EQ(schema.args[0].type, SOL_SCHEMA_ARG_LAMPORTS);
  EXPECT_EQ(solana_schemaArgWidth(schema.args[0].type), 8);
  char amount_display[32];
  solana_formatAmount(amount_display, sizeof(amount_display), amount);
  EXPECT_STREQ(amount_display, "0.996374000 SOL");
  uint8_t schema_ix = 0xFF;
  ASSERT_TRUE(solana_schemaApplies(&schema, &tx, &schema_ix));
  EXPECT_EQ(schema_ix, 0);
  EXPECT_EQ(memcmp(tx.accounts[instr->acct_indices[3]], tx.accounts[1], 32), 0);
}

TEST(Solana, SchemaAppliesToCertifiedLookupResolvedProgramAndAccount) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t data[48];
  build_relay_data(data, 1034498840ULL);

  uint8_t raw[512];
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 */
  raw[pos++] = 1;    /* required signatures */
  raw[pos++] = 0;
  raw[pos++] = 1; /* one readonly unsigned: the program */
  raw[pos++] = 2; /* static accounts: signer, program */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memcpy(raw + pos, program, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 1; /* one instruction */
  raw[pos++] = 1; /* program is static account 1 (never a lookup key) */
  raw[pos++] = 1; /* one instruction account */
  raw[pos++] = 2; /* resolved account 0 */
  raw[pos++] = sizeof(data);
  memcpy(raw + pos, data, sizeof(data));
  pos += sizeof(data);
  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 1; /* one writable lookup index */
  raw[pos++] = 0;
  raw[pos++] = 0; /* no readonly indices */

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(tx.has_address_lookups);

  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  memset(resolved[0], 0x77, 32);
  ASSERT_EQ(
      solana_inspectTxWithTrustedLut(raw, pos, resolved, 1, &tx),
      SOL_TX_REVIEW_OPAQUE); /* unknown Relay instruction, now resolvable */
  EXPECT_TRUE(tx.has_address_lookups);
  ASSERT_FALSE(tx.instructions[0].external);
  EXPECT_EQ(memcmp(tx.instructions[0].program_id, program, 32), 0);

  uint8_t blob[256];
  const size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &schema));
  uint8_t ix = 0xFF;
  ASSERT_TRUE(solana_schemaApplies(&schema, &tx, &ix));
  EXPECT_EQ(ix, 0);
  EXPECT_EQ(
      memcmp(tx.accounts[tx.instructions[ix].acct_indices[0]], resolved[0], 32),
      0);
}

TEST(Solana, SchemaAppliesToCertifiedLookupResolvedAccount) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t data[48];
  build_relay_data(data, 1034498840ULL);

  uint8_t raw[512];
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 */
  raw[pos++] = 1;    /* required signatures */
  raw[pos++] = 0;
  raw[pos++] = 1; /* the program is readonly */
  raw[pos++] = 2; /* two static accounts: signer, program */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memcpy(raw + pos, program, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 1; /* one instruction */
  const size_t program_index_at = pos;
  raw[pos++] = 1; /* program is static account 1 */
  raw[pos++] = 1; /* one instruction account */
  raw[pos++] = 3; /* resolved account 1 */
  raw[pos++] = sizeof(data);
  memcpy(raw + pos, data, sizeof(data));
  pos += sizeof(data);
  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 2; /* two writable lookup indices */
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 0; /* no readonly indices */

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(tx.has_address_lookups);

  uint8_t resolved[2][SOL_PUBKEY_SIZE];
  memcpy(resolved[0], program, 32);
  memset(resolved[1], 0x77, 32);
  ASSERT_EQ(
      solana_inspectTxWithTrustedLut(raw, pos, resolved, 2, &tx),
      SOL_TX_REVIEW_OPAQUE); /* unknown Relay instruction, now resolvable */
  EXPECT_TRUE(tx.has_address_lookups);
  /* A proof is optional for a message with lookups; without one, the
   * certified schema may display only static keys. */
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 0));
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 2));
  ASSERT_FALSE(tx.instructions[0].external);
  EXPECT_EQ(memcmp(tx.instructions[0].program_id, program, 32), 0);

  uint8_t blob[256];
  const size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &schema));
  uint8_t ix = 0xFF;
  ASSERT_TRUE(solana_schemaApplies(&schema, &tx, &ix));
  EXPECT_EQ(ix, 0);
  EXPECT_EQ(
      memcmp(tx.accounts[tx.instructions[ix].acct_indices[0]], resolved[1], 32),
      0);

  /* A program id is never taken from a lookup table, certified or not. */
  raw[program_index_at] = 2; /* resolved account 0 */
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_EQ(solana_inspectTxWithTrustedLut(raw, pos, resolved, 2, &tx),
            SOL_TX_REVIEW_MALFORMED);
}

/* A certified lookup list never supplies the program id. */
TEST(Solana, CertifiedLookupNeverSuppliesTheProgramId) {
  uint8_t raw[256];
  size_t pos = 0;
  raw[pos++] = 0x80;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 1; /* one static account: signer */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32);
  pos += 32;
  raw[pos++] = 1;
  raw[pos++] = 1; /* program = resolved account 0 */
  raw[pos++] = 0;
  raw[pos++] = 0;
  raw[pos++] = 1;
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 1;
  raw[pos++] = 0;
  raw[pos++] = 0;
  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  memset(resolved[0], 0x42, 32);
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_MALFORMED);
  EXPECT_EQ(solana_inspectTxWithTrustedLut(raw, pos, resolved, 1, &tx),
            SOL_TX_REVIEW_MALFORMED);
}

TEST(Solana, SchemaNeverOverridesNativeDecoder) {
  uint8_t transfer_data[12] = {2, 0, 0, 0};
  transfer_data[4] = 0xD2;
  transfer_data[5] = 0x04;
  uint8_t raw[256];
  const size_t len = build_single_instr_tx(
      raw, SOL_SYSTEM_PROGRAM, 2, transfer_data, sizeof(transfer_data));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);

  uint8_t fake_schema_bytes[256];
  size_t schema_len = 0;
  memcpy(fake_schema_bytes + schema_len, "KKSOLSC1", 8);
  schema_len += 8;
  fake_schema_bytes[schema_len++] = 1;
  memcpy(fake_schema_bytes + schema_len, SOL_SYSTEM_PROGRAM, 32);
  schema_len += 32;
  fake_schema_bytes[schema_len++] = 4;
  memcpy(fake_schema_bytes + schema_len, transfer_data, 4);
  schema_len += 4;
  fake_schema_bytes[schema_len++] = 6;
  memcpy(fake_schema_bytes + schema_len, "System", 6);
  schema_len += 6;
  fake_schema_bytes[schema_len++] = 8;
  memcpy(fake_schema_bytes + schema_len, "Transfer", 8);
  schema_len += 8;
  fake_schema_bytes[schema_len++] = 1;
  fake_schema_bytes[schema_len++] = SOL_SCHEMA_ARG_U64;
  fake_schema_bytes[schema_len++] = 6;
  memcpy(fake_schema_bytes + schema_len, "Amount", 6);
  schema_len += 6;
  fake_schema_bytes[schema_len++] = 1;
  fake_schema_bytes[schema_len++] = 1;
  fake_schema_bytes[schema_len++] = 9;
  memcpy(fake_schema_bytes + schema_len, "Recipient", 9);
  schema_len += 9;
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(fake_schema_bytes, schema_len, &schema));
  uint8_t ix = 0;
  EXPECT_FALSE(solana_schemaApplies(&schema, &tx, &ix));
}

/* A schema for a different program must never match. */
TEST(Solana, SchemaRejectsProgramMismatch) {
  uint8_t program[32], other[32];
  memset(program, 0x42, sizeof(program));
  memset(other, 0x43, sizeof(other));
  uint8_t d[48];
  build_relay_data(d, 1ULL);
  uint8_t raw[512];
  size_t pos = build_single_instr_tx(raw, program, 2, d, sizeof(d));
  SolanaParsedTx tx;
  solana_inspectTx(raw, pos, &tx);

  uint8_t blob[256];
  size_t len = build_relay_schema(blob, other, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* An account index the instruction doesn't have must not be displayable. */
TEST(Solana, SchemaRejectsOutOfRangeAccount) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 1ULL);
  uint8_t raw[512];
  /* Only ONE instruction account, but the schema displays index 0..; bump the
   * schema's account index past the end. */
  size_t pos = build_single_instr_tx(raw, program, 1, d, sizeof(d));
  SolanaParsedTx tx;
  solana_inspectTx(raw, pos, &tx);

  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  s.accounts[0].index = 9; /* beyond this instruction's account list */
  uint8_t idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* A v0 message with an address-table section never takes the schema path,
 * even when no instruction names a loaded account. */
TEST(Solana, SchemaRejectsAnyLookupTable) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 1ULL);
  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));

  for (bool table : {false, true}) {
    SCOPED_TRACE(table);
    std::vector<uint8_t> raw = {0x80, 1, 0, 1, 3};
    raw.insert(raw.end(), 32, 0x11);
    raw.insert(raw.end(), 32, 0x22);
    raw.insert(raw.end(), program, program + 32);
    raw.insert(raw.end(), 32, 0xBB); /* recent blockhash */
    raw.insert(raw.end(), {1, 2, 2, 0, 1, sizeof(d)});
    raw.insert(raw.end(), d, d + sizeof(d));
    if (table) {
      raw.push_back(1);
      raw.insert(raw.end(), 32, 0x55);
      raw.insert(raw.end(), {1, 0, 0}); /* loads one account, unused */
    } else {
      raw.push_back(0);
    }
    SolanaParsedTx tx;
    ASSERT_NE(SOL_TX_REVIEW_MALFORMED,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    uint8_t idx = 0xFF;
    EXPECT_EQ(!table, solana_schemaApplies(&s, &tx, &idx));
  }
}

/* Cross-language parity: these exact bytes are emitted by the KeepKey SDK's
 * KKSOLSC1 serializer (keepkey-sdk tests/fixtures/solana-schema.js, catalog
 * entries relayDepositNative / relayDepositToken). The SDK and this parser are
 * independent implementations of the same format — if either drifts, the host
 * ships a schema the device refuses, or worse renders differently than the
 * signer intended. Regenerate with:
 *   node -e "const f=require('./tests/fixtures/solana-schema');
 *            console.log(f.serializeSchema(f.CATALOG.relayDepositNative).toString('hex'))"
 */
static size_t hex_to_bytes(const char* hex, uint8_t* out, size_t out_max) {
  size_t n = strlen(hex) / 2;
  if (n > out_max) return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
  return n;
}

TEST(Solana, SchemaParsesSdkSerializedPayloadNative) {
  /* Verbatim output of the SDK serializer — do not hand-edit. */
  const char* kSdkHex =
      "4b4b534f4c53433101792689378ecd51d80406eb0caa3b62795beb10b6c5dc96bc2e0df0"
      "3cbfee1abf"
      "080d9e0ddf5fd51c06"
      "0c52656c617920427269646765"
      "0d6465706f7369744e6174697665"
      "020106416d6f756e7404054f7264657201"
      "03055661756c74";
  uint8_t blob[256];
  size_t len = hex_to_bytes(kSdkHex, blob, sizeof(blob));
  ASSERT_EQ(len, 101u);

  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  EXPECT_STREQ(s.program_name, "Relay Bridge");
  EXPECT_STREQ(s.instruction_name, "depositNative");
  EXPECT_EQ(s.disc_len, 8);
  EXPECT_EQ(s.num_args, 2);
  EXPECT_EQ(s.args[0].type, SOL_SCHEMA_ARG_U64);
  EXPECT_STREQ(s.args[0].label, "Amount");
  EXPECT_EQ(s.args[1].type, SOL_SCHEMA_ARG_OPAQUE32);
  EXPECT_STREQ(s.args[1].label, "Order");
  EXPECT_EQ(s.num_accounts, 1);
  EXPECT_EQ(s.accounts[0].index, 3);
  EXPECT_STREQ(s.accounts[0].label, "Vault");

  /* Coverage must equal Relay's real 48-byte instruction data. */
  uint32_t covered = s.disc_len;
  for (uint8_t i = 0; i < s.num_args; i++) {
    covered += solana_schemaArgWidth(s.args[i].type);
  }
  EXPECT_EQ(covered, 48u);
}

/* An SPL token transfer whose recipient may not have an associated token
 * account: wallets prepend CreateAssociatedTokenAccountIdempotent (data [1]),
 * then TransferChecked. This is what Pioneer builds for a USDT swap deposit,
 * and it is the ordinary shape of a token send to a fresh address.
 *
 * Idempotent takes the SAME accounts as Create in the same order and creates
 * the same account — it only declines to fail when one already exists — so it
 * displays identically. Rejecting it made ONE unrecognised instruction force
 * the entire transaction opaque, so a fully decodable SPL transfer
 * blind-signed ("Enable AdvancedMode to blind-sign").
 */
static size_t build_ata_then_transfer_tx(uint8_t* raw, uint8_t ata_ix_byte,
                                         bool include_ata_byte) {
  /* accounts: 0..3 transfer accounts, 4 = System, 5 = Token, 6 = ATA */
  const int transfer_accounts = 4;
  const int total_accounts = 7;
  size_t pos = 0;
  raw[pos++] = 1; /* num_required_sigs */
  raw[pos++] = 0;
  raw[pos++] = 3; /* System, Token and ATA programs are readonly unsigned */
  raw[pos++] = (uint8_t)total_accounts;
  for (int i = 0; i < transfer_accounts; i++) {
    memset(raw + pos, 0x11 + i, 32);
    pos += 32;
  }
  memcpy(raw + pos, SOL_SYSTEM_PROGRAM, 32);
  pos += 32;
  memcpy(raw + pos, SOL_TOKEN_PROGRAM, 32);
  pos += 32;
  memcpy(raw + pos, SOL_ATA_PROGRAM, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* recent blockhash */
  pos += 32;

  raw[pos++] = 2; /* two instructions */

  /* 1) ATA create (idempotent or classic) — canonical six accounts */
  raw[pos++] = 6; /* ATA program index */
  raw[pos++] = 6;
  for (int i = 0; i < 6; i++) raw[pos++] = (uint8_t)i;
  if (include_ata_byte) {
    raw[pos++] = 1; /* data_len */
    raw[pos++] = ata_ix_byte;
  } else {
    raw[pos++] = 0; /* empty data = legacy Create */
  }

  /* 2) TransferChecked: [12, amount u64 LE, decimals] over 4 accounts */
  raw[pos++] = 5; /* token program index */
  raw[pos++] = (uint8_t)transfer_accounts;
  for (int i = 0; i < transfer_accounts; i++) raw[pos++] = (uint8_t)i;
  raw[pos++] = 10; /* data_len */
  raw[pos++] = SOL_TOKEN_TRANSFER_CHECKED_IX;
  for (int i = 0; i < 8; i++) raw[pos++] = (i == 0) ? 0x40 : 0x00; /* amount */
  raw[pos++] = 6; /* decimals (USDT) */
  return pos;
}

TEST(Solana, AtaCreateIdempotentThenTransferIsVerified) {
  uint8_t raw[1024];
  size_t len =
      build_ata_then_transfer_tx(raw, 1, true); /* 1 = CreateIdempotent */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_instructions, 2);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_ATA_CREATE);
  EXPECT_EQ(tx.instructions[1].type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
}

TEST(Solana, AtaCreateClassicStillVerified) {
  uint8_t raw[1024];
  size_t len = build_ata_then_transfer_tx(raw, 0, true); /* 0 = Create */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_ATA_CREATE);

  len = build_ata_then_transfer_tx(raw, 0, false); /* legacy empty data */
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_ATA_CREATE);
}

/* The ATA program creates the account under the token program it is given,
 * SPL Token or Token-2022, so both read the same; any other program in that
 * slot is not the canonical form. */
TEST(Solana, AtaCreateUnderEitherTokenProgramIsVerified) {
  uint8_t raw[1024];
  build_ata_then_transfer_tx(raw, 1, true);
  const size_t token_key = 4 + 5 * 32, ix_count = 4 + 8 * 32;
  raw[ix_count] = 1; /* keep only the create: 1 + 1 + 6 accounts + 2 data */
  const size_t len = ix_count + 1 + 10;
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);

  memcpy(raw + token_key, SOL_TOKEN_2022_PROGRAM, 32);
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_ATA_CREATE);

  memset(raw + token_key, 0x77, 32);
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
  // Left undecoded, so no review or companion rule reads it as a creation.
  ASSERT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
}

/* RecoverNested (2) and anything else stays unknown: different accounts and
 * different meaning, so it must not borrow the create screens. */
TEST(Solana, AtaUnknownInstructionStillOpaque) {
  uint8_t raw[1024];
  size_t len = build_ata_then_transfer_tx(raw, 2, true); /* RecoverNested */
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw, len, &tx), SOL_TX_REVIEW_OPAQUE);
}

/* Build a two-instruction legacy message: ix0 is the schema-described call on
 * `program` (unknown to the parser, so the message is OPAQUE and the schema
 * review path runs), ix1 is a companion instruction on `companion_program`. */
static size_t build_schema_plus_companion_tx(
    uint8_t* raw, const uint8_t* program, const uint8_t* instr_data,
    uint8_t data_len, const uint8_t* companion_program, uint8_t companion_accts,
    const uint8_t* companion_data, uint8_t companion_len) {
  size_t pos = 0;
  raw[pos++] = 1; /* num_required_sigs */
  raw[pos++] = 0; /* num_readonly_signed */
  raw[pos++] = 2; /* num_readonly_unsigned: both programs */
  raw[pos++] = 4; /* sender, vault, schema program, companion program */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memset(raw + pos, 0x22, 32);
  pos += 32;
  memcpy(raw + pos, program, 32);
  pos += 32;
  memcpy(raw + pos, companion_program, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* recent blockhash */
  pos += 32;

  raw[pos++] = 2; /* two instructions */

  raw[pos++] = 2; /* ix0 program index */
  raw[pos++] = 2; /* two account indices */
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = data_len;
  memcpy(raw + pos, instr_data, data_len);
  pos += data_len;

  raw[pos++] = 3; /* ix1 program index */
  raw[pos++] = companion_accts;
  for (uint8_t i = 0; i < companion_accts; i++) raw[pos++] = i;
  raw[pos++] = companion_len;
  memcpy(raw + pos, companion_data, companion_len);
  pos += companion_len;
  return pos;
}

/* SystemProgram Transfer: u32 LE type 2 + u64 LE lamports (1 SOL). */
static const uint8_t kSystemTransfer12[12] = {2,    0,    0,    0, 0x00, 0xCA,
                                              0x9A, 0x3B, 0x00, 0, 0,    0};

/* A schema describes ONE instruction, and the schema review path draws no
 * screen for any other -- it goes from the schema screens straight to the
 * blind-sign warning. So a recognised-but-undescribed instruction must not be
 * allowed to ride along: this SystemProgram Transfer would otherwise be signed
 * without a single screen naming its amount or destination, which is exactly
 * the property solana.h says a schema can never green-light. */
TEST(Solana, SchemaRejectsUndescribedValueInstruction) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);

  const uint8_t system_program[32] = {0};
  uint8_t raw[512];
  size_t pos = build_schema_plus_companion_tx(
      raw, program, d, sizeof(d), system_program, 2, kSystemTransfer12,
      sizeof(kSystemTransfer12));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.num_instructions, 2);
  /* The parser DOES recognise it -- that is the point: recognition alone used
   * to be the whole gate. */
  ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_SYSTEM_TRANSFER);

  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* Control: an inert companion (SetComputeUnitPrice moves no value and grants
 * no authority) still applies, so the rejection above is about the unscreened
 * transfer and not about the message simply having two instructions. */
TEST(Solana, SchemaAppliesBesideInertComputeBudget) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);

  const uint8_t unit_price[9] = {3, 0x40, 0x42, 0x0F, 0, 0, 0, 0, 0};
  uint8_t raw[512];
  size_t pos = build_schema_plus_companion_tx(raw, program, d, sizeof(d),
                                              SOL_COMPUTE_BUDGET_PROGRAM, 0,
                                              unit_price, sizeof(unit_price));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE);

  uint8_t blob[256];
  size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaApplies(&s, &tx, &idx));
  EXPECT_EQ(idx, 0);
}

/* Raw SolanaSignMessage skips AdvancedMode only for printable text that never
   contains the signer's key. The two real messages are dApp logins captured on
   2026-09-17 (soltoshidice.wtf); a transaction signature only verifies when
   the signer's key is in the message, so their absence of the key is the whole
   safety argument. */
TEST(Solana, RawMessagePlainTextNeedsNoAdvancedMode) {
  uint8_t key[SOL_PUBKEY_SIZE];
  memset(key, 0xAB, sizeof(key));  // not printable, like any real key

  const std::string login =
      "SoltoshiDICE wallet\n"
      "Network: mainnet-beta:CuTLp7pDmNGkFgi4aoh8Ef1YSjc2BzECQRLzYqaoVWBR:"
      "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump\n"
      "Session: ca5ed7a8-5df1-41bf-91ca-c3de4c1c56f6\n"
      "Nonce: 37c40667-576d-4054-9064-618614ab88c1";
  EXPECT_EQ(login.size(), 221u);
  EXPECT_TRUE(solana_rawMessageIsPlainText((const uint8_t*)login.data(),
                                           login.size(), key));

  const std::string siws =
      "soltoshidice.wtf wants you to sign in with your Solana account:\n"
      "Gu83nVMD8qh948D1vqe8UPoUHaFuSwcHrvNHetcM4Xux\n\n"
      "Sign in to Hash Holdem.\n\n"
      "URI: https://soltoshidice.wtf\nVersion: 1\n"
      "Nonce: 9d9972a1f2ed0aaa6a86be6734139e69\n"
      "Issued At: 2026-09-18T01:04:18.687Z";
  EXPECT_TRUE(solana_rawMessageIsPlainText((const uint8_t*)siws.data(),
                                           siws.size(), key));
}

TEST(Solana, RawMessageNotPlainTextKeepsAdvancedMode) {
  uint8_t key[SOL_PUBKEY_SIZE];
  memset(key, 0xAB, sizeof(key));

  const uint8_t tx_header[] = {0x01, 0x00, 0x01, 0x02, 0x00, 0x00};
  EXPECT_FALSE(solana_rawMessageIsPlainText(tx_header, sizeof(tx_header), key));
  EXPECT_FALSE(solana_rawMessageIsPlainText((const uint8_t*)"a\tb", 3, key));
  EXPECT_FALSE(solana_rawMessageIsPlainText((const uint8_t*)"a\rb", 3, key));
  EXPECT_FALSE(solana_rawMessageIsPlainText((const uint8_t*)"a\x7f", 2, key));
  EXPECT_FALSE(
      solana_rawMessageIsPlainText((const uint8_t*)"caf\xc3\xa9", 5, key));
  EXPECT_FALSE(solana_rawMessageIsPlainText(nullptr, 3, key));
  EXPECT_FALSE(solana_rawMessageIsPlainText((const uint8_t*)"a", 0, key));
}

TEST(Solana, RawMessageContainingSignerKeyKeepsAdvancedMode) {
  uint8_t key[SOL_PUBKEY_SIZE];
  memset(key, 'K', sizeof(key));
  const std::string k(32, 'K');

  for (const std::string& text :
       {k, k + " tail", "head " + k, "head " + k + " tail"}) {
    EXPECT_FALSE(solana_rawMessageIsPlainText((const uint8_t*)text.data(),
                                              text.size(), key))
        << text;
  }
  // 31 matching bytes are not the key.
  const std::string near(31, 'K');
  EXPECT_TRUE(solana_rawMessageIsPlainText((const uint8_t*)near.data(),
                                           near.size(), key));
}

/* ── KKSOLSC1 version 2: token amounts, durations, up to eight args ────
 *
 * Real transaction: SoltoshiDICE "Blackjack join" (program
 * CuTLp7pDmNGkFgi4aoh8Ef1YSjc2BzECQRLzYqaoVWBR, native Rust, no IDL), as Vault
 * received it from soltoshidice.wtf on 2026-09-18. The unsigned signature
 * section was removed because SolanaSignTx receives the message itself.
 * Instructions: [ComputeBudget SetComputeUnitLimit, System Transfer of
 * 2,000,000 lamports to the session key, the 82-byte join].
 */
static const char* kSoltoshiJoinMessageHex =
    "0100060dec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2ed"
    "c164300f209892e406a5c1bf530d7721f4634090040c3fbe35df3834a2e80d97"
    "bee0620e635230d0ec6d2689ed9f0bf1da57e147ac13babc4430c5af1ade2e40"
    "c9cf3ee577e4b4511f351e94a764bde876019ec3523510049d3b50b3a8c70fd3"
    "8b6007f9847d3c28e2cbbff9e7c4f7cb6d6d71e5bc16d50aa6ed4ffe3aeae6a0"
    "d6c6eaa4a11b0a513ec5310074c9de56117aad169ab339ec9a544b3c4cf33a74"
    "d0cc37c6fc4da258d76a62aa6a0c641d34cefc33c97f0b9424c1678e26ee25b4"
    "c49b7bda00000000000000000000000000000000000000000000000000000000"
    "0000000038278241da03c70dd0fc885f7ad2123bad32b33a5402340739af8ae5"
    "d84cacef8b673cda2e293e0220ab3e01d2b58ed055c9c1b2762dd515612b10ca"
    "cd6e34360306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a"
    "40000000b0e08af4a4fcfad13ef8fcfd9dc70975eb6fc2e04a7c76611540a51c"
    "d5db9ed006ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928"
    "d8a18bfcf9adfb23cba734d5c630dc94ffe9bc6964e347bd3af8c3afb795b849"
    "cab5d927030a000502400d0300070200050c0200000080841e00000000000b09"
    "0002040803010c060952515600000000000000d4030000000000000100ca9a3b"
    "00000000a11b0a513ec5310074c9de56117aad169ab339ec9a544b3c4cf33a74"
    "d0cc37c6100e00000000000000ca9a3b0000000000ca9a3b00000000";

/* The catalog schema, serialized from the shared wire spec by a separate
 * (Python) implementation, not by anything in this repository:
 *   SoltoshiDICE / Blackjack join, disc [0x51], args Round U64, Revision U64,
 *   Seat U8, Buy-in TOKEN_AMOUNT(mint 3), Session key PUBKEY, Expires in
 *   DURATION, Allowance TOKEN_AMOUNT(mint 3), Max wager TOKEN_AMOUNT(mint 3);
 *   no accounts. */
static const char* kSoltoshiJoinSchemaHex =
    "4b4b534f4c53433102b0e08af4a4fcfad13ef8fcfd9dc70975eb6fc2e04a7c7661"
    "1540a51cd5db9ed001510c536f6c746f736869444943450e426c61636b6a61636b"
    "206a6f696e080105526f756e6401085265766973696f6e02045365617406064275"
    "792d696e03030b53657373696f6e206b6579070a4578706972657320696e060941"
    "6c6c6f77616e63650306094d61782077616765720300";

/* 4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump: SDICE, Token-2022, 6 dp. */
static const uint8_t kSdiceMint[32] = {
    0x38, 0x27, 0x82, 0x41, 0xda, 0x03, 0xc7, 0x0d, 0xd0, 0xfc, 0x88,
    0x5f, 0x7a, 0xd2, 0x12, 0x3b, 0xad, 0x32, 0xb3, 0x3a, 0x54, 0x02,
    0x34, 0x07, 0x39, 0xaf, 0x8a, 0xe5, 0xd8, 0x4c, 0xac, 0xef};

/* The production ClearSign Worker's certify response for this join
 * (keepkey-clearsign.bithighlander.workers.dev, source ee1488807, version
 * dc2adba8). None of it is secret, and none of it is bound to one
 * transaction: the schema signature covers only kSoltoshiJoinSchemaHex (the
 * Worker returned those exact 154 bytes), and the token signature covers only
 * the SDICE definition.
 *
 * kCert501Hex: the public scope-501 delegate certificate, the same bytes as
 * python-keepkey's CERT_501. Alias "KeepKey Vault", MAY_SUPPRESS_RAW,
 * not_after 1818806400. It verifies only against the alpha root.
 *
 * kSoltoshiJoinSchemaSigHex: the delegate's signature over
 * sha256(kSoltoshiJoinSchemaHex), signer_key_id 0x80.
 *
 * kSdiceTokenDefSigHex: the delegate's signature over sha256 of
 *   "KeepKeySolanaTokenDef/2" || kSdiceMint || Token-2022 program
 *     || le32(6) || "SDICE"
 * signer_key_id 0x80. */
static const char* kCert501Hex =
    "0101000001f56c68c8804b6565704b6579205661756c74000000000000000000"
    "000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea02b"
    "2dc9f48abcd2e46d4850cfa2753fac6068a45747a32a4a39f249af72b55370f3"
    "491913b7fb9a80207d619b3b4fca6750fc1fdc790da5562b42a351e12cde3c0f"
    "084056a24ca8d1bf2c36b5";
static const char* kSoltoshiJoinSchemaSigHex =
    "7302c703ce5fee498427bf87801384c21660f4d3451aef18549f2a31d8cd2561"
    "1d99c94afcaeafcbd6a8d04c3c1b49232a77a2b949451ba84ff217c590c14700";
static const char* kSdiceTokenDefSigHex =
    "36ed412ef38eb9ade9a7ac3e5b60841f9d032ea870c7886b87155c202f2ecfa1"
    "1fc87848280fea855881f9e34127fbd2dfb91c4ed556dbd54cd1fb18e279d41a";

struct SchemaArgSpec {
  uint8_t type;
  const char* label;
  uint8_t mint_account; /* serialized for TOKEN_AMOUNT only */
};

static std::vector<SchemaArgSpec> soltoshi_join_args(uint8_t mint = 3) {
  return {{SOL_SCHEMA_ARG_U64, "Round", 0},
          {SOL_SCHEMA_ARG_U64, "Revision", 0},
          {SOL_SCHEMA_ARG_U8, "Seat", 0},
          {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Buy-in", mint},
          {SOL_SCHEMA_ARG_PUBKEY, "Session key", 0},
          {SOL_SCHEMA_ARG_DURATION, "Expires in", 0},
          {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Allowance", mint},
          {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Max wager", mint}};
}

static std::vector<uint8_t> build_schema(
    uint8_t version, const uint8_t program[32],
    const std::vector<SchemaArgSpec>& args) {
  std::vector<uint8_t> p = {'K', 'K', 'S', 'O', 'L', 'S', 'C', '1', version};
  p.insert(p.end(), program, program + 32);
  p.push_back(1);    /* disc_len */
  p.push_back(0x51); /* join tag */
  const auto text = [&p](const char* s) {
    p.push_back((uint8_t)strlen(s));
    p.insert(p.end(), s, s + strlen(s));
  };
  text("SoltoshiDICE");
  text("Blackjack join");
  p.push_back((uint8_t)args.size());
  for (const SchemaArgSpec& a : args) {
    p.push_back(a.type);
    text(a.label);
    if (a.type == SOL_SCHEMA_ARG_TOKEN_AMOUNT) p.push_back(a.mint_account);
  }
  p.push_back(0); /* no displayed accounts */
  return p;
}

static void put_le64(std::vector<uint8_t>& v, uint64_t x) {
  for (int i = 0; i < 8; i++) v.push_back((uint8_t)(x >> (8 * i)));
}

static uint64_t get_le64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
  return v;
}

TEST(Solana, SchemaV2ParsesSoltoshiDiceBlackjackJoin) {
  const std::vector<uint8_t> blob = solana_unhex(kSoltoshiJoinSchemaHex);
  ASSERT_EQ(blob.size(), 154U);
  ASSERT_LE(blob.size(), sizeof(((SolanaSignTx*)0)->schema_payload.bytes));

  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  EXPECT_STREQ(s.program_name, "SoltoshiDICE");
  EXPECT_STREQ(s.instruction_name, "Blackjack join");
  ASSERT_EQ(s.disc_len, 1);
  EXPECT_EQ(s.disc[0], 0x51);
  EXPECT_EQ(s.num_accounts, 0);
  const std::vector<SchemaArgSpec> want = soltoshi_join_args();
  ASSERT_EQ(s.num_args, want.size());
  uint32_t covered = s.disc_len;
  for (size_t i = 0; i < want.size(); i++) {
    EXPECT_EQ(s.args[i].type, want[i].type) << i;
    EXPECT_STREQ(s.args[i].label, want[i].label) << i;
    if (want[i].type == SOL_SCHEMA_ARG_TOKEN_AMOUNT) {
      EXPECT_EQ(s.args[i].mint_account, 3) << i;
    }
    covered += solana_schemaArgWidth(s.args[i].type);
  }
  EXPECT_EQ(covered, 82U); /* the join's exact data length */

  /* The test builder is a second, independent serialization of the same spec
   * entry; both must agree byte for byte. */
  EXPECT_EQ(build_schema(2, s.program_id, want), blob);
}

/* The 82 bytes built from the documented field values are exactly the join
 * instruction in the real message, and only the certified review admits the
 * System Transfer that rides beside it. */
TEST(Solana, SchemaV2RealSoltoshiDiceJoinAppliesOnlyWhenCertified) {
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  ASSERT_EQ(raw.size(), 572U);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.num_instructions, 3);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT);
  ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[1].lamports, 2000000ULL);
  const SolanaParsedInstruction* join = &tx.instructions[2];
  ASSERT_EQ(join->type, SOL_INSTR_UNKNOWN);
  ASSERT_EQ(join->num_acct_indices, 9);
  EXPECT_EQ(memcmp(tx.accounts[join->acct_indices[3]], kSdiceMint, 32), 0);
  /* The transfer funds the session key the join names. */
  EXPECT_EQ(memcmp(tx.instructions[1].to, join->data + 26, 32), 0);

  std::vector<uint8_t> want = {0x51};
  put_le64(want, 86);            /* round */
  put_le64(want, 980);           /* revision */
  want.push_back(1);             /* seat */
  put_le64(want, 1000000000ULL); /* buy-in: 1,000 SDICE */
  want.insert(want.end(), tx.instructions[1].to, tx.instructions[1].to + 32);
  put_le64(want, 3600);          /* seconds */
  put_le64(want, 1000000000ULL); /* allowance */
  put_le64(want, 1000000000ULL); /* max wager */
  ASSERT_EQ(want.size(), 82U);
  ASSERT_EQ(join->data_len, 82);
  EXPECT_EQ(std::vector<uint8_t>(join->data, join->data + join->data_len),
            want);

  const std::vector<uint8_t> blob = solana_unhex(kSoltoshiJoinSchemaHex);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  ASSERT_EQ(memcmp(s.program_id, join->program_id, 32), 0);

  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 2);
  /* Runtime (AdvancedMode) schemas keep the inert-only companion rule. */
  idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
  EXPECT_EQ(idx, 0xFF);
}

/* Control for the certified exception: it is the System Transfer, not any
 * recognisable-looking companion. The same message with the System program
 * key replaced by an unknown program is refused on both paths. */
TEST(Solana, SchemaV2UnknownCompanionRejectedEvenWhenCertified) {
  std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  const size_t system_key = 4 + 7 * 32; /* header(3) + count(1) + 7 keys */
  for (size_t i = 0; i < 32; i++) ASSERT_EQ(raw[system_key + i], 0);
  memset(raw.data() + system_key, 0x77, 32);

  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_UNKNOWN);

  const std::vector<uint8_t> blob = solana_unhex(kSoltoshiJoinSchemaHex);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  uint8_t idx = 0xFF;
  EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* mint_account indexes the instruction's own account list; the join has nine
 * (0..8), so 8 applies and 9 does not. */
TEST(Solana, SchemaV2TokenMintOutOfRangeDoesNotApply) {
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  const uint8_t* program = tx.instructions[2].program_id;

  for (uint8_t mint : {(uint8_t)8, (uint8_t)9, (uint8_t)255}) {
    const std::vector<uint8_t> blob =
        build_schema(2, program, soltoshi_join_args(mint));
    SolanaInstrSchema s;
    ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
    uint8_t idx = 0xFF;
    EXPECT_EQ(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx),
              mint == 8)
        << (unsigned)mint;
  }
}

TEST(Solana, SchemaV2AcceptsEightArgsRejectsNine) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  std::vector<SchemaArgSpec> args(8, {SOL_SCHEMA_ARG_U8, "b", 0});
  std::vector<uint8_t> blob = build_schema(2, program, args);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  EXPECT_EQ(s.num_args, 8);

  args.push_back({SOL_SCHEMA_ARG_U8, "b", 0});
  blob = build_schema(2, program, args);
  EXPECT_FALSE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
}

/* Version 1 keeps exactly its old rules: types 1..5 and at most four args.
 * Each rejection has a version-2 control so the version byte is what
 * decides. */
TEST(Solana, SchemaV1RejectsV2TypesAndLimits) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  SolanaInstrSchema s;

  const std::vector<std::vector<SchemaArgSpec>> v2_only = {
      {{SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Amount", 0}},
      {{SOL_SCHEMA_ARG_DURATION, "Expires in", 0}},
      std::vector<SchemaArgSpec>(5, {SOL_SCHEMA_ARG_U8, "b", 0}),
  };
  for (const auto& args : v2_only) {
    const std::vector<uint8_t> v1 = build_schema(1, program, args);
    EXPECT_FALSE(solana_parseInstrSchema(v1.data(), v1.size(), &s));
    const std::vector<uint8_t> v2 = build_schema(2, program, args);
    EXPECT_TRUE(solana_parseInstrSchema(v2.data(), v2.size(), &s));
  }

  /* Unknown versions and types stay refused. */
  const std::vector<SchemaArgSpec> one = {{SOL_SCHEMA_ARG_U64, "Amount", 0}};
  for (uint8_t version : {(uint8_t)0, (uint8_t)3, (uint8_t)0xFF}) {
    const std::vector<uint8_t> blob = build_schema(version, program, one);
    EXPECT_FALSE(solana_parseInstrSchema(blob.data(), blob.size(), &s))
        << (unsigned)version;
  }
  for (uint8_t type : {(uint8_t)0, (uint8_t)8}) {
    const std::vector<uint8_t> blob =
        build_schema(2, program, {{type, "Amount", 0}});
    EXPECT_FALSE(solana_parseInstrSchema(blob.data(), blob.size(), &s))
        << (unsigned)type;
  }
}

/* The TOKEN_AMOUNT entry is type, label, then mint_account: a payload that
 * stops before the mint byte, or whose last arg's mint is followed by nothing
 * where n_accounts belongs, is malformed. */
TEST(Solana, SchemaV2RejectsTruncatedTokenAmount) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  const std::vector<uint8_t> blob =
      build_schema(2, program, {{SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Amount", 3}});
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  EXPECT_EQ(s.args[0].mint_account, 3);
  /* Drop n_accounts: the mint byte is now last. */
  EXPECT_FALSE(solana_parseInstrSchema(blob.data(), blob.size() - 1, &s));
  /* Drop the mint byte too. */
  EXPECT_FALSE(solana_parseInstrSchema(blob.data(), blob.size() - 2, &s));
}

TEST(Solana, SchemaDurationUsesExactUnits) {
  const struct {
    uint64_t seconds;
    const char* shown;
  } cases[] = {
      {3600, "1 h"},
      {86400, "1 d"},
      {172800, "2 d"},
      {90000, "25 h"},
      {5400, "90 min"},
      {60, "1 min"},
      {3660, "61 min"},
      {59, "59 s"},
      {3601, "3601 s"},
      {0, "0 d"},
      {UINT64_MAX, "18446744073709551615 s"},
  };
  for (const auto& c : cases) {
    char buf[32];
    solana_formatDuration(buf, sizeof(buf), c.seconds);
    EXPECT_STREQ(buf, c.shown) << c.seconds;
  }
}

/* Without a trusted definition the device may not guess a scale or a name:
 * it shows the signed integer and the full mint. With one, it scales by the
 * definition's decimals and names its symbol -- and still shows the mint,
 * because a symbol is not an identity. */
TEST(Solana, SchemaTokenAmountTrustedOrRawWithMint) {
  char buf[96];
  ASSERT_TRUE(solana_formatSchemaTokenAmount(buf, sizeof(buf), 1000000000ULL,
                                             kSdiceMint, nullptr));
  EXPECT_STREQ(buf,
               "1000000000 base units of mint\n"
               "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");
  ASSERT_TRUE(solana_formatSchemaTokenAmount(buf, sizeof(buf), UINT64_MAX,
                                             kSdiceMint, nullptr));
  EXPECT_STREQ(buf,
               "18446744073709551615 base units of mint\n"
               "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");

  SolanaTokenInfo ti;
  memset(&ti, 0, sizeof(ti));
  ti.has_mint = true;
  ti.mint.size = 32;
  memcpy(ti.mint.bytes, kSdiceMint, 32);
  ti.has_symbol = true;
  strcpy(ti.symbol, "SDICE");
  ti.has_decimals = true;
  ti.decimals = 6;
  ASSERT_TRUE(solana_formatSchemaTokenAmount(buf, sizeof(buf), 1000000000ULL,
                                             kSdiceMint, &ti));
  EXPECT_STREQ(buf,
               "1000 SDICE\n"
               "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");
  /* The longest trusted text still fits the renderer's 96-byte value. */
  strcpy(ti.symbol, "ABCDEFGHIJKL");
  ti.decimals = 9;
  ASSERT_TRUE(solana_formatSchemaTokenAmount(buf, sizeof(buf), UINT64_MAX,
                                             kSdiceMint, &ti));
  EXPECT_STREQ(buf,
               "18446744073.709551615 ABCDEFGHIJKL\n"
               "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");
}

/* Token definitions reach a TOKEN_AMOUNT only through their own tier. A
 * delegate-addressed (0x80) definition needs the request's Solana root
 * certificate; without one nothing is trusted on either path, so the review
 * falls back to the raw amount and mint. (The positive runtime control and the
 * cross-tier refusal live in signed_metadata.cpp beside the signer fixture.) */
TEST(Solana, SchemaTokenTrustNeedsItsTiersRoot) {
  static SolanaSignTx msg;
  memset(&msg, 0, sizeof(msg));
  msg.token_info_count = 1;
  SolanaTokenInfo* ti = &msg.token_info[0];
  ti->has_mint = true;
  ti->mint.size = 32;
  memcpy(ti->mint.bytes, kSdiceMint, 32);
  ti->has_symbol = true;
  strcpy(ti->symbol, "SDICE");
  ti->has_decimals = true;
  ti->decimals = 6;
  ti->has_signature = true;
  ti->signature.size = 64;
  memset(ti->signature.bytes, 0x5A, 64);
  ti->has_signer_key_id = true;
  ti->signer_key_id = 0x80; /* METADATA_KEYID_DELEGATE */

  EXPECT_EQ(solana_findTokenInfo(&msg, kSdiceMint), ti);
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr);
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, false), nullptr);

  /* A certificate of the wrong length is no certificate. */
  msg.has_clearsign_certificate = true;
  msg.clearsign_certificate.size = 1;
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr);

  uint8_t other[32];
  memset(other, 0x42, sizeof(other));
  EXPECT_EQ(solana_schemaTrustedToken(&msg, other, true), nullptr);
  EXPECT_EQ(solana_schemaTrustedToken(nullptr, kSdiceMint, true), nullptr);
}

/* What the review draws for the real join, arg by arg, through the renderer
 * itself, with no token definition supplied. Each TOKEN_AMOUNT's mint is the
 * join's account 3, which is message key 8 (SDICE). Message key 3 is
 * 951nS8NJoi7ajueDo7iztaWQiapUZuHAx5xt3vVApJXa: reading the index against the
 * wrong list would name a different token. */
TEST(Solana, SchemaV2SoltoshiDiceJoinRendersEachArg) {
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  const std::vector<uint8_t> blob = solana_unhex(kSoltoshiJoinSchemaHex);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  const SolanaParsedInstruction* ix = &tx.instructions[idx];
  ASSERT_EQ(ix->acct_indices[3], 8);
  ASSERT_NE(memcmp(tx.accounts[3], kSdiceMint, 32), 0);

  const char* raw_sdice =
      "1000000000 base units of mint\n"
      "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump";
  const char* const want[] = {"86",
                              "980",
                              "1",
                              raw_sdice,
                              "BqtZ8PRQywD9Z5xXeB5112wtPG3xtj7TqF56hroicGjX",
                              "1 h",
                              raw_sdice,
                              raw_sdice};
  ASSERT_EQ(s.num_args, sizeof(want) / sizeof(want[0]));

  static SolanaSignTx msg; /* no token definitions, no certificate */
  memset(&msg, 0, sizeof(msg));
  for (bool certified : {true, false}) {
    SolanaSchemaTokenCache cache = {nullptr, nullptr};
    size_t off = s.disc_len;
    for (uint8_t a = 0; a < s.num_args; a++) {
      char value[96];
      ASSERT_TRUE(solana_schemaArgValue(&msg, certified, &tx, ix, &s.args[a],
                                        ix->data + off, &cache, value,
                                        sizeof(value)))
          << s.args[a].label;
      EXPECT_STREQ(value, want[a]) << s.args[a].label << " " << certified;
      off += solana_schemaArgWidth(s.args[a].type);
    }
    EXPECT_EQ(off, ix->data_len);
  }
}

/* A certified request for the real join as Vault sends it: the Worker's
 * certificate, the schema with its delegate signature, and the SDICE
 * definition addressed to the delegate (0x80, METADATA_KEYID_DELEGATE). */
static void fill_certified_soltoshi_join(SolanaSignTx* msg) {
  memset(msg, 0, sizeof(*msg));
  const std::vector<uint8_t> cert = solana_unhex(kCert501Hex);
  const std::vector<uint8_t> schema = solana_unhex(kSoltoshiJoinSchemaHex);
  const std::vector<uint8_t> schema_sig =
      solana_unhex(kSoltoshiJoinSchemaSigHex);
  const std::vector<uint8_t> token_sig = solana_unhex(kSdiceTokenDefSigHex);
  ASSERT_EQ(cert.size(), (size_t)CLEARSIGN_CERT_LEN);
  ASSERT_EQ(schema.size(), 154U);
  ASSERT_EQ(schema_sig.size(), 64U);
  ASSERT_EQ(token_sig.size(), 64U);

  msg->has_clearsign_certificate = true;
  msg->clearsign_certificate.size = cert.size();
  memcpy(msg->clearsign_certificate.bytes, cert.data(), cert.size());
  msg->has_schema_payload = true;
  msg->schema_payload.size = schema.size();
  memcpy(msg->schema_payload.bytes, schema.data(), schema.size());
  msg->has_schema_signature = true;
  msg->schema_signature.size = schema_sig.size();
  memcpy(msg->schema_signature.bytes, schema_sig.data(), schema_sig.size());
  msg->has_schema_signer_key_id = true;
  msg->schema_signer_key_id = 0x80;

  msg->token_info_count = 1;
  SolanaTokenInfo* ti = &msg->token_info[0];
  ti->has_mint = true;
  ti->mint.size = 32;
  memcpy(ti->mint.bytes, kSdiceMint, 32);
  ti->has_symbol = true;
  strcpy(ti->symbol, "SDICE");
  ti->has_decimals = true;
  ti->decimals = 6;
  ti->has_signature = true;
  ti->signature.size = token_sig.size();
  memcpy(ti->signature.bytes, token_sig.data(), token_sig.size());
  ti->has_signer_key_id = true;
  ti->signer_key_id = 0x80;
}

/* The Worker's schema signature verifies the way fsm_msgSolanaSignTx checks
 * it: clearsign_root_verify_delegate_attestation gets the raw schema_payload
 * and verifies sha256(payload) with the scope-501 certificate's delegate. A
 * flipped byte in the signature or the schema, or another scope, fails. */
TEST(Solana, CertifiedSoltoshiJoinSchemaSignatureVerifies) {
  AlphaTestRoot alpha;
  const std::vector<uint8_t> cert = solana_unhex(kCert501Hex);
  std::vector<uint8_t> schema = solana_unhex(kSoltoshiJoinSchemaHex);
  std::vector<uint8_t> sig = solana_unhex(kSoltoshiJoinSchemaSigHex);
  ASSERT_EQ(cert.size(), (size_t)CLEARSIGN_CERT_LEN);
  ASSERT_EQ(sig.size(), 64U);
  /* The certificate was signed by the alpha root, installed above as the
   * test root (7.16 compiles in the production root). */
  ASSERT_TRUE(clearsign_root_verify_cert(cert.data(), cert.size()));
  const auto verifies = [&](uint32_t scope) {
    return clearsign_root_verify_delegate_attestation(
        cert.data(), cert.size(), scope, schema.data(), schema.size(),
        sig.data(), sig.size());
  };
  EXPECT_TRUE(verifies(501));
  EXPECT_FALSE(verifies(1));

  for (size_t i = 0; i < sig.size(); i++) {
    sig[i] ^= 0x01;
    EXPECT_FALSE(verifies(501)) << "signature byte " << i;
    sig[i] ^= 0x01;
  }
  /* The join's discriminator byte: the same signature over a schema for
   * another instruction of the program. */
  const size_t disc_at = 9 + 32 + 1;
  ASSERT_EQ(schema[disc_at], 0x51);
  schema[disc_at] ^= 0x01;
  EXPECT_FALSE(verifies(501));
  schema[disc_at] ^= 0x01;
  EXPECT_TRUE(verifies(501));
}

/* The Worker's SDICE definition (KeepKeySolanaTokenDef/2, signer 0x80) is
 * trusted on the certified review, through the request's certificate. The
 * same entry is not trusted on the runtime tier, whose signers never include
 * the certificate's delegate. Nor is it trusted under another key id, without
 * the certificate, or after a one-byte change to its signature, symbol,
 * decimals or mint. */
TEST(Solana, CertifiedSdiceTokenDefinitionTrustedOnlyAsSigned) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  static SolanaSignTx msg;
  ASSERT_NO_FATAL_FAILURE(fill_certified_soltoshi_join(&msg));
  SolanaTokenInfo* ti = &msg.token_info[0];
  ASSERT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), ti);
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, false), nullptr);

  for (uint32_t key_id : {0U, 3U, 0x7FU, 0x81U}) {
    ti->signer_key_id = key_id;
    EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr)
        << "signer_key_id " << key_id;
  }
  ti->signer_key_id = 0x80;
  ti->has_signer_key_id = false;
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr);
  ti->has_signer_key_id = true;

  msg.has_clearsign_certificate = false;
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr);
  msg.has_clearsign_certificate = true;

  for (size_t i = 0; i < ti->signature.size; i++) {
    ti->signature.bytes[i] ^= 0x01;
    EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr)
        << "signature byte " << i;
    ti->signature.bytes[i] ^= 0x01;
  }
  /* Each flip leaves a well-formed ticker ("RDICE", "SEICE", ...), so the
   * signature is what refuses it. */
  for (size_t i = 0; i < strlen("SDICE"); i++) {
    ti->symbol[i] ^= 0x01;
    EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr)
        << ti->symbol;
    ti->symbol[i] ^= 0x01;
  }
  /* 7, 4 and 2 stay within the display cap of 9 decimals, so again the
   * signature refuses them, not the cap. */
  for (uint32_t flip : {0x01U, 0x02U, 0x04U}) {
    ti->decimals ^= flip;
    EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), nullptr)
        << "decimals " << ti->decimals;
    ti->decimals ^= flip;
  }
  /* Looked up by the altered mint, so the entry is found and the signature
   * refuses it. */
  for (size_t i = 0; i < SOL_PUBKEY_SIZE; i++) {
    ti->mint.bytes[i] ^= 0x01;
    EXPECT_EQ(solana_schemaTrustedToken(&msg, ti->mint.bytes, true), nullptr)
        << "mint byte " << i;
    ti->mint.bytes[i] ^= 0x01;
  }
  EXPECT_EQ(solana_schemaTrustedToken(&msg, kSdiceMint, true), ti);
}

/* The certified review of the real join with the Worker's envelope, arg by
 * arg, through the renderer. Each TOKEN_AMOUNT is scaled and named by the
 * SDICE definition and still shows the mint. The same request on the runtime
 * tier renders the raw base units. */
TEST(Solana, CertifiedSoltoshiJoinRendersSdiceAmounts) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  static SolanaSignTx msg;
  ASSERT_NO_FATAL_FAILURE(fill_certified_soltoshi_join(&msg));
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(msg.schema_payload.bytes,
                                      msg.schema_payload.size, &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  const SolanaParsedInstruction* ix = &tx.instructions[idx];

  const char* sdice =
      "1000 SDICE\n"
      "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump";
  const char* raw_sdice =
      "1000000000 base units of mint\n"
      "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump";
  const char* session = "BqtZ8PRQywD9Z5xXeB5112wtPG3xtj7TqF56hroicGjX";
  const struct {
    const char* label;
    const char* certified;
    const char* runtime;
  } want[] = {
      {"Round", "86", "86"},
      {"Revision", "980", "980"},
      {"Seat", "1", "1"},
      {"Buy-in", sdice, raw_sdice},
      {"Session key", session, session},
      {"Expires in", "1 h", "1 h"},
      {"Allowance", sdice, raw_sdice},
      {"Max wager", sdice, raw_sdice},
  };
  ASSERT_EQ(s.num_args, sizeof(want) / sizeof(want[0]));

  for (bool certified : {true, false}) {
    SolanaSchemaTokenCache cache = {nullptr, nullptr};
    size_t off = s.disc_len;
    for (uint8_t a = 0; a < s.num_args; a++) {
      EXPECT_STREQ(s.args[a].label, want[a].label);
      char value[96];
      ASSERT_TRUE(solana_schemaArgValue(&msg, certified, &tx, ix, &s.args[a],
                                        ix->data + off, &cache, value,
                                        sizeof(value)))
          << want[a].label;
      EXPECT_STREQ(value, certified ? want[a].certified : want[a].runtime)
          << want[a].label << " certified=" << certified;
      off += solana_schemaArgWidth(s.args[a].type);
    }
    EXPECT_EQ(off, ix->data_len);
  }
}

/* The types the join does not use, and what the renderer refuses: OPAQUE32,
 * which the caller pages as bytes, and a mint that is not an account of this
 * instruction or of this message. */
TEST(Solana, SchemaArgValueRemainingTypesAndRefusals) {
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  const SolanaParsedInstruction* ix = &tx.instructions[2];
  static SolanaSignTx msg;
  memset(&msg, 0, sizeof(msg));
  SolanaSchemaTokenCache cache = {nullptr, nullptr};
  char value[96];

  std::vector<uint8_t> data;
  put_le64(data, 996374000ULL);
  const SolanaSchemaArg lamports = {SOL_SCHEMA_ARG_LAMPORTS, "Amount", 0};
  ASSERT_TRUE(solana_schemaArgValue(&msg, true, &tx, ix, &lamports, data.data(),
                                    &cache, value, sizeof(value)));
  EXPECT_STREQ(value, "0.996374000 SOL");

  const SolanaSchemaArg opaque = {SOL_SCHEMA_ARG_OPAQUE32, "Order", 0};
  EXPECT_FALSE(solana_schemaArgValue(&msg, true, &tx, ix, &opaque, ix->data + 1,
                                     &cache, value, sizeof(value)));

  SolanaSchemaArg token = {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Buy-in", 8};
  ASSERT_TRUE(solana_schemaArgValue(&msg, true, &tx, ix, &token, data.data(),
                                    &cache, value, sizeof(value)));
  token.mint_account = 9; /* the join has nine accounts, 0..8 */
  EXPECT_FALSE(solana_schemaArgValue(&msg, true, &tx, ix, &token, data.data(),
                                     &cache, value, sizeof(value)));
  token.mint_account = 3; /* message key 8, beyond a shortened key list */
  SolanaParsedTx short_tx = tx;
  short_tx.num_accounts = 8;
  EXPECT_FALSE(
      solana_schemaArgValue(&msg, true, &short_tx, &short_tx.instructions[2],
                            &token, data.data(), &cache, value, sizeof(value)));
}

/* A certified schema of either version admits a SystemProgram Transfer beside
 * the instruction it describes: the certified review renders the transfer in
 * full. Already-certified version 1 schemas (Relay's) gain this too. The
 * runtime (AdvancedMode) path still refuses it. */
TEST(Solana, SchemaV1CertifiedAdmitsStaticTransferCompanion) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);
  const uint8_t system_program[32] = {0};
  uint8_t raw[512];
  const size_t pos = build_schema_plus_companion_tx(
      raw, program, d, sizeof(d), system_program, 2, kSystemTransfer12,
      sizeof(kSystemTransfer12));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.num_static_accounts, tx.num_accounts);

  uint8_t blob[256];
  const size_t len = build_relay_schema(blob, program, 2);
  ASSERT_EQ(blob[8], 1); /* version 1 */
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 0);
  idx = 0xFF;
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
  EXPECT_EQ(idx, 0xFF);
}

/* Parity with the Vault/Worker (isCertifiedCompanion): a certified Transfer
 * companion names exactly two accounts. The same Transfer with a third static
 * account still parses as a SystemProgram Transfer, and the certified path
 * refuses it; with two it is admitted. */
TEST(Solana, SchemaCertifiedTransferCompanionNeedsExactlyTwoAccounts) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t d[48];
  build_relay_data(d, 526490980ULL);
  const uint8_t system_program[32] = {0};
  uint8_t blob[256];
  const size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));

  for (uint8_t accts : {(uint8_t)3, (uint8_t)2}) {
    uint8_t raw[512];
    const size_t pos = build_schema_plus_companion_tx(
        raw, program, d, sizeof(d), system_program, accts, kSystemTransfer12,
        sizeof(kSystemTransfer12));
    SolanaParsedTx tx;
    ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
    ASSERT_EQ(tx.instructions[1].type, SOL_INSTR_SYSTEM_TRANSFER);
    ASSERT_EQ(tx.instructions[1].num_acct_indices, accts);
    ASSERT_EQ(tx.num_static_accounts, tx.num_accounts);

    uint8_t idx = 0xFF;
    EXPECT_EQ(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx),
              accts == 2)
        << (unsigned)accts;
    EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx)) << (unsigned)accts;
  }
}

/* v0 message: static keys [signer, schema program, System program, 0x33..];
 * one lookup table resolving one key. ix0 is the Relay-shaped call, ix1 a
 * System Transfer from the signer to message key `to_index`. */
static size_t build_lut_transfer_tx(uint8_t* raw, const uint8_t* program,
                                    uint8_t to_index) {
  uint8_t data[48];
  build_relay_data(data, 526490980ULL);
  size_t pos = 0;
  raw[pos++] = 0x80; /* v0 */
  raw[pos++] = 1;    /* required signatures */
  raw[pos++] = 0;
  raw[pos++] = 2;
  raw[pos++] = 4; /* four static keys */
  memset(raw + pos, 0x11, 32);
  pos += 32;
  memcpy(raw + pos, program, 32);
  pos += 32;
  memcpy(raw + pos, SOL_SYSTEM_PROGRAM, 32);
  pos += 32;
  memset(raw + pos, 0x33, 32);
  pos += 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 2; /* two instructions */
  raw[pos++] = 1; /* ix0: schema program */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 3;
  raw[pos++] = sizeof(data);
  memcpy(raw + pos, data, sizeof(data));
  pos += sizeof(data);
  raw[pos++] = 2; /* ix1: System program */
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = to_index;
  raw[pos++] = sizeof(kSystemTransfer12);
  memcpy(raw + pos, kSystemTransfer12, sizeof(kSystemTransfer12));
  pos += sizeof(kSystemTransfer12);
  raw[pos++] = 1; /* one lookup table */
  memset(raw + pos, 0x55, 32);
  pos += 32;
  raw[pos++] = 1; /* one writable index */
  raw[pos++] = 0;
  raw[pos++] = 0; /* no readonly indices */
  return pos;
}

/* A certified lookup-table proof resolves key 4, and the parser then treats
 * a Transfer to it as fully decoded. Its destination would be a key the
 * service attested, not one the user signs, so the certified schema refuses
 * that companion. The same message paying static key 3 is the control. */
TEST(Solana, SchemaCertifiedRefusesTransferToLookupTableKey) {
  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  memset(resolved[0], 0x77, sizeof(resolved[0]));
  uint8_t blob[256];
  const size_t len = build_relay_schema(blob, program, 2);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob, len, &s));

  for (uint8_t to_index : {(uint8_t)4, (uint8_t)3}) {
    uint8_t raw[512];
    const size_t pos = build_lut_transfer_tx(raw, program, to_index);
    SolanaParsedTx tx;
    ASSERT_EQ(solana_inspectTxWithTrustedLut(raw, pos, resolved, 1, &tx),
              SOL_TX_REVIEW_OPAQUE);
    ASSERT_TRUE(tx.has_address_lookups);
    ASSERT_TRUE(solana_certifiedLutShapeMatches(&tx, 1));
    ASSERT_EQ(tx.num_static_accounts, 4);
    ASSERT_EQ(tx.num_accounts, 5);
    const SolanaParsedInstruction* transfer = &tx.instructions[1];
    ASSERT_EQ(transfer->type, SOL_INSTR_SYSTEM_TRANSFER);
    ASSERT_FALSE(transfer->external);
    EXPECT_EQ(
        memcmp(transfer->to, to_index == 4 ? resolved[0] : tx.accounts[3], 32),
        0);

    uint8_t idx = 0xFF;
    EXPECT_EQ(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx),
              to_index == 3)
        << (unsigned)to_index;
    EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx)) << (unsigned)to_index;
  }
}

/* ---- Real mainnet PumpSwap trades (wallet history, 2026-10-01 corpus) ---- */
/* PumpSwap sell, 6 instructions: compute x2, fee transfer, create WSOL account,
 * sell, close WSOL account. Source: vault dev api_log 919632 (2026-10-01) */
static const char kPumpSellMessageHex[] =
    "800100111bec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2edc16430"
    "0fbc2b57065ef1dd665430be606ba6596c0295301badef8b5afc41014150f412745302eb"
    "9c05fef2f27c336ea5941d578a7c5542d9606be75c2e8f4b01ee7202759668dd5fabab39"
    "2154d1490485b2a92fec5ff91a4f3a686c6f60fb1b4f37a11ffc4da258d76a62aa6a0c64"
    "1d34cefc33c97f0b9424c1678e26ee25b4c49b7bda7b23ea1791a0796c88715deed40e91"
    "27bf56fdcc28de0829063f2e38c3bd1c7f51941d67069bf895e41b0a193e12e269facebf"
    "80ed8888c2d862d95b7c2dda5901c821f3a8f08fef88dc31424a7680ae8c9681704cf1e5"
    "f5c88e2799b7f98221632aa757efcc80c7ff6df799f09cf2a1bd496339047449f36ee0ee"
    "516bb838d30c7d1d9d82d81a12034077d425bfe2c00394d530d828450bb47819aca30023"
    "910306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a400000000af1c3"
    "432188ca3a635135a13a18951acebd29e6ac2dae67ffdb06d7408ea2cf00000000000000"
    "000000000000000000000000000000000000000000000000008c97258f4e2489f1bb3d10"
    "29148e0d830b5a1399daff1084048e7bd8dbe9f859069b8857feab8184fb687f634618c0"
    "35dac439dc1aeb3b5598a0f0000000000106ddf6e1d765a193d9cbe146ceeb79ac1cb485"
    "ed5f5b37913a8cf5857eff00a90c14defc825ec67694250818bb654065f4298d3156d571"
    "b4d4f8090c18e9a863890ba644fe1f55aa19f11cd2d2ec14d3233b6e0a4beaeef72b6985"
    "8e21e170d638278241da03c70dd0fc885f7ad2123bad32b33a5402340739af8ae5d84cac"
    "efd7aa8fb060d8291b4c4d475daff762c96bdc0daceb36c012ead12ed3a948416106ddf6"
    "e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928d8a18bfce54a709528839f"
    "61c0b9b86079891c139216e47a71b62fb73bec72169458745ecb1f7d18c5d1b3784e72ec"
    "cf5b737f96767ad7fec197df8407b9661a762ac3e741246ecc7d78fe81e41773a4696541"
    "9937923a07644797df6f3eb514426010cb0c35ffa9055a8e568da8f7bc075615274cf1c9"
    "2ca41f40009c516aa414c27c700f61d91ecc71463e7eea4325d604219918fa3804069466"
    "5e7e04089c56ac8f178770157eebeb678a655db99b37f6b1326c7657db90cfb8a87abef8"
    "c7b6f2c869e43b31ad24c0c701bd4f237d8d7d5c03f6ad14be4ac948ce9d1b8ed1b5c9e6"
    "12060a010b0502400d03000a000903404b4c00000000000c0200010c0200000040420f00"
    "000000000d060002000e0c0f01011018030011120e040205061307140f0c0d1510081617"
    "18191a091833e685a4017f83ad3da6e7ab0907000031c934fb010000000f030200000109"
    "00";
/* PumpSwap buy, 8 instructions, mainnet tx
 * tyit2ie4K1xU3Kp3xvCEShfiAbiNkijaJDdU8uvKEnYXnPsDz9vd3QuWuekiZ1f43QabWqepUCgAQgcrV2LTFCv
 */
static const char kPumpBuy8MessageHex[] =
    "800100121dec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2edc16430"
    "0f78521cb179cebb8589b556a2d5ec94d2498682fdf9bb2af5ad64e491cc4153da5302eb"
    "9c05fef2f27c336ea5941d578a7c5542d9606be75c2e8f4b01ee7202759668dd5fabab39"
    "2154d1490485b2a92fec5ff91a4f3a686c6f60fb1b4f37a11ffc4da258d76a62aa6a0c64"
    "1d34cefc33c97f0b9424c1678e26ee25b4c49b7bda7b23ea1791a0796c88715deed40e91"
    "27bf56fdcc28de0829063f2e38c3bd1c7f51941d67069bf895e41b0a193e12e269facebf"
    "80ed8888c2d862d95b7c2dda59d4117b96463aea6b0dbc831a1e079d81da72bdaa8cb2e6"
    "c87ec2524a88ad5a55632aa757efcc80c7ff6df799f09cf2a1bd496339047449f36ee0ee"
    "516bb838d3bd4a092da8f105904cba6e0a53b7f9eea6721a6e3f8f0740af043136a9e27e"
    "4bf89839a1cb7de9595dcd77d1c285d56a76c8f52b7de42e4f1f78da821f6c4adb030646"
    "6fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a400000000af1c3432188ca"
    "3a635135a13a18951acebd29e6ac2dae67ffdb06d7408ea2cf0000000000000000000000"
    "0000000000000000000000000000000000000000008c97258f4e2489f1bb3d1029148e0d"
    "830b5a1399daff1084048e7bd8dbe9f859069b8857feab8184fb687f634618c035dac439"
    "dc1aeb3b5598a0f0000000000106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37"
    "913a8cf5857eff00a90c14defc825ec67694250818bb654065f4298d3156d571b4d4f809"
    "0c18e9a863890ba644fe1f55aa19f11cd2d2ec14d3233b6e0a4beaeef72b69858e21e170"
    "d638278241da03c70dd0fc885f7ad2123bad32b33a5402340739af8ae5d84cacef8d181a"
    "0c849fa937a6f34aded3081ef95700aacb0c9bb3d909a4b9147527a4eb06ddf6e1ee758f"
    "de18425dbce46ccddab61afc4d83b90d27febdf928d8a18bfce54a709528839f61c0b9b8"
    "6079891c139216e47a71b62fb73bec72169458745ecb1f7d18c5d1b3784e72eccf5b737f"
    "96767ad7fec197df8407b9661a762ac3e7a3d7bb127e58adc12ca68f83437ec2e1c3f982"
    "0de93e58f9178a2918ddaaf7b441246ecc7d78fe81e41773a46965419937923a07644797"
    "df6f3eb514426010cb0c35ffa9055a8e568da8f7bc075615274cf1c92ca41f40009c516a"
    "a414c27c700f61d91ecc71463e7eea4325d604219918fa38040694665e7e04089c56ac8f"
    "17439e6510c03d65fad931e89d04be0bb70d51971f51c415fb344c07db419f212280a859"
    "6fdc6c089980ecc846bcf37c3b70a2abb6626726ea264ecff4bfc15031080b010c050240"
    "0d03000b000903404b4c00000000000d0200010c0200000040420f00000000000e060002"
    "000f0d1001010d0200020c020000000a501929000000001001020111111a030012130f04"
    "020506140715100d0e161108171809191a1b1c0a1966063d1201daebeab7442f09e20100"
    "000a50192900000000011003020000010900";
/* PumpSwap buy, 9 instructions, mainnet tx
 * 2TVzaEUKCa1HQoPeZLPbYAtwHfeMrP3F7DYsiDvv9FdMTAN9dXe2WcSkgTWuDHgBqHUwrsXUEvdDfQEs2UXjPvxM
 */
static const char kPumpBuy9MessageHex[] =
    "800100121dec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2edc16430"
    "0fbf971b59108b5b85a04fb093f1e21b4e3fd4c4c8f487dd09b95752769f0dd8c35302eb"
    "9c05fef2f27c336ea5941d578a7c5542d9606be75c2e8f4b01ee720275fc4da258d76a62"
    "aa6a0c641d34cefc33c97f0b9424c1678e26ee25b4c49b7bda9668dd5fabab392154d149"
    "0485b2a92fec5ff91a4f3a686c6f60fb1b4f37a11f7b23ea1791a0796c88715deed40e91"
    "27bf56fdcc28de0829063f2e38c3bd1c7f51941d67069bf895e41b0a193e12e269facebf"
    "80ed8888c2d862d95b7c2dda5977d915955f8880731ceb4a75a0cc96c174fa4095c4e1d9"
    "967acfc42845ae67ae632aa757efcc80c7ff6df799f09cf2a1bd496339047449f36ee0ee"
    "516bb838d3bd4a092da8f105904cba6e0a53b7f9eea6721a6e3f8f0740af043136a9e27e"
    "4b90f794bd351e64fca793a0ad419e94cb252a27b36c1863dc637b3bd3a14664ff030646"
    "6fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a400000000af1c3432188ca"
    "3a635135a13a18951acebd29e6ac2dae67ffdb06d7408ea2cf0000000000000000000000"
    "0000000000000000000000000000000000000000008c97258f4e2489f1bb3d1029148e0d"
    "830b5a1399daff1084048e7bd8dbe9f859069b8857feab8184fb687f634618c035dac439"
    "dc1aeb3b5598a0f0000000000106ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37"
    "913a8cf5857eff00a938278241da03c70dd0fc885f7ad2123bad32b33a5402340739af8a"
    "e5d84cacef06ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928d8a18b"
    "fc0c14defc825ec67694250818bb654065f4298d3156d571b4d4f8090c18e9a863890ba6"
    "44fe1f55aa19f11cd2d2ec14d3233b6e0a4beaeef72b69858e21e170d64ac2f8d0dd5cbc"
    "97e3289c197cb5062a54f3d956b9ce6e5115f96567aa5cb3e6e54a709528839f61c0b9b8"
    "6079891c139216e47a71b62fb73bec72169458745ecb1f7d18c5d1b3784e72eccf5b737f"
    "96767ad7fec197df8407b9661a762ac3e7a3d7bb127e58adc12ca68f83437ec2e1c3f982"
    "0de93e58f9178a2918ddaaf7b441246ecc7d78fe81e41773a46965419937923a07644797"
    "df6f3eb514426010cb0c35ffa9055a8e568da8f7bc075615274cf1c92ca41f40009c516a"
    "a414c27c700f61d91ecc71463e7eea4325d604219918fa38040694665e7e04089c56ac8f"
    "17e6a7e22068bb88640aa57f909308c61fef711a0163f5a755c070bc860d1f63674d576c"
    "b8b60d7a171cd404dcbf86eed11586dfdbd602dc0feba2dbec334451b6090b010c050240"
    "0d03000b000903404b4c00000000000d0200010c0200000040420f00000000000e060002"
    "000f0d1001010d0200020c02000000ea71bb1f0000000010010201110e06000300110d12"
    "0101131a040014110f03020506150712100d0e161308171809191a1b1c0a1966063d1201"
    "daebeaefc1aea8b9020000ea71bb1f00000000011003020000010900";
/* ClearSign server catalog entry pumpAmmBuy, serialized */
static const char kPumpAmmBuySchemaHex[] =
    "4b4b534f4c534331010c14defc825ec67694250818bb654065f4298d3156d571b4d4f809"
    "0c18e9a8630866063d1201daebea0850756d7020414d4d0342757903010e426173652075"
    "6e697473206f7574010f4d61782071756f746520756e697473020c547261636b20766f6c"
    "756d6504030e42757920746f6b656e206d696e74040e50617920746f6b656e206d696e74"
    "050f52656365697665206163636f756e74060b506179206163636f756e74";
/* pumpAmmSell (Anchor global:sell, u64 base in, u64 min quote out), serialized
 */
static const char kPumpAmmSellSchemaHex[] =
    "4b4b534f4c534331010c14defc825ec67694250818bb654065f4298d3156d571b4d4f809"
    "0c18e9a8630833e685a4017f83ad0850756d7020414d4d0453656c6c02010d4261736520"
    "756e69747320696e010f4d696e2071756f746520756e69747304030f53656c6c20746f6b"
    "656e206d696e74040e47657420746f6b656e206d696e74050c53656c6c206163636f756e"
    "74060f52656365697665206163636f756e74";

static bool pump_certified(const std::vector<uint8_t>& raw,
                           const char* schema_hex, uint8_t* idx) {
  SolanaParsedTx tx;
  if (solana_inspectTx(raw.data(), raw.size(), &tx) == SOL_TX_REVIEW_MALFORMED)
    return false;
  const std::vector<uint8_t> blob = solana_unhex(schema_hex);
  SolanaInstrSchema s;
  if (!solana_parseInstrSchema(blob.data(), blob.size(), &s)) return false;
  return solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], idx);
}

/* Point account slot `slot` of instruction `ix` at the pool (instruction
 * `pool_ix`'s first account), which is not a signer. */
static void pump_redirect(std::vector<uint8_t>* raw, uint8_t ix, uint8_t slot,
                          uint8_t pool_ix) {
  SolanaParsedTx tx;
  ASSERT_NE(solana_inspectTx(raw->data(), raw->size(), &tx),
            SOL_TX_REVIEW_MALFORMED);
  const uint8_t pool = tx.instructions[pool_ix].acct_indices[0];
  const size_t off = tx.instructions[ix].acct_indices + slot - raw->data();
  (*raw)[off] = pool;
}

TEST(Solana, CertifiedRealPumpSellAdmitsSignerWrapAndUnwrap) {
  std::vector<uint8_t> raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.num_instructions, 6);
  EXPECT_EQ(tx.instructions[3].type, SOL_INSTR_ATA_CREATE);
  EXPECT_EQ(tx.instructions[4].type, SOL_INSTR_UNKNOWN);
  EXPECT_EQ(tx.instructions[5].type, SOL_INSTR_TOKEN_CLOSE_ACCOUNT);
  uint8_t idx = 0xFF;
  ASSERT_TRUE(pump_certified(raw, kPumpAmmSellSchemaHex, &idx));
  EXPECT_EQ(idx, 4);
  /* Runtime (uncertified) schemas still refuse any non-inert companion. */
  const std::vector<uint8_t> blob = solana_unhex(kPumpAmmSellSchemaHex);
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
  /* The buy schema does not describe a sell. */
  EXPECT_FALSE(pump_certified(raw, kPumpAmmBuySchemaHex, &idx));

  /* Closing the account to anyone but the signer is refused. */
  std::vector<uint8_t> stolen = raw;
  pump_redirect(&stolen, 5, 1, 4);
  EXPECT_FALSE(pump_certified(stolen, kPumpAmmSellSchemaHex, &idx));
  /* So is creating an account the signer funds for another owner. */
  std::vector<uint8_t> gifted = raw;
  pump_redirect(&gifted, 3, 2, 4);
  EXPECT_FALSE(pump_certified(gifted, kPumpAmmSellSchemaHex, &idx));
}

/* A host that adds its own key as a second signer is not the user. Closing
 * the wSOL account to that key hands it the whole wrapped balance (the screen
 * would say "rent"), and the device must not create an account it owns. A
 * co-signer funding the user's own account is still admitted. */
TEST(Solana, CertifiedPumpSellRefusesCoSignerCloseAndCreate) {
  std::vector<uint8_t> raw = solana_unhex(kPumpSellMessageHex);
  ASSERT_EQ(raw[1], 1);
  raw[1] = 2; /* message key 1 signs too: the host's co-signer */
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_TRUE(solana_signerInTx(tx.accounts[1], &tx));
  ASSERT_EQ(tx.instructions[3].type, SOL_INSTR_ATA_CREATE);
  ASSERT_EQ(tx.instructions[5].type, SOL_INSTR_TOKEN_CLOSE_ACCOUNT);
  ASSERT_NE(tx.instructions[5].acct_indices[0], 1);
  uint8_t idx = 0xFF;
  ASSERT_TRUE(pump_certified(raw, kPumpAmmSellSchemaHex, &idx));
  auto to_cosigner = [&](uint8_t ix, uint8_t slot) {
    std::vector<uint8_t> r = raw;
    r[tx.instructions[ix].acct_indices + slot - raw.data()] = 1;
    return r;
  };
  EXPECT_FALSE(pump_certified(to_cosigner(5, 1), kPumpAmmSellSchemaHex, &idx));
  EXPECT_FALSE(pump_certified(to_cosigner(3, 2), kPumpAmmSellSchemaHex, &idx));
  EXPECT_TRUE(pump_certified(to_cosigner(3, 0), kPumpAmmSellSchemaHex, &idx));
}

TEST(Solana, CertifiedRealPumpBuysAdmitWrapAndUnwrap) {
  uint8_t idx = 0xFF;
  std::vector<uint8_t> buy8 = solana_unhex(kPumpBuy8MessageHex);
  ASSERT_TRUE(pump_certified(buy8, kPumpAmmBuySchemaHex, &idx));
  EXPECT_EQ(idx, 6);

  /* Nine instructions: over the old cap of 8, which parsed none of them. */
  std::vector<uint8_t> buy9 = solana_unhex(kPumpBuy9MessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(buy9.data(), buy9.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.num_instructions, 9);
  idx = 0xFF;
  ASSERT_TRUE(pump_certified(buy9, kPumpAmmBuySchemaHex, &idx));
  EXPECT_EQ(idx, 7);
  EXPECT_FALSE(pump_certified(buy9, kPumpAmmSellSchemaHex, &idx));
}

/* ---- Human-readable intent review (SRS-7.16 §3.7) ---- */

namespace {
const uint8_t kPumpAmmProgram[32] = {
    0x0c, 0x14, 0xde, 0xfc, 0x82, 0x5e, 0xc6, 0x76, 0x94, 0x25, 0x08,
    0x18, 0xbb, 0x65, 0x40, 0x65, 0xf4, 0x29, 0x8d, 0x31, 0x56, 0xd5,
    0x71, 0xb4, 0xd4, 0xf8, 0x09, 0x0c, 0x18, 0xe9, 0xa8, 0x63};

struct V3Arg {
  uint8_t type;
  const char* label;
  int param;  // Mint index or fixed width, -1 if neither applies
  uint8_t role;
};

std::vector<uint8_t> v3_schema(
    const uint8_t program[32], const std::vector<uint8_t>& disc,
    const char* program_name, const char* instr, const std::vector<V3Arg>& args,
    const char* intent,
    const std::vector<std::pair<uint8_t, const char*>>& accounts = {}) {
  std::vector<uint8_t> p = {'K', 'K', 'S', 'O', 'L', 'S', 'C', '1', 3};
  p.insert(p.end(), program, program + 32);
  p.push_back((uint8_t)disc.size());
  p.insert(p.end(), disc.begin(), disc.end());
  auto text = [&](const char* t) {
    p.push_back((uint8_t)strlen(t));
    p.insert(p.end(), t, t + strlen(t));
  };
  text(program_name);
  text(instr);
  p.push_back((uint8_t)args.size());
  for (const V3Arg& a : args) {
    p.push_back(a.type);
    text(a.label);
    if (a.param >= 0) p.push_back((uint8_t)a.param);
    p.push_back(a.role);
  }
  p.push_back((uint8_t)accounts.size());
  for (const auto& a : accounts) {
    p.push_back(a.first);
    text(a.second);
  }
  if (intent) {
    text(intent);
  } else {
    p.push_back(0);
  }
  return p;
}

std::vector<uint8_t> pump_sell_v3(const char* intent) {
  return v3_schema(
      kPumpAmmProgram, {0x33, 0xe6, 0x85, 0xa4, 0x01, 0x7f, 0x83, 0xad},
      "Pump.fun", "Sell tokens",
      {{SOL_SCHEMA_ARG_TOKEN_AMOUNT, "You sell", 3, METADATA_ROLE_SPEND_EXACT},
       {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Receive at least", 4,
        METADATA_ROLE_RECEIVE_MIN}},
      intent);
}

struct Screen {
  std::string title, body;
};

bool collect(void* ctx, const char* title, const char* body,
             const uint8_t* bytes, uint16_t bytes_len) {
  auto* out = static_cast<std::vector<Screen>*>(ctx);
  out->push_back({title, bytes ? std::string((const char*)bytes, bytes_len)
                               : std::string(body)});
  return true;
}
}  // namespace

namespace {
std::vector<uint8_t> mixed_v4_schema(int width = 3, bool misplaced = false) {
  std::vector<V3Arg> args = {
      {SOL_SCHEMA_ARG_U16, "Index", -1, 0},
      {SOL_SCHEMA_ARG_I8, "Delta", -1, 0},
      {SOL_SCHEMA_ARG_STRING, "Name", -1, 0},
      {SOL_SCHEMA_ARG_OPAQUE_FIXED, "Tag", width, 0},
      {SOL_SCHEMA_ARG_OPAQUE_TAIL, "Params", -1, 0},
  };
  if (misplaced) std::swap(args[3], args[4]);
  auto blob = v3_schema(kPumpAmmProgram, {0x42}, "Example", "Change", args,
                        "Review settings");
  blob[8] = 4;
  return blob;
}

const uint8_t mixed_v4_data[] = {0x42, 0x34, 0x12, 0x80, 2,    0,   0,   0,
                                 'O',  'K',  0,    0x81, 0xff, 'a', 'b', 'c'};
}  // namespace

TEST(Solana, SchemaV4MixedOffsetsAndCertifiedDisclosures) {
  const auto blob = mixed_v4_schema();
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
  ASSERT_EQ(4u, schema.version);
  ASSERT_EQ(5u, schema.num_args);
  uint16_t offsets[SOL_SCHEMA_MAX_ARGS];
  ASSERT_TRUE(solana_schemaArgOffsets(&schema, mixed_v4_data,
                                      sizeof(mixed_v4_data), offsets));
  EXPECT_EQ(std::vector<uint16_t>({1, 3, 4, 10, 13}),
            std::vector<uint16_t>(offsets, offsets + 5));

  // A Borsh string that would lose whitespace must be paged verbatim.
  for (bool space : {false, true}) {
    uint8_t raw[256];
    size_t len = build_single_instr_tx(raw, kPumpAmmProgram, 1, mixed_v4_data,
                                       sizeof(mixed_v4_data));
    if (space) raw[len - sizeof(mixed_v4_data) + 9] = ' ';
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
    uint8_t idx = 0xff;
    ASSERT_TRUE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    std::vector<Screen> pages;
    ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                         tx.accounts[0], "Sample", "12345678",
                                         true, collect, &pages));
    const auto hash = solana_unhex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const std::vector<Screen> expected = {
        {"Example", "Review settings"},
        {"Limits", "Network fee up to 0.000005000 SOL"},
        {"Index", "4660"},
        {"Delta", "-128"},
        {"Name", space ? "O " : "\"OK\""},
        {"Tag", std::string("\x00\x81\xff", 3)},
        {"Params", "3 bytes, not decoded"},
        {"SHA-256", std::string(hash.begin(), hash.end())},
        {"KeepKey ClearSign",
         "Described by Sample 12345678\ncertified by KeepKey"},
    };
    ASSERT_EQ(expected.size(), pages.size());
    for (size_t i = 0; i < pages.size(); ++i) {
      EXPECT_EQ(expected[i].title, pages[i].title) << i;
      EXPECT_EQ(expected[i].body, pages[i].body) << i;
    }
    // Truncating any non-tail byte must also disable certified review.
    for (unsigned end = 0; end < offsets[4]; ++end) {
      tx.instructions[0].data_len = end;
      EXPECT_FALSE(
          solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    }
  }
}

TEST(Solana, SchemaV4LengthAndTailBoundaries) {
  SolanaInstrSchema schema;
  auto parse = [&](const std::vector<uint8_t>& blob) {
    return solana_parseInstrSchema(blob.data(), blob.size(), &schema);
  };
  EXPECT_FALSE(parse(mixed_v4_schema(3, true)));
  EXPECT_FALSE(parse(mixed_v4_schema(0)));
  EXPECT_FALSE(parse(mixed_v4_schema(SOL_SCHEMA_OPAQUE_FIXED_MAX + 1)));
  EXPECT_TRUE(parse(mixed_v4_schema(SOL_SCHEMA_OPAQUE_FIXED_MAX)));
  auto blob = mixed_v4_schema();
  blob[8] = 3;
  EXPECT_FALSE(parse(blob));
  blob[8] = 4;
  for (size_t i = 0; i < blob.size(); ++i)
    EXPECT_FALSE(solana_parseInstrSchema(blob.data(), i, &schema)) << i;
  ASSERT_TRUE(parse(blob));
  uint16_t offsets[SOL_SCHEMA_MAX_ARGS];
  // Only the tail can be empty or partially present.
  for (size_t n = 0; n <= sizeof(mixed_v4_data); ++n)
    EXPECT_EQ(n >= 13,
              solana_schemaArgOffsets(&schema, mixed_v4_data, n, offsets))
        << n;
  EXPECT_EQ(-1, solana_schemaArgLen(&schema.args[4], mixed_v4_data, 1, false));
  std::vector<uint8_t> text(4 + SOL_SCHEMA_STRING_MAX + 1, 'x');
  text[0] = SOL_SCHEMA_STRING_MAX;
  text[1] = text[2] = text[3] = 0;
  auto size = [&](size_t n) {
    return solana_schemaArgLen(&schema.args[2], text.data(), n, false);
  };
  EXPECT_EQ(4 + SOL_SCHEMA_STRING_MAX, size(text.size() - 1));
  EXPECT_EQ(-1, size(text.size() - 2));
  text[0]++;
  EXPECT_EQ(-1, size(text.size()));
  text[0] = 1;
  text[4] = 0x1f;
  EXPECT_EQ(-1, size(text.size()));
  text[4] = 'x';
  text[3] = 1;
  EXPECT_EQ(-1, size(text.size()));
}
TEST(Solana, IntentReviewOfRealPumpSellMatchesTheSpec) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  const std::vector<uint8_t> raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  EXPECT_EQ(s.version, 3);
  EXPECT_STREQ(s.intent, "Sell {0} for at least {1}");
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  ASSERT_EQ(idx, 4);

  static SolanaSignTx msg;  // certificate + signed SDICE identity
  ASSERT_NO_FATAL_FAILURE(fill_certified_soltoshi_join(&msg));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg, &tx, &s, idx, tx.accounts[0],
                                       "KeepKey Vault", "a9531b9d", true,
                                       collect, &got));
  const Screen want[] = {
      {"Pump.fun", "Sell 7738120.185405 SDICE for at least 8.509507889 SOL"},
      {"Limits",
       "You spend\n7738120.185405 SDICE\n"
       "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump"},
      {"Limits", "You receive at least\n8.509507889 SOL"},
      {"Limits",
       "Also sends 0.001000000 SOL to\n"
       "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh"},
      {"Limits", "Network fee up to 0.001005000 SOL"},
      {"Side effects", "Opens your wSOL account if needed, then closes it: all its SOL returns to you"},
      {"KeepKey ClearSign",
       "Described by KeepKey Vault a9531b9d\n"
       "certified by KeepKey"},
  };
  ASSERT_EQ(got.size(), sizeof(want) / sizeof(want[0]));
  for (size_t i = 0; i < got.size(); i++) {
    EXPECT_EQ(got[i].title, want[i].title) << i;
    EXPECT_EQ(got[i].body, want[i].body) << i;
  }

  // Without the certified SDICE identity the amount stays raw with its mint.
  static SolanaSignTx bare;
  memset(&bare, 0, sizeof(bare));
  got.clear();
  ASSERT_TRUE(solana_buildIntentReview(&bare, &tx, &s, idx, tx.accounts[0],
                                       "KeepKey Vault", "a9531b9d", true,
                                       collect, &got));
  EXPECT_EQ(got[0].body,
            "Sell 7738120185405 base units for at least 8.509507889 SOL");
  EXPECT_EQ(got[1].body,
            "You spend\n7738120185405 base units\nof mint "
            "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");

  // Reviewed as another key (a co-signer's view): the device must not call
  // the wSOL account "yours" or say rent comes "back to you".
  static const uint8_t other[32] = {7};
  got.clear();
  ASSERT_TRUE(solana_buildIntentReview(&msg, &tx, &s, idx, other,
                                       "KeepKey Vault", "a9531b9d", true,
                                       collect, &got));
  for (const Screen& sc : got) {
    EXPECT_EQ(sc.body.find("back to you"), std::string::npos) << sc.body;
    EXPECT_EQ(sc.body.find("your "), std::string::npos) << sc.body;
  }
  // ...and the fee is shown with the full address of the account paying it.
  char payer[64];
  size_t payer_len = sizeof(payer);
  ASSERT_TRUE(b58enc(payer, &payer_len, tx.accounts[0], 32));
  EXPECT_NE(std::find_if(got.begin(), got.end(),
                         [&](const Screen& sc) {
                           return sc.body ==
                                  std::string(
                                      "Network fee up to 0.001005000 "
                                      "SOL\npaid by\n") +
                                      payer;
                         }),
            got.end());

  // Literal digits would be server-written values: refused.
  SolanaInstrSchema digits = s;
  strlcpy(digits.intent, "Sell {0} for at least {1}, about 100 SOL",
          sizeof(digits.intent));
  EXPECT_FALSE(solana_intentTemplateValid(&digits));

  // A template whose widest expansion overflows the summary (280) is refused at
  // parse, never truncated on screen (9 amounts x 34 > 280).
  SolanaInstrSchema wide = s;
  strlcpy(wide.intent, "{0}{1}{0}{1}{0}{1}{0}{1}{0}", sizeof(wide.intent));
  EXPECT_FALSE(solana_intentTemplateValid(&wide));
  strlcpy(wide.intent, "{0}{1}{0}{1}{0}{1}{0}{1}", sizeof(wide.intent));  // 272
  EXPECT_TRUE(solana_intentTemplateValid(&wide));

  // Runtime tier: a NOT-verified heading plus limits; the raw review follows.
  got.clear();
  ASSERT_TRUE(solana_buildIntentReview(&msg, &tx, &s, idx, tx.accounts[0],
                                       "Acme", "0011aabb", false, collect,
                                       &got));
  ASSERT_GE(got.size(), 2u);
  EXPECT_EQ(got[0].title, "Unverified");
  EXPECT_EQ(got[0].body,
            "Acme (NOT verified by KeepKey) says:\n"
            "Sell 7738120185405 base units for at least "
            "8.509507889 SOL");
  for (const Screen& sc : got) EXPECT_NE(sc.title, "KeepKey ClearSign");
}

TEST(Solana, IntentTemplateRejectsBadRolesCoverageAndPlaceholders) {
  SolanaInstrSchema s;
  auto parses = [&](const std::vector<uint8_t>& b) {
    return solana_parseInstrSchema(b.data(), b.size(), &s);
  };
  EXPECT_TRUE(parses(pump_sell_v3("Sell {0} for at least {1}")));
  EXPECT_TRUE(parses(pump_sell_v3(nullptr)));  // no template: generated summary
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0}")));               // {1} uncovered
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0} for {2}")));       // out of range
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0} for {1} }")));     // stray brace
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0} for {1x}")));      // malformed
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0} for {a0} {1}")));  // no accounts
  EXPECT_FALSE(parses(pump_sell_v3("Sell {0} at 100% {1}")));   // '%'
  // An amount without a role, and a role on a non-amount, are rejected.
  const auto disc = std::vector<uint8_t>{1, 2, 3, 4, 5, 6, 7, 8};
  EXPECT_FALSE(parses(v3_schema(kPumpAmmProgram, disc, "P", "I",
                                {{SOL_SCHEMA_ARG_LAMPORTS, "Amount", -1, 0}},
                                "Pay {0}")));
  EXPECT_FALSE(
      parses(v3_schema(kPumpAmmProgram, disc, "P", "I",
                       {{SOL_SCHEMA_ARG_U8, "Seat", -1, 1}}, "Seat {0}")));
  EXPECT_TRUE(
      parses(v3_schema(kPumpAmmProgram, disc, "P", "I",
                       {{SOL_SCHEMA_ARG_U8, "Seat", -1, 0}}, "Seat {0}")));
}

TEST(Solana, IntentReviewCapRoleAndUnstatedValuesOnRealJoin) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  const std::vector<uint8_t> raw = solana_unhex(kSoltoshiJoinMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  static SolanaSignTx msg;
  ASSERT_NO_FATAL_FAILURE(fill_certified_soltoshi_join(&msg));
  SolanaInstrSchema v2;
  ASSERT_TRUE(solana_parseInstrSchema(msg.schema_payload.bytes,
                                      msg.schema_payload.size, &v2));
  const std::vector<uint8_t> blob = v3_schema(
      v2.program_id, {0x51}, "SoltoshiDICE", "Blackjack join",
      {{SOL_SCHEMA_ARG_U64, "Round", -1, 0},
       {SOL_SCHEMA_ARG_U64, "Revision", -1, 0},
       {SOL_SCHEMA_ARG_U8, "Seat", -1, 0},
       {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Buy-in", 3, METADATA_ROLE_SPEND_EXACT},
       {SOL_SCHEMA_ARG_PUBKEY, "Session key", -1, 0},
       {SOL_SCHEMA_ARG_DURATION, "Expires in", -1, 0},
       {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Allowance", 3, METADATA_ROLE_SPEND_MAX},
       {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Max wager", 3, METADATA_ROLE_CAP}},
      "Join blackjack seat {2} for {3}; key {4} may bet {7} each, {6} total, "
      "for {5}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg, &tx, &s, idx, tx.accounts[0],
                                       "KeepKey Vault", "a9531b9d", true,
                                       collect, &got));
  std::vector<std::string> bodies;
  for (const Screen& sc : got) bodies.push_back(sc.title + "|" + sc.body);
  auto has = [&](const std::string& line) {
    return std::find(bodies.begin(), bodies.end(), line) != bodies.end();
  };
  EXPECT_TRUE(
      has("SoltoshiDICE|Join blackjack seat 1 for 1000 SDICE; key "
          "BqtZ8PRQywD9Z5xXeB5112wtPG3xtj7TqF56hroicGjX may bet 1000 SDICE "
          "each, 1000 SDICE total, for 1 h"))
      << bodies[0];
  EXPECT_TRUE(
      has("Limits|Each use at most\n1000 SDICE\n"
          "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump"));
  EXPECT_TRUE(
      has("Limits|You spend\n1000 SDICE\n"
          "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump"));
  EXPECT_TRUE(
      has("Limits|You spend at most\n1000 SDICE\n"
          "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump"));
  // Not in the sentence, so on details screens. The key is in the sentence
  // in full, so it needs no second screen.
  EXPECT_TRUE(has("Round|86"));
  EXPECT_TRUE(has("Revision|980"));
  EXPECT_FALSE(has("Session key|BqtZ8PRQywD9Z5xXeB5112wtPG3xtj7TqF56hroicGjX"));
  EXPECT_FALSE(has("Seat|1"));  // stated in full in the sentence
  for (const std::string& b : bodies) {
    EXPECT_EQ(b.find("..."), std::string::npos) << b;  // never shortened
  }
}

/* Exact-text contract for the remaining review branches, on the real sell. */
TEST(Solana, IntentReviewAccountPlaceholderReceiveExactAndLegacyFallback) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  const std::vector<uint8_t> raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  static SolanaSignTx msg;
  ASSERT_NO_FATAL_FAILURE(fill_certified_soltoshi_join(&msg));
  auto review = [&](const std::vector<uint8_t>& blob) {
    SolanaInstrSchema s;
    std::vector<Screen> got;
    uint8_t idx = 0xFF;
    EXPECT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
    EXPECT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
    EXPECT_TRUE(solana_buildIntentReview(&msg, &tx, &s, idx, tx.accounts[0],
                                         "KeepKey Vault", "a9531b9d", true,
                                         collect, &got));
    return got;
  };
  const std::vector<V3Arg> args = {
      {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "You sell", 3, METADATA_ROLE_SPEND_EXACT},
      {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Receive", 4, METADATA_ROLE_RECEIVE_EXACT}};
  const std::vector<uint8_t> disc = {0x33, 0xe6, 0x85, 0xa4,
                                     0x01, 0x7f, 0x83, 0xad};

  // {aN}: the whole address in the sentence (the screen pages), and again on
  // its own labelled screen.
  std::vector<Screen> got =
      review(v3_schema(kPumpAmmProgram, disc, "Pump.fun", "Sell tokens", args,
                       "Sell {0} of {a0} for {1}", {{3, "Token"}}));
  EXPECT_EQ(got[0].body,
            "Sell 7738120.185405 SDICE of "
            "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump for 8.509507889 SOL");
  // RECEIVE_EXACT reads "You receive" with no "at least".
  EXPECT_EQ(got[2].title, "Limits");
  EXPECT_EQ(got[2].body, "You receive\n8.509507889 SOL");
  EXPECT_NE(
      std::find_if(got.begin(), got.end(),
                   [](const Screen& sc) {
                     return sc.title == "Token" &&
                            sc.body ==
                                "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump";
                   }),
      got.end());

  // No template (every certified v1/v2 schema): the instruction name is the
  // summary and nothing the roles do not state is hidden.
  got = review(v3_schema(kPumpAmmProgram, disc, "Pump.fun", "Sell tokens", args,
                         nullptr));
  EXPECT_EQ(got[0].title, "Pump.fun");
  EXPECT_EQ(got[0].body, "Sell tokens");
  EXPECT_EQ(got[1].body,
            "You spend\n7738120.185405 SDICE\n"
            "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump");
}

/* ---- Certified schemas over unresolved lookup tables ---- */

/* The zero-lookup v0 `raw` given one lookup table that loads one writable
 * key, which each (instruction, account slot) in `uses` then names. `was`
 * receives the static key the last use replaced. */
static std::vector<uint8_t> with_lookup(
    std::vector<uint8_t> raw,
    const std::vector<std::pair<uint8_t, uint8_t>>& uses,
    uint8_t* was = nullptr) {
  SolanaParsedTx tx;
  EXPECT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(tx.has_address_lookups);
  EXPECT_EQ(raw.back(), 0); /* lookup-table count */
  for (const auto& use : uses) {
    const size_t off =
        tx.instructions[use.first].acct_indices + use.second - raw.data();
    if (was) memcpy(was, tx.accounts[raw[off]], 32);
    raw[off] = tx.num_static_accounts; /* the first loaded key */
  }
  raw.back() = 1;
  raw.insert(raw.end(), 32, 0x55);
  raw.insert(raw.end(), {1, 0, 0});
  return raw;
}

static std::vector<Screen> pump_sell_review(const SolanaParsedTx& tx,
                                            const SolanaInstrSchema& s,
                                            bool* built) {
  static SolanaSignTx msg; /* certificate + signed SDICE identity */
  fill_certified_soltoshi_join(&msg);
  std::vector<Screen> got;
  *built = solana_buildIntentReview(&msg, &tx, &s, 4, tx.accounts[0],
                                    "KeepKey Vault", "a9531b9d", true, collect,
                                    &got);
  return got;
}

static void expect_same_screens(const std::vector<Screen>& got,
                                const std::vector<Screen>& want) {
  ASSERT_EQ(got.size(), want.size());
  for (size_t i = 0; i < got.size(); i++) {
    EXPECT_EQ(got[i].title, want[i].title) << i;
    EXPECT_EQ(got[i].body, want[i].body) << i;
  }
}

/* Without a lookup proof, a certified schema still applies when the lookup
 * key fills a role the review never shows (here the PumpSwap pool), and the
 * review is the zero-lookup message's, screen for screen. The runtime tier
 * still refuses any lookup table. */
TEST(Solana, CertifiedSchemaAdmitsUnresolvedLookupInHiddenRole) {
  AlphaTestRoot alpha; /* kCert501Hex is signed by the alpha root */
  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  const std::vector<uint8_t> base_raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx base;
  ASSERT_EQ(solana_inspectTx(base_raw.data(), base_raw.size(), &base),
            SOL_TX_REVIEW_OPAQUE);
  bool built = false;
  const std::vector<Screen> want = pump_sell_review(base, s, &built);
  ASSERT_TRUE(built);

  const std::vector<uint8_t> raw = with_lookup(base_raw, {{4, 0}});
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(tx.has_lookup_tables);
  EXPECT_EQ(tx.num_accounts, tx.num_static_accounts);
  ASSERT_TRUE(tx.instructions[4].external);
  EXPECT_EQ(memcmp(tx.instructions[4].program_id, kPumpAmmProgram, 32), 0);
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 0));

  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 4);
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));

  const std::vector<Screen> got = pump_sell_review(tx, s, &built);
  ASSERT_TRUE(built);
  expect_same_screens(got, want);
  EXPECT_EQ(got[0].body,
            "Sell 7738120.185405 SDICE for at least 8.509507889 SOL");
}

/* A displayed account (a token-amount mint, or a labelled account) that the
 * unresolved lookup table supplies is refused; the review itself also fails
 * closed on it. */
TEST(Solana, CertifiedSchemaRefusesDisplayedLookupAccount) {
  AlphaTestRoot alpha;
  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  const std::vector<uint8_t> base_raw = solana_unhex(kPumpSellMessageHex);

  for (uint8_t mint_slot : {(uint8_t)3, (uint8_t)4}) {
    SCOPED_TRACE(mint_slot);
    const std::vector<uint8_t> raw = with_lookup(base_raw, {{4, mint_slot}});
    SolanaParsedTx tx;
    ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_OPAQUE);
    uint8_t idx = 0xFF;
    EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
    bool built = true;
    pump_sell_review(tx, s, &built);
    EXPECT_FALSE(built);
  }

  /* The pool, hidden above, labelled here. */
  const std::vector<uint8_t> labelled = v3_schema(
      kPumpAmmProgram, {0x33, 0xe6, 0x85, 0xa4, 0x01, 0x7f, 0x83, 0xad},
      "Pump.fun", "Sell tokens",
      {{SOL_SCHEMA_ARG_TOKEN_AMOUNT, "You sell", 3, METADATA_ROLE_SPEND_EXACT},
       {SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Receive at least", 4,
        METADATA_ROLE_RECEIVE_MIN}},
      nullptr, {{0, "Pool"}});
  ASSERT_TRUE(solana_parseInstrSchema(labelled.data(), labelled.size(), &s));
  SolanaParsedTx tx;
  uint8_t idx = 0xFF;
  ASSERT_EQ(solana_inspectTx(base_raw.data(), base_raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  const std::vector<uint8_t> raw = with_lookup(base_raw, {{4, 0}});
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
}

/* Mixed: the hidden lookup key is admitted only while every companion the
 * review renders stays static. The fee Transfer, the wSOL create and the
 * wSOL close each refuse a lookup key; so does a Transfer beside a Relay
 * call whose own accounts are static. */
TEST(Solana, CertifiedSchemaWithUnresolvedLookupRefusesLookupCompanion) {
  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  const std::vector<uint8_t> base_raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(base_raw.data(), base_raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.instructions[2].type, SOL_INSTR_SYSTEM_TRANSFER);
  ASSERT_EQ(tx.instructions[3].type, SOL_INSTR_ATA_CREATE);
  ASSERT_EQ(tx.instructions[5].type, SOL_INSTR_TOKEN_CLOSE_ACCOUNT);

  for (const auto& companion :
       std::vector<std::pair<uint8_t, uint8_t>>{{2, 1}, {3, 1}, {5, 0}}) {
    SCOPED_TRACE(companion.first);
    const std::vector<uint8_t> raw = with_lookup(base_raw, {{4, 0}, companion});
    ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_OPAQUE);
    ASSERT_TRUE(tx.instructions[companion.first].external);
    uint8_t idx = 0xFF;
    EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  }

  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  uint8_t relay[256];
  const size_t len = build_relay_schema(relay, program, 2);
  ASSERT_TRUE(solana_parseInstrSchema(relay, len, &s));
  for (uint8_t to_index : {(uint8_t)4, (uint8_t)3}) {
    uint8_t raw[512];
    const size_t pos = build_lut_transfer_tx(raw, program, to_index);
    ASSERT_EQ(solana_inspectTx(raw, pos, &tx), SOL_TX_REVIEW_OPAQUE);
    ASSERT_TRUE(solana_certifiedLutShapeMatches(&tx, 0));
    uint8_t idx = 0xFF;
    EXPECT_EQ(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx),
              to_index == 3)
        << (unsigned)to_index;
    EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx)) << (unsigned)to_index;
  }
}

/* The 7.16 proof path is unchanged: with the lookup key bound by a certified
 * proof, a displayed mint may come from the table and renders as if static.
 * A proof for a message without lookups is still refused. */
TEST(Solana, CertifiedLookupProofStillResolvesADisplayedAccount) {
  AlphaTestRoot alpha;
  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  const std::vector<uint8_t> base_raw = solana_unhex(kPumpSellMessageHex);
  SolanaParsedTx base;
  ASSERT_EQ(solana_inspectTx(base_raw.data(), base_raw.size(), &base),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_certifiedLutShapeMatches(&base, 1));
  bool built = false;
  const std::vector<Screen> want = pump_sell_review(base, s, &built);
  ASSERT_TRUE(built);

  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  const std::vector<uint8_t> raw = with_lookup(base_raw, {{4, 3}}, resolved[0]);
  SolanaParsedTx tx;
  ASSERT_EQ(
      solana_inspectTxWithTrustedLut(raw.data(), raw.size(), resolved, 1, &tx),
      SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(tx.has_lookup_tables);
  EXPECT_FALSE(tx.instructions[4].external);
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 1));
  uint8_t idx = 0xFF;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 4);
  expect_same_screens(pump_sell_review(tx, s, &built), want);
  EXPECT_TRUE(built);
}

/* A lookup key keeps a native program from being decoded natively, and a
 * certified schema for that program must not decode it instead: a token
 * TransferChecked whose destination comes from the table would sign with the
 * destination on no screen. Every natively decoded program is refused; any
 * other program still matches with the same lookup key in a hidden role. */
TEST(Solana, CertifiedSchemaNeverStandsInForANativeDecoder) {
  /* v0: static [signer, source, mint, program, destination]; one instruction
   * (source, mint, destination, owner) with data 12 || amount || decimals,
   * TransferChecked's encoding. With `lookup`, the destination is the one
   * key a lookup table loads. */
  auto build = [](const uint8_t* program, bool lookup) {
    std::vector<uint8_t> r = {0x80, 1, 0, 2, 5};
    for (uint8_t b : {0x11, 0x22, 0x44}) r.insert(r.end(), 32, b);
    r.insert(r.end(), program, program + 32);
    r.insert(r.end(), 32, 0x66);
    r.insert(r.end(), 32, 0xBB); /* blockhash */
    r.insert(r.end(), {1, 3, 4, 1, 2, (uint8_t)(lookup ? 5 : 4), 0, 10, 12,
                       0x40, 0x42, 0x0F, 0, 0, 0, 0, 0, 6});
    if (lookup) {
      r.push_back(1);
      r.insert(r.end(), 32, 0x55);
      r.insert(r.end(), {1, 0, 0});
    } else {
      r.push_back(0);
    }
    return r;
  };
  auto schema = [](const uint8_t* program, SolanaInstrSchema* s) {
    const std::vector<uint8_t> blob = v3_schema(
        program, {12}, "Token", "Transfer",
        {{SOL_SCHEMA_ARG_TOKEN_AMOUNT, "Amount", 1, METADATA_ROLE_SPEND_EXACT},
         {SOL_SCHEMA_ARG_U8, "Decimals", -1, METADATA_ROLE_NONE}},
        "Send {0}");
    return solana_parseInstrSchema(blob.data(), blob.size(), s);
  };

  SolanaInstrSchema s;
  SolanaParsedTx tx;
  uint8_t idx = 0xFF;
  ASSERT_TRUE(schema(SOL_TOKEN_PROGRAM, &s));
  std::vector<uint8_t> raw = build(SOL_TOKEN_PROGRAM, false);
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_VERIFIED);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
  EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));

  const uint8_t* const native[] = {
      SOL_SYSTEM_PROGRAM,         SOL_TOKEN_PROGRAM, SOL_TOKEN_2022_PROGRAM,
      SOL_STAKE_PROGRAM,          SOL_VOTE_PROGRAM,  SOL_ATA_PROGRAM,
      SOL_COMPUTE_BUDGET_PROGRAM, SOL_MEMO_PROGRAM};
  for (size_t i = 0; i < sizeof(native) / sizeof(native[0]); i++) {
    SCOPED_TRACE(i);
    ASSERT_TRUE(schema(native[i], &s));
    raw = build(native[i], true);
    ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_OPAQUE);
    ASSERT_TRUE(tx.instructions[0].external);
    EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_UNKNOWN);
    EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  }

  uint8_t program[32];
  memset(program, 0x42, sizeof(program));
  ASSERT_TRUE(schema(program, &s));
  raw = build(program, true);
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  idx = 0xFF;
  EXPECT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 0);
  EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
}

/* The fsm's proof path, step by step, with a delegate-signed proof: the proof
 * verifies only for the key the table really loads, then binds it, and the
 * schema may show it. Without the proof the same message is refused. */
TEST(Solana, SignedLookupProofLetsTheSchemaShowALookupAccount) {
  static const uint8_t root_priv[32] = {
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
      0xcc, 0xdd, 0xee, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11};
  static const uint8_t delegate_priv[32] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                            7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                            7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
  uint8_t root_pub[33], delegate_pub[33];
  ecdsa_get_public_key33(&secp256k1, root_priv, root_pub);
  ecdsa_get_public_key33(&secp256k1, delegate_priv, delegate_pub);

  const std::vector<uint8_t> blob = pump_sell_v3("Sell {0} for at least {1}");
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  uint8_t resolved[1][SOL_PUBKEY_SIZE];
  const std::vector<uint8_t> raw =
      with_lookup(solana_unhex(kPumpSellMessageHex), {{4, 3}}, resolved[0]);

  std::vector<uint8_t> pre((const uint8_t*)"KeepKeySolanaTxAccounts/1",
                           (const uint8_t*)"KeepKeySolanaTxAccounts/1" + 25);
  uint8_t h[32], digest[32], sig[64];
  sha256_Raw(raw.data(), raw.size(), h);
  pre.insert(pre.end(), h, h + 32);
  pre.insert(pre.end(), {1, 0, 0, 0});
  pre.insert(pre.end(), resolved[0], resolved[0] + 32);
  sha256_Raw(pre.data(), pre.size(), digest);
  ASSERT_EQ(
      0, ecdsa_sign_digest(&secp256k1, delegate_priv, digest, sig, NULL, NULL));

  clearsign_root_set_test_root(root_pub);
  const std::vector<uint8_t> cert =
      rootCert(root_priv, delegate_pub, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
               CLEARSIGN_SCOPE_SOLANA, 1818806400u, "Test Delegate");
  EXPECT_TRUE(solana_lut_accounts_certified(raw.data(), raw.size(), resolved, 1,
                                            cert.data(), cert.size(), sig, 64));
  uint8_t swapped[1][SOL_PUBKEY_SIZE];
  memset(swapped[0], 0x55, SOL_PUBKEY_SIZE);
  EXPECT_FALSE(solana_lut_accounts_certified(
      raw.data(), raw.size(), swapped, 1, cert.data(), cert.size(), sig, 64));
  clearsign_root_set_test_root(NULL);

  SolanaParsedTx tx;
  uint8_t idx = 0xFF;
  ASSERT_EQ(
      solana_inspectTxWithTrustedLut(raw.data(), raw.size(), resolved, 1, &tx),
      SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 1));
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  EXPECT_EQ(idx, 4);

  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(solana_certifiedLutShapeMatches(&tx, 0));
  EXPECT_FALSE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
}

/* ---- 7.17: real mainnet bytes (solana_real_vectors.h) -------------------- */

static std::string sol_b58(const uint8_t key[SOL_PUBKEY_SIZE]) {
  char out[64];
  size_t len = sizeof(out);
  if (!b58enc(out, &len, key, SOL_PUBKEY_SIZE)) return "";
  return out;
}

/* The Jupiter swap's loaded keys, flat, in runtime order. */
static std::vector<uint8_t> jupiter_loaded() {
  std::vector<uint8_t> flat;
  for (const char* hex : kJupiterSolUsdcLoaded) {
    const std::vector<uint8_t> k = solana_unhex(hex);
    flat.insert(flat.end(), k.begin(), k.end());
  }
  return flat;
}

static const char kWsolMint[] = "So11111111111111111111111111111111111111112";
static const char kUsdcMint[] = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

/* Without the lookup keys the device cannot read a Jupiter swap at all: the
 * first instruction that names a table key is undecoded and the whole message
 * is a blind sign. */
TEST(Solana, RealJupiterV0SwapWithoutLookupAccountsIsOpaque) {
  const std::vector<uint8_t> raw = solana_unhex(kJupiterSolUsdcV0Hex);
  ASSERT_EQ(raw.size(), 963u);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(tx.has_lookup_tables);
  EXPECT_FALSE(tx.lut_unverified);
  EXPECT_EQ(tx.num_static_accounts, 17);
  EXPECT_EQ(tx.num_loaded_accounts, 41u);
  ASSERT_EQ(tx.num_instructions, 8);
  EXPECT_EQ(tx.instructions[2].type, SOL_INSTR_UNKNOWN); /* ATA, mint in a table */
  EXPECT_TRUE(tx.instructions[2].external);
}

/* 7.17: the host's resolution of the tables lets every native instruction
 * decode (the table keys are the real ones here, from the chain), but the
 * message never verifies and the table keys stay marked. */
TEST(Solana, RealJupiterV0SwapDecodesHostLookupAccountsButStaysOpaque) {
  const std::vector<uint8_t> raw = solana_unhex(kJupiterSolUsdcV0Hex);
  const std::vector<uint8_t> loaded = jupiter_loaded();
  ASSERT_EQ(loaded.size(), 41u * SOL_PUBKEY_SIZE);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTxWithHostLut(raw.data(), raw.size(), loaded.data(),
                                        SOL_PUBKEY_SIZE, 41, &tx),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_TRUE(tx.lut_unverified);
  EXPECT_TRUE(tx.has_lookup_tables);
  EXPECT_EQ(tx.num_static_accounts, 17);
  EXPECT_EQ(tx.num_accounts, 58);
  ASSERT_EQ(tx.num_instructions, 8);
  const SolanaInstrType want[8] = {
      SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT, SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE,
      SOL_INSTR_ATA_CREATE,                SOL_INSTR_SYSTEM_TRANSFER,
      SOL_INSTR_TOKEN_SYNC_NATIVE,         SOL_INSTR_ATA_CREATE,
      SOL_INSTR_UNKNOWN,                   SOL_INSTR_TOKEN_CLOSE_ACCOUNT};
  for (int i = 0; i < 8; i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(tx.instructions[i].type, want[i]);
    EXPECT_FALSE(tx.instructions[i].external);
  }
  EXPECT_EQ(tx.instructions[0].extra_value, 316553u);
  EXPECT_EQ(tx.instructions[1].extra_value, 7766u);
  EXPECT_EQ(tx.instructions[3].lamports, 39272743u);

  /* Both mints come from a table: shown, marked. */
  EXPECT_EQ(sol_b58(tx.instructions[2].mint), kWsolMint);
  EXPECT_EQ(sol_b58(tx.instructions[5].mint), kUsdcMint);
  EXPECT_TRUE(solana_isHostLutKey(&tx, tx.instructions[2].mint));
  EXPECT_TRUE(solana_isHostLutKey(&tx, tx.instructions[5].mint));
  /* The signed (static) keys are not. */
  const std::string payer = "5ZD62kXBui2sZ9WmKxruxMqrMu4K9jXYtDjwfQk9uU6s";
  EXPECT_EQ(sol_b58(tx.instructions[2].authority), payer);
  EXPECT_FALSE(solana_isHostLutKey(&tx, tx.instructions[2].authority));
  EXPECT_EQ(sol_b58(tx.instructions[2].to),
            "8z4aRG7g8AhKwEGgq2gXznpdqTk9q4uQe8PL8X6KzcCU");
  EXPECT_FALSE(solana_isHostLutKey(&tx, tx.instructions[2].to));
  EXPECT_EQ(sol_b58(tx.instructions[7].to), payer);
  for (uint8_t i = 0; i < tx.num_static_accounts; i++)
    EXPECT_FALSE(solana_isHostLutKey(&tx, tx.accounts[i])) << (int)i;

  /* Same keys at the stride of the request's repeated bytes field. */
  struct Field {
    uint16_t size;
    uint8_t bytes[32];
  };
  std::vector<Field> fields(41);
  for (size_t i = 0; i < 41; i++)
    memcpy(fields[i].bytes, loaded.data() + i * 32, 32);
  SolanaParsedTx strided;
  ASSERT_EQ(solana_inspectTxWithHostLut(raw.data(), raw.size(),
                                        fields[0].bytes, sizeof(Field), 41,
                                        &strided),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_EQ(0, memcmp(strided.accounts, tx.accounts, sizeof(tx.accounts)));

  /* An ordinary parse marks nothing. */
  SolanaParsedTx plain;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &plain),
            SOL_TX_REVIEW_OPAQUE);
  EXPECT_FALSE(solana_isHostLutKey(&plain, tx.instructions[2].mint));
}

/* The device binds the host's list to the signed indexes: one key each, no
 * key loaded twice or repeating a static key. Anything else is refused. */
TEST(Solana, HostLookupAccountsMustMatchTheSignedIndexes) {
  const std::vector<uint8_t> raw = solana_unhex(kJupiterSolUsdcV0Hex);
  const std::vector<uint8_t> loaded = jupiter_loaded();
  SolanaParsedTx tx;
  struct Leg {
    const char* name;
    std::vector<uint8_t> keys;
    size_t count;
    SolanaTxReview want;
  };
  std::vector<uint8_t> dup_static = loaded;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
  memcpy(dup_static.data() + 40 * 32, tx.accounts[3], 32);
  std::vector<uint8_t> dup_loaded = loaded;
  memcpy(dup_loaded.data() + 40 * 32, loaded.data(), 32);
  std::vector<uint8_t> one_more = loaded;
  one_more.insert(one_more.end(), 32, 0x5A);
  const Leg legs[] = {
      {"exact list (control)", loaded, 41, SOL_TX_REVIEW_OPAQUE},
      {"one key short", loaded, 40, SOL_TX_REVIEW_MALFORMED},
      {"one key extra", one_more, 42, SOL_TX_REVIEW_MALFORMED},
      {"repeats a static key", dup_static, 41, SOL_TX_REVIEW_MALFORMED},
      {"loads a key twice", dup_loaded, 41, SOL_TX_REVIEW_MALFORMED},
  };
  for (const Leg& leg : legs) {
    SCOPED_TRACE(leg.name);
    EXPECT_EQ(solana_inspectTxWithHostLut(raw.data(), raw.size(),
                                          leg.keys.data(), SOL_PUBKEY_SIZE,
                                          leg.count, &tx),
              leg.want);
  }

  /* A legacy message has no tables to resolve. */
  const std::vector<uint8_t> legacy = solana_unhex(kPyusdTransferHex);
  EXPECT_EQ(solana_inspectTxWithHostLut(legacy.data(), legacy.size(),
                                        loaded.data(), SOL_PUBKEY_SIZE, 1, &tx),
            SOL_TX_REVIEW_MALFORMED);

  /* A later version is not parsed, so nothing binds the keys: refused, not a
   * blind sign that claims the host sent 0 accounts. */
  for (uint8_t prefix : {0x81, 0x82, 0xFE}) {
    SCOPED_TRACE(prefix);
    std::vector<uint8_t> later = raw;
    later[0] = prefix;
    EXPECT_EQ(solana_inspectTx(later.data(), later.size(), &tx),
              prefix == SOL_VERSION_1 ? SOL_TX_REVIEW_MALFORMED
                                      : SOL_TX_REVIEW_OPAQUE);
    EXPECT_EQ(solana_inspectTxWithHostLut(later.data(), later.size(),
                                          loaded.data(), SOL_PUBKEY_SIZE, 41,
                                          &tx),
              SOL_TX_REVIEW_MALFORMED);
  }
}

/* A v0 SystemTransfer to the first loaded account, then these lookups. */
struct SolLookup {
  uint8_t table; /* fill byte of the table key */
  std::vector<uint8_t> writable, readonly;
};
static std::vector<uint8_t> v0_with_lookups(
    const std::vector<SolLookup>& lookups) {
  std::vector<uint8_t> raw = v0_transfer(2, 3, -1);
  raw.back() = (uint8_t)lookups.size(); /* replaces the empty table count */
  for (const SolLookup& l : lookups) {
    raw.insert(raw.end(), 32, l.table);
    raw.push_back((uint8_t)l.writable.size());
    raw.insert(raw.end(), l.writable.begin(), l.writable.end());
    raw.push_back((uint8_t)l.readonly.size());
    raw.insert(raw.end(), l.readonly.begin(), l.readonly.end());
  }
  return raw;
}

/* The runtime loads every table's writable slots, then every table's
 * read-only ones, one account per slot, and refuses a message that loads an
 * account twice or a lookup that loads nothing. A slot named twice (writable
 * and read-only, twice in a list, or by two lookups of one table) would have
 * two host keys claim one account: refused, like an empty lookup. */
TEST(Solana, HostLookupSlotsFollowTheRuntimeOrder) {
  struct Case {
    const char* name;
    std::vector<SolLookup> lookups;
    SolanaTxReview want;
  };
  const Case cases[] = {
      {"writable then read-only (control)",
       {{0xA1, {0, 2}, {1}}},
       SOL_TX_REVIEW_OPAQUE},
      {"one table in two lookups, distinct slots (control)",
       {{0xA1, {0}, {}}, {0xA1, {}, {1}}},
       SOL_TX_REVIEW_OPAQUE},
      {"same index of two tables (control)",
       {{0xA1, {0}, {}}, {0xB2, {0}, {}}},
       SOL_TX_REVIEW_OPAQUE},
      {"slot writable and read-only", {{0xA1, {0}, {0}}}, SOL_TX_REVIEW_MALFORMED},
      {"slot twice as writable", {{0xA1, {0, 0}, {}}}, SOL_TX_REVIEW_MALFORMED},
      {"slot twice as read-only",
       {{0xA1, {0}, {5, 5}}},
       SOL_TX_REVIEW_MALFORMED},
      {"slot named by two lookups of one table",
       {{0xA1, {0}, {}}, {0xB2, {1}, {}}, {0xA1, {}, {0}}},
       SOL_TX_REVIEW_MALFORMED},
      {"lookup that loads nothing",
       {{0xA1, {0}, {}}, {0xB2, {}, {}}},
       SOL_TX_REVIEW_MALFORMED},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const std::vector<uint8_t> raw = v0_with_lookups(c.lookups);
    size_t n = 0;
    for (const SolLookup& l : c.lookups)
      n += l.writable.size() + l.readonly.size();
    std::vector<uint8_t> keys;
    for (size_t i = 0; i < n; i++) keys.insert(keys.end(), 32, (uint8_t)(0x60 + i));
    SolanaParsedTx tx;
    EXPECT_EQ(c.want, solana_inspectTxWithHostLut(raw.data(), raw.size(),
                                                  keys.data(), SOL_PUBKEY_SIZE,
                                                  n, &tx));
    /* Attested keys meet the same slot rules (they verify otherwise). */
    EXPECT_EQ(c.want == SOL_TX_REVIEW_MALFORMED,
              SOL_TX_REVIEW_MALFORMED ==
                  solana_inspectTxWithTrustedLut(
                      raw.data(), raw.size(),
                      (const uint8_t (*)[SOL_PUBKEY_SIZE])keys.data(), n,
                      &tx));
  }
  /* Without host keys a lookup that loads nothing is refused too; a real one
   * stays a blind sign (control). */
  std::vector<uint8_t> raw = v0_with_lookups({{0xA1, {0}, {}}, {0xB2, {}, {}}});
  SolanaParsedTx tx;
  EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  raw = v0_with_lookups({{0xA1, {0}, {}}});
  EXPECT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw.data(), raw.size(), &tx));
}

/* A PYUSD transfer as wallets build it: the recipient's Token-2022 account is
 * created first. It verifies like SPL Token: mint, amount in the signed
 * decimals, destination. */
TEST(Solana, RealPyusdToken2022TransferWithAccountCreateIsVerified) {
  const std::vector<uint8_t> raw = solana_unhex(kPyusdTransferHex);
  ASSERT_EQ(raw.size(), 404u);
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_VERIFIED);
  ASSERT_EQ(tx.num_instructions, 4);
  const std::string pyusd = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const std::string dest = "D3g4DtwKPKSq4dab4w2DBDWLRabKXf47W8cZvwdGjWzA";

  const SolanaParsedInstruction& ata = tx.instructions[2];
  EXPECT_EQ(ata.type, SOL_INSTR_ATA_CREATE);
  EXPECT_EQ(sol_b58(ata.to), dest);
  EXPECT_EQ(sol_b58(ata.authority),
            "D23A7PKfGJYH6oMnW7wMUSmktW9TPWR5e14NwsECXGXe");
  EXPECT_EQ(sol_b58(ata.mint), pyusd);

  const SolanaParsedInstruction& xfer = tx.instructions[3];
  EXPECT_EQ(xfer.type, SOL_INSTR_TOKEN_TRANSFER_CHECKED);
  EXPECT_EQ(0, memcmp(xfer.program_id, SOL_TOKEN_2022_PROGRAM, 32));
  EXPECT_EQ(xfer.amount, 605446589474ULL);
  EXPECT_EQ(xfer.extra_u8, 6);
  EXPECT_EQ(sol_b58(xfer.mint), pyusd);
  EXPECT_EQ(sol_b58(xfer.to), dest);
  EXPECT_EQ(sol_b58(xfer.from), "8b3GTFQQAVdz1r949JZPG1eVMfaAULCHnbkAmw1wv12f");
  char amount[64];
  solana_formatTokenAmount(amount, sizeof(amount), xfer.amount, "tokens",
                           xfer.extra_u8);
  EXPECT_STREQ(amount, "605446.589474 tokens");

  /* The account is created under the signed token program only: any other
   * sixth account keeps the message opaque. */
  std::vector<uint8_t> other = raw;
  const size_t t22 = 4 + 6 * 32; /* static key 6, after the 4-byte header */
  ASSERT_EQ(0, memcmp(other.data() + t22, SOL_TOKEN_2022_PROGRAM, 32));
  other[t22 + 31] ^= 1;
  EXPECT_EQ(solana_inspectTx(other.data(), other.size(), &tx),
            SOL_TX_REVIEW_OPAQUE);
}

/* SOL_MAX_INSTRUCTIONS are retained and reviewed; one more makes the message
 * opaque (still signable under AdvancedMode). */
TEST(Solana, InstructionsUpToTheLimitAreReviewed) {
  ASSERT_EQ(SOL_MAX_INSTRUCTIONS, 24);
  for (int n : {16, 17, SOL_MAX_INSTRUCTIONS, SOL_MAX_INSTRUCTIONS + 1}) {
    SCOPED_TRACE(n);
    std::vector<uint8_t> raw = {1, 0, 1, 3};
    raw.insert(raw.end(), 32, 0x11); /* payer */
    raw.insert(raw.end(), 32, 0x22); /* recipient */
    raw.insert(raw.end(), 32, 0x00); /* system program */
    raw.insert(raw.end(), 32, 0xBB); /* blockhash */
    raw.push_back((uint8_t)n);
    for (int i = 0; i < n; i++) {
      raw.insert(raw.end(), {2, 2, 0, 1, 12, 2, 0, 0, 0});
      raw.insert(raw.end(), {(uint8_t)(i + 1), 0, 0, 0, 0, 0, 0, 0});
    }
    SolanaParsedTx tx;
    const SolanaTxReview r = solana_inspectTx(raw.data(), raw.size(), &tx);
    if (n <= SOL_MAX_INSTRUCTIONS) {
      ASSERT_EQ(r, SOL_TX_REVIEW_VERIFIED);
      ASSERT_EQ(tx.num_instructions, n);
      EXPECT_EQ(tx.instructions[n - 1].lamports, (uint64_t)n);
    } else {
      EXPECT_EQ(r, SOL_TX_REVIEW_OPAQUE);
      EXPECT_EQ(tx.num_instructions, 0);
    }
  }
}

/* A host-resolved key is never verified, even when every instruction decodes:
 * a transfer to a lookup-table key stays a blind sign, its destination
 * marked. */
TEST(Solana, HostResolvedDestinationNeverVerifies) {
  const std::vector<uint8_t> raw = v0_transfer(2, 3, 1);
  uint8_t key[SOL_PUBKEY_SIZE];
  memset(key, 0x66, sizeof(key));
  SolanaParsedTx tx;
  ASSERT_EQ(solana_inspectTxWithHostLut(raw.data(), raw.size(), key,
                                        SOL_PUBKEY_SIZE, 1, &tx),
            SOL_TX_REVIEW_OPAQUE);
  ASSERT_EQ(tx.num_instructions, 1);
  EXPECT_EQ(tx.instructions[0].type, SOL_INSTR_SYSTEM_TRANSFER);
  EXPECT_EQ(tx.instructions[0].lamports, 1000000000ULL);
  EXPECT_EQ(0, memcmp(tx.instructions[0].to, key, sizeof(key)));
  EXPECT_TRUE(solana_isHostLutKey(&tx, tx.instructions[0].to));
  EXPECT_FALSE(solana_isHostLutKey(&tx, tx.instructions[0].from));
}

/* The wire request carries every key a real swap loads: 41 here, up to
 * SOL_MAX_ACCOUNTS; one more fails to decode. */
TEST(Solana, SignTxDecodesAJupiterSwapsLookupAccounts) {
  const std::vector<uint8_t> raw = solana_unhex(kJupiterSolUsdcV0Hex);
  const std::vector<uint8_t> loaded = jupiter_loaded();
  for (size_t count : {(size_t)41, (size_t)SOL_MAX_ACCOUNTS,
                       (size_t)SOL_MAX_ACCOUNTS + 1}) {
    SCOPED_TRACE(count);
    std::vector<uint8_t> wire = {0x1a, (uint8_t)(0x80 | (raw.size() & 0x7f)),
                                 (uint8_t)(raw.size() >> 7)};
    wire.insert(wire.end(), raw.begin(), raw.end());
    for (size_t i = 0; i < count; i++) {
      wire.insert(wire.end(), {0x2a, 0x20}); /* field 5, 32 bytes */
      const uint8_t* k = loaded.data() + (i % 41) * SOL_PUBKEY_SIZE;
      wire.insert(wire.end(), k, k + SOL_PUBKEY_SIZE);
    }
    static SolanaSignTx msg;
    memset(&msg, 0, sizeof(msg));
    pb_istream_t stream = pb_istream_from_buffer(wire.data(), wire.size());
    const bool ok = pb_decode(&stream, SolanaSignTx_fields, &msg);
    if (count <= SOL_MAX_ACCOUNTS) {
      ASSERT_TRUE(ok) << PB_GET_ERROR(&stream);
      EXPECT_EQ(msg.raw_tx.size, raw.size());
      EXPECT_EQ(msg.lut_account_count, count);
      EXPECT_EQ(0, memcmp(msg.lut_account[40].bytes,
                          loaded.data() + 40 * SOL_PUBKEY_SIZE, 32));
    } else {
      EXPECT_FALSE(ok);
    }
  }
}

namespace {
// Offsets in the fixed v1 header and the four-address System transfer vector.
constexpr size_t kV1Keys = 42;
constexpr size_t kTransferConfig = kV1Keys + 4 * SOL_PUBKEY_SIZE;
constexpr size_t kTransferHeader = kTransferConfig + 8;

std::vector<uint8_t> v1_transfer_with_fee(uint64_t fee) {
  auto raw = solana_unhex(kV1TransferHex);
  raw[4] |= 3;
  std::vector<uint8_t> value;
  put_le64(value, fee);
  raw.insert(raw.begin() + kTransferConfig, value.begin(), value.end());
  return raw;
}

// Each variant changes only one setting in the same config and instruction
// layout. Both captured messages start with a CU and a loaded-account limit.
const struct {
  uint32_t units;
  uint32_t loaded_bytes;
  uint32_t heap_bytes;
} v1_settings_cases[] = {
    {150, 1048576, 32768},
    {150, 2097152, 32768},
    {150, 1048576, 65536},
    {0, 1048576, 32768},
};

void set_v1_execution_settings(std::vector<uint8_t>& raw, size_t offset,
                                uint32_t units, uint32_t loaded_bytes,
                                uint32_t heap_bytes) {
  raw[4] |= 16;
  raw.erase(raw.begin() + offset, raw.begin() + offset + 8);
  std::vector<uint8_t> settings;
  for (uint32_t value : {units, loaded_bytes, heap_bytes}) {
    for (int shift = 0; shift < 32; shift += 8)
      settings.push_back(value >> shift);
  }
  raw.insert(raw.begin() + offset, settings.begin(), settings.end());
}
}  // namespace

TEST(SolanaV1, ReadsOnlyPresentExecutionSettings) {
  for (bool fee : {false, true}) {
    for (uint8_t mask = 0; mask < 8; mask++) {
      for (bool zero : {false, true}) {
        SCOPED_TRACE(::testing::Message() << fee << "/" << unsigned(mask)
                                         << "/" << zero);
        auto raw = solana_unhex(kV1TransferHex);
        raw[4] = (mask << 2) | (fee ? 3 : 0);
        raw.erase(raw.begin() + kTransferConfig, raw.begin() + kTransferHeader);
        std::vector<uint8_t> config;
        if (fee) put_le64(config, 0x8765432101234567ULL);
        const uint32_t values[] = {0x12345678, 0x89abcdef, 0xfedcba98};
        for (uint8_t i = 0; i < 3; i++) {
          if (!(mask & (1u << i))) continue;
          for (int shift = 0; shift < 32; shift += 8)
            config.push_back(zero ? 0 : values[i] >> shift);
        }
        raw.insert(raw.begin() + kTransferConfig, config.begin(), config.end());
        SolanaParsedTx tx;
        ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
                  solana_inspectTx(raw.data(), raw.size(), &tx));
        uint32_t value;
        for (uint8_t i = 0; i < 3; i++) {
          const bool present = (mask & (1u << i)) != 0;
          value = 1;
          EXPECT_EQ(present, solana_v1Setting(&tx, i + 2, &value));
          EXPECT_EQ(present ? (zero ? 0u : values[i]) : 1u, value);
        }
        for (uint8_t bit : {0, 1, 5, 32})
          EXPECT_FALSE(solana_v1Setting(&tx, bit, &value));
      }
    }
  }
  SolanaParsedTx legacy = {};
  uint32_t value;
  EXPECT_FALSE(solana_v1Setting(&legacy, 2, &value));
}

TEST(SolanaV1, RealSystemTransfer) {
  const auto raw = solana_unhex(kV1TransferHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_TRUE(tx.is_v1);
  EXPECT_FALSE(tx.has_priority_fee);
  EXPECT_EQ(0u, tx.priority_fee_lamports);
  uint32_t limit;
  ASSERT_TRUE(solana_v1Setting(&tx, 2, &limit));
  EXPECT_EQ(150u, limit);
  ASSERT_EQ(4, tx.num_accounts);
  EXPECT_EQ(4, tx.num_static_accounts);
  EXPECT_EQ(0, memcmp(tx.accounts, raw.data() + kV1Keys, 4 * SOL_PUBKEY_SIZE));
  EXPECT_EQ(0, memcmp(tx.recent_blockhash, raw.data() + 8, SOL_PUBKEY_SIZE));
  ASSERT_EQ(1, tx.num_instructions);
  const auto& ix = tx.instructions[0];
  EXPECT_EQ(SOL_INSTR_SYSTEM_TRANSFER, ix.type);
  EXPECT_EQ(114379u, ix.lamports);
  EXPECT_EQ(0, memcmp(ix.from, tx.accounts[0], SOL_PUBKEY_SIZE));
  EXPECT_EQ(0, memcmp(ix.to, tx.accounts[1], SOL_PUBKEY_SIZE));
}

TEST(SolanaV1, PriorityFeeIsATotalInLamports) {
  for (uint64_t fee : {uint64_t(0), uint64_t(12345678901ULL), UINT64_MAX}) {
    auto raw = v1_transfer_with_fee(fee);
    // Include the optional heap size after the loaded-account size.
    raw[4] |= 16;
    raw.insert(raw.begin() + kTransferHeader + 8, {0, 0x80, 0, 0});
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    EXPECT_TRUE(tx.has_priority_fee);
    EXPECT_EQ(fee, tx.priority_fee_lamports);
    uint32_t limit;
    ASSERT_TRUE(solana_v1Setting(&tx, 2, &limit));
    EXPECT_EQ(150u, limit);
    uint64_t total = 1;
    bool show = false;
    ASSERT_TRUE(solana_reviewPriorityFee(&tx, 200000, &total, &show));
    EXPECT_EQ(fee, total);
    EXPECT_EQ(fee != 0, show);
  }
}

TEST(SolanaV1, RealUnknownProgramAndTransfer) {
  const auto raw = solana_unhex(kV1ActionTransferHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(5, tx.num_accounts);
  EXPECT_EQ(0, memcmp(tx.accounts, raw.data() + kV1Keys, 5 * SOL_PUBKEY_SIZE));
  EXPECT_EQ(26u, tx.priority_fee_lamports);
  uint32_t limit;
  ASSERT_TRUE(solana_v1Setting(&tx, 2, &limit));
  EXPECT_EQ(251u, limit);
  ASSERT_EQ(2, tx.num_instructions);
  const auto& action = tx.instructions[0];
  EXPECT_EQ(SOL_INSTR_UNKNOWN, action.type);
  EXPECT_EQ(0, memcmp(action.program_id, tx.accounts[4], SOL_PUBKEY_SIZE));
  EXPECT_EQ(2, action.num_acct_indices);
  EXPECT_EQ(raw.data() + 226, action.acct_indices);
  EXPECT_EQ(32, action.data_len);
  EXPECT_EQ(raw.data() + 228, action.data);
  EXPECT_EQ(SOL_INSTR_SYSTEM_TRANSFER, tx.instructions[1].type);
  EXPECT_EQ(1064u, tx.instructions[1].lamports);
}

TEST(SolanaV1, RealTwoSigners) {
  const auto raw = solana_unhex(kV1TwoSignersHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(23, tx.num_accounts);
  EXPECT_EQ(2, tx.num_required_sigs);
  EXPECT_EQ(1, tx.num_readonly_signed);
  EXPECT_EQ(13, tx.num_readonly_unsigned);
  EXPECT_TRUE(solana_signerInTx(raw.data() + kV1Keys, &tx));
  EXPECT_TRUE(solana_signerInTx(raw.data() + kV1Keys + 32, &tx));
  EXPECT_FALSE(solana_signerInTx(raw.data() + kV1Keys + 64, &tx));
}

TEST(SolanaV1, RealZeroInstructions) {
  const auto raw = solana_unhex(kV1EmptyHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_EQ(0, tx.num_instructions);
  EXPECT_TRUE(solana_signerInTx(raw.data() + kV1Keys, &tx));
}

TEST(SolanaV1, EveryTruncationIsMalformed) {
  for (const auto& raw :
       {solana_unhex(kV1TransferHex), v1_transfer_with_fee(100)}) {
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    for (size_t len = 0; len < raw.size(); ++len) {
      EXPECT_EQ(SOL_TX_REVIEW_MALFORMED, solana_inspectTx(raw.data(), len, &tx))
          << len;
    }
  }
}

TEST(SolanaV1, RejectsMalformedStructure) {
  SolanaParsedTx tx;
  const auto original = solana_unhex(kV1TransferHex);
  auto malformed = [&](const std::vector<uint8_t>& raw) {
    return solana_inspectTx(raw.data(), raw.size(), &tx) ==
           SOL_TX_REVIEW_MALFORMED;
  };
  auto raw = original;
  raw.push_back(0);
  EXPECT_TRUE(malformed(raw)) << "trailing byte";
  for (uint8_t bit : {1, 2}) {
    raw = original;
    raw[4] |= bit;
    raw.insert(raw.begin() + kTransferConfig, 4, 0);
    EXPECT_TRUE(malformed(raw)) << "half of the priority fee";
    raw.insert(raw.begin() + kTransferConfig, 4, 0);
    EXPECT_TRUE(malformed(raw)) << "single fee bit with a complete u64";
  }
  raw = original;
  memcpy(raw.data() + kV1Keys + 32, raw.data() + kV1Keys, 32);
  EXPECT_TRUE(malformed(raw)) << "duplicate address";
  raw = original;
  raw[kTransferHeader] = raw[41];
  EXPECT_TRUE(malformed(raw)) << "program index";
  raw = original;
  raw[kTransferHeader + 4] = raw[41];
  EXPECT_TRUE(malformed(raw)) << "operand index";
  raw = original;
  raw[kTransferHeader + 3] = 1;
  EXPECT_TRUE(malformed(raw)) << "high byte of data length";
  raw = original;
  raw[2] = raw[1];
  EXPECT_TRUE(malformed(raw)) << "readonly payer";
  raw = original;
  raw[3] = raw[41];
  EXPECT_TRUE(malformed(raw)) << "overlapping account ranges";
  raw = original;
  while (raw[41] <= SOL_MAX_ACCOUNTS) {
    ++raw[41];
    raw.insert(raw.begin() + kV1Keys, 32, raw[41]);
  }
  EXPECT_TRUE(malformed(raw)) << "oversized address list";
}

TEST(SolanaV1, UnknownConfigStaysOpaqueWithSigners) {
  auto raw = solana_unhex(kV1TransferHex);
  raw[4] |= 32;
  raw[7] |= 128;  // bit 31
  raw.insert(raw.begin() + kTransferHeader, 8, 0x7f);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_TRUE(solana_signerInTx(raw.data() + kV1Keys, &tx));
  EXPECT_EQ(0,
            tx.num_instructions);  // a schema cannot authorize unknown config
  raw.pop_back();
  EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
}

TEST(SolanaV1, TooManyInstructionsStillChecksLastPayload) {
  auto raw = solana_unhex(kV1TransferHex);
  const std::vector<uint8_t> header(raw.begin() + kTransferHeader,
                                    raw.begin() + kTransferHeader + 4);
  const std::vector<uint8_t> payload(raw.begin() + kTransferHeader + 4,
                                     raw.end());
  raw.resize(kTransferHeader);
  raw[40] = SOL_MAX_INSTRUCTIONS + 1;
  for (int i = 0; i < raw[40]; i++)
    raw.insert(raw.end(), header.begin(), header.end());
  for (int i = 0; i < raw[40]; i++)
    raw.insert(raw.end(), payload.begin(), payload.end());
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_EQ(0, tx.num_instructions);
  EXPECT_TRUE(solana_signerInTx(raw.data() + kV1Keys, &tx));
  raw[raw.size() - payload.size()] = raw[41];
  EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
}

TEST(SolanaV1, ComputeBudgetInstructionsAreNoOps) {
  for (uint8_t tag :
       {SOL_CB_SET_COMPUTE_UNIT_LIMIT, SOL_CB_SET_COMPUTE_UNIT_PRICE}) {
    auto raw = v1_transfer_with_fee(123);
    memcpy(raw.data() + kV1Keys + 64, SOL_COMPUTE_BUDGET_PROGRAM, 32);
    raw.resize(kTransferHeader + 8);
    const uint8_t len = tag == SOL_CB_SET_COMPUTE_UNIT_PRICE ? 9 : 5;
    SolanaParsedTx tx;
    for (uint8_t count : {1, 2}) {
      raw[40] = count;
      raw.resize(kTransferHeader + 8);
      for (int i = 0; i < count; ++i) raw.insert(raw.end(), {2, 0, len, 0});
      for (int i = 0; i < count; ++i) {
        raw.push_back(tag);
        raw.insert(raw.end(), len - 1, 0x11);
      }
      ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
                solana_inspectTx(raw.data(), raw.size(), &tx));
      ASSERT_EQ(count, tx.num_instructions);
      for (int i = 0; i < count; ++i)
        EXPECT_EQ(SOL_INSTR_UNKNOWN, tx.instructions[i].type);
      EXPECT_EQ(123u, tx.priority_fee_lamports);
      uint32_t limit;
      ASSERT_TRUE(solana_v1Setting(&tx, 2, &limit));
      EXPECT_EQ(150u, limit);
      if (count == 1 && len == 9) {
        SolanaInstrSchema s = {};
        memcpy(s.program_id, SOL_COMPUTE_BUDGET_PROGRAM, 32);
        s.disc_len = 1;
        s.disc[0] = tag;
        s.num_args = 1;
        s.args[0].type = SOL_SCHEMA_ARG_U64;
        uint8_t idx;
        EXPECT_FALSE(
            solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
        EXPECT_FALSE(solana_schemaApplies(&s, &tx, &idx));
      }
    }
  }
}

TEST(SolanaV1, RejectsLookupMaterial) {
  auto raw = solana_unhex(kV1TransferHex);
  const uint8_t keys[1][32] = {{0x55}};
  SolanaParsedTx tx;
  for (bool prefixed : {false, true}) {
    if (prefixed) raw.insert(raw.begin(), 0);
    EXPECT_EQ(
        SOL_TX_REVIEW_MALFORMED,
        solana_inspectTxWithTrustedLut(raw.data(), raw.size(), keys, 1, &tx));
    EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
              solana_inspectTxWithHostLut(raw.data(), raw.size(), keys[0], 32,
                                          1, &tx));
  }
}

TEST(SolanaV1, CertifiedSchemaMatchesActionWithStaticTransfer) {
  auto raw = solana_unhex(kV1ActionTransferHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  // Test schema for the captured program and exact discriminator/argument
  // layout.
  const auto blob = v3_schema(raw.data() + kV1Keys + 4 * SOL_PUBKEY_SIZE,
                              {0x71, 0xed, 0xd4, 0x0a, 0x87, 0xaf, 0x58, 0x7d},
                              "Sample", "Action",
                              {{SOL_SCHEMA_ARG_U64, "First", -1, 0},
                               {SOL_SCHEMA_ARG_U64, "Second", -1, 0},
                               {SOL_SCHEMA_ARG_U64, "Third", -1, 0}},
                              "Action for {a0}", {{0, "Account"}});
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  uint8_t idx = 0xff;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  ASSERT_EQ(0, idx);
  EXPECT_FALSE(
      solana_schemaApplies(&s, &tx, &idx));  // runtime excludes transfers
  std::vector<Screen> pages;
  ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &s, idx, tx.accounts[0],
                                       "Test", "12345678", true, collect,
                                       &pages));
  ASSERT_GE(pages.size(), 4u);
  EXPECT_EQ("Action for Hhugr5Bw2NpmM4zKgDcQpypnVG7UPjcFFtHeaTbz764h",
            pages[0].body);
  EXPECT_EQ("Network fee up to 0.000005026 SOL\nCompute unit limit 251\n"
            "Loaded account data limit 1048576 bytes",
            pages[2].body);

  constexpr size_t config = kV1Keys + 5 * SOL_PUBKEY_SIZE;
  for (const auto& settings : v1_settings_cases) {
    auto variant = raw;
    set_v1_execution_settings(variant, config + 8, settings.units,
                              settings.loaded_bytes, settings.heap_bytes);
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
              solana_inspectTx(variant.data(), variant.size(), &tx));
    ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
    pages.clear();
    ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &s, idx, tx.accounts[0],
                                         "Test", "12345678", true, collect,
                                         &pages));
    ASSERT_GE(pages.size(), 3u);
    EXPECT_EQ("Network fee up to 0.000005026 SOL\nCompute unit limit " +
                  std::to_string(settings.units) +
                  "\nLoaded account data limit " +
                  std::to_string(settings.loaded_bytes) + " bytes\nHeap size " +
                  std::to_string(settings.heap_bytes) + " bytes",
              pages[2].body);
  }

  // The same action alone matches the runtime tier, too.
  raw[40] = 1;
  raw.erase(raw.begin() + 222, raw.begin() + 226);  // second header
  raw.resize(raw.size() - 14);                      // second payload
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_TRUE(solana_schemaApplies(&s, &tx, &idx));
  std::fill_n(raw.begin() + kV1Keys + 5 * SOL_PUBKEY_SIZE, 8, 0xff);
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_FALSE(solana_buildIntentReview(nullptr, &tx, &s, idx, tx.accounts[0],
                                        "Test", "12345678", true, collect,
                                        &pages));
}

TEST(Solana, IntentOverflowMarksAddressSlotsWithDuplicateLabels) {
  const std::vector<uint8_t> disc = {66};
  std::vector<uint8_t> data = {disc[0], 7};
  data.insert(data.end(), SOL_PUBKEY_SIZE, 0x33);
  uint8_t raw[256];
  const size_t len =
      build_single_instr_tx(raw, kPumpAmmProgram, 3, data.data(), data.size());
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(raw, len, &tx));
  const std::string account_a = sol_b58(tx.accounts[2]);
  const std::string account_b = sol_b58(tx.accounts[0]);
  const std::string argument_d = sol_b58(data.data() + 2);
  ASSERT_NE(account_a, account_b);

  for (bool overflow : {false, true}) {
    SCOPED_TRACE(overflow);
    // Letter assignment is independent of placeholder order and operand index.
    const auto blob = v3_schema(
        kPumpAmmProgram, disc, "Sample", "Action",
        {{SOL_SCHEMA_ARG_U8, "Count", -1, 0},
         {SOL_SCHEMA_ARG_PUBKEY, "Address label 1", -1, 0}},
        overflow ? "{a1} to {a0} via {1} from {a1} to {a0} via {1} with {a1}"
                 : "{a1} to {a0} via {1}",
        {{2, "Account"}, {0, "Account"}});
    SolanaInstrSchema schema;
    ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
    uint8_t idx;
    ASSERT_TRUE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    std::vector<Screen> pages;
    ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                         tx.accounts[0], "Test", "12345678",
                                         true, collect, &pages));
    ASSERT_EQ(overflow ? 7u : 6u, pages.size());
    EXPECT_EQ(overflow ? "address B to address A via address D from address B "
                         "to address A via address D with address B"
                       : account_b + " to " + account_a + " via " + argument_d,
              pages[0].body);
    if (overflow) {
      EXPECT_EQ("Address label 1", pages[3].title);
      EXPECT_EQ("Address D\n" + argument_d, pages[3].body);
    }
    const size_t account = overflow ? 4 : 3;
    EXPECT_EQ("Account", pages[account].title);
    EXPECT_EQ((overflow ? "Address A\n" : "") + account_a, pages[account].body);
    EXPECT_EQ("Account", pages[account + 1].title);
    EXPECT_EQ((overflow ? "Address B\n" : "") + account_b, pages[account + 1].body);

    if (overflow) {
      pages.clear();
      ASSERT_TRUE(solana_schemaApplies(&schema, &tx, &idx));
      ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                           tx.accounts[0], "Test", "12345678",
                                           false, collect, &pages));
      ASSERT_FALSE(pages.empty());
      EXPECT_EQ("Test (NOT verified by KeepKey) says:\nAction", pages[0].body);
    }
  }
}

void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);
void kkconfirm_capture_start();
std::vector<std::string> kkconfirm_capture_finish();
std::vector<std::string> kkconfirm_captured_titles();

namespace {
const char* const blind =
    "Sign unverified Solana transaction? "
    "The device cannot fully verify the contents.";
const char* const final_confirm = "Sign this Solana transaction?";

class SolanaNativeReview : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous_flash;
  SolanaSignTx request = {};
  uint8_t device_key[32];
  std::string payer;

  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    previous_flash = emulator_flash_base;
    emulator_flash_base = flash.data();
    storage_init();
    LoadDevice load = {};
    load.has_mnemonic = true;
    strcpy(load.mnemonic, "all all all all all all all all all all all all");
    storage_loadDevice(&load);
    storage_commit();

    const uint32_t path[] = {0x8000002c, 0x800001f5, 0x80000000, 0x80000000};
    memcpy(request.address_n, path, sizeof(path));
    request.address_n_count = 4;
    uint8_t seed[64];
    mnemonic_to_seed(load.mnemonic, "", seed, nullptr);
    HDNode node;
    ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), ED25519_NAME, &node));
    for (auto index : path) ASSERT_TRUE(hdnode_private_ckd(&node, index));
    hdnode_fill_public_key(&node);
    memcpy(device_key, node.public_key + 1, 32);
    payer = sol_b58(device_key);
  }

  void TearDown() override {
    storage_reset();
    emulator_flash_base = previous_flash;
  }

  void instruction_titles(size_t count, bool opaque = false) {
    std::vector<std::string> titles(count, "Instr 1/1");
    if (opaque) titles.push_back("Blind Sign");
    titles.push_back("Solana");
    EXPECT_EQ(titles, kkconfirm_captured_titles());
  }

  void check(const std::vector<uint8_t>& raw, SolanaTxReview expected,
             const std::vector<std::string>& bodies, bool certified = false) {
    SolanaParsedTx tx;
    ASSERT_EQ(expected, solana_inspectTx(raw.data(), raw.size(), &tx));
    ASSERT_TRUE(storage_setPolicy(
        "AdvancedMode", !certified && expected == SOL_TX_REVIEW_OPAQUE));
    ASSERT_LE(raw.size(), sizeof(request.raw_tx.bytes));
    request.has_raw_tx = true;
    request.raw_tx.size = raw.size();
    memcpy(request.raw_tx.bytes, raw.data(), raw.size());
    // Only the fee payer is substituted so the fixture can sign the message.
    memcpy(request.raw_tx.bytes + (tx.is_v1         ? 42
                                   : raw[0] == 0x80 ? 5
                                                    : 4),
           device_key, 32);
    ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
    bool signed_tx = false;
    kk_test_set_message_hook([&](MessageType id, const void* response) {
      if (id == MessageType_MessageType_ButtonRequest)
        EXPECT_TRUE(kkconfirm_answerButtonRequest(true));
      if (id != MessageType_MessageType_SolanaSignedTx) return;
      const auto& sig = static_cast<const SolanaSignedTx*>(response)->signature;
      signed_tx = sig.size == 64 && !ed25519_sign_open(
          request.raw_tx.bytes, raw.size(), device_key, sig.bytes);
    });
    fsm_test_clearLastFailure();
    kkconfirm_capture_start();
    fsm_msgSolanaSignTx(&request);
    kk_test_set_message_hook({});
    EXPECT_EQ(bodies, kkconfirm_capture_finish());
    EXPECT_EQ(0, fsm_test_lastFailureCode()) << fsm_test_lastFailureMessage();
    EXPECT_TRUE(signed_tx);
  }
};

class CompactSwapReview : public SolanaNativeReview {
 protected:
  using Bytes = std::vector<uint8_t>;
  const Bytes root = solana_unhex(kSwapTestRoot);
  const Bytes genesis = solana_unhex(kSwapGenesis);
  const std::string jupiter = "SOLANA: JUPITERZ TO ME (5 BPS)";
  const std::string raydium = "SOLANA: RAYDIUM CPMM";
  const std::string expiry = "EXPIRES 2030-01-01 00:00:00Z";
  const std::string confirm = "CONFIRM SWAP";
  std::vector<std::string> titles, bodies;
  SolanaReviewFinish finish = {};

  void TearDown() override {
    solana_review_abort();
    clearsign_root_set_test_root(nullptr);
    SolanaNativeReview::TearDown();
  }

  void load(const char* hex, bool certified) {
    if (certified) {
      auto bytes = solana_unhex(kRaydiumRequest);
      auto in = pb_istream_from_buffer(bytes.data(), bytes.size());
      ASSERT_TRUE(pb_decode(&in, SolanaSignTx_fields, &request));
      ASSERT_EQ(33u, root.size());
      clearsign_root_set_test_root(root.data());
    }
    if (hex) {
      auto raw = solana_unhex(hex);
      ASSERT_LE(raw.size(), sizeof(request.raw_tx.bytes));
      request.has_raw_tx = true;
      request.raw_tx.size = raw.size();
      memcpy(request.raw_tx.bytes, raw.data(), raw.size());
    }
    // JupiterZ's maker pays. The device must sign as the second signer.
    ASSERT_GE(request.raw_tx.size, 69u);
    ASSERT_EQ(
        0, memcmp(request.raw_tx.bytes + (certified ? 5 : 37), device_key, 32));
  }

  void exchange(const std::function<void()>& send, int approvals,
                int failure = 0, bool start = false) {
    const auto& raw = request.raw_tx;
    const Bytes original(raw.bytes, raw.bytes + raw.size);
    ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
    int buttons = 0;
    std::vector<MessageType> replies;
    kk_test_set_message_hook([&](MessageType id, const void* reply) {
      if (id == MessageType_MessageType_ButtonRequest) {
        EXPECT_TRUE(kkconfirm_answerButtonRequest(buttons++ < approvals));
        return;
      }
      replies.push_back(id);
      if (id == MessageType_MessageType_SolanaRefreshRequest) {
        auto& c = static_cast<const SolanaRefreshRequest*>(reply)->challenge;
        ASSERT_EQ(32u, c.size);
        finish.challenge.size = 32;
        memcpy(finish.challenge.bytes, c.bytes, 32);
      }
      if (id == MessageType_MessageType_SolanaSignedTx) {
        auto& sig = static_cast<const SolanaSignedTx*>(reply)->signature;
        ASSERT_EQ(64u, sig.size);
        EXPECT_EQ(0, ed25519_sign_open(original.data(), original.size(),
                                       device_key, sig.bytes));
      }
    });
    fsm_test_clearLastFailure();
    kkconfirm_capture_start();
    send();
    kk_test_set_message_hook({});
    bodies = kkconfirm_capture_finish();
    titles = kkconfirm_captured_titles();
    EXPECT_EQ(titles.size(), size_t(buttons));
    EXPECT_EQ(failure, fsm_test_lastFailureCode())
        << fsm_test_lastFailureMessage();
    const MessageType expected =
        failure ? MessageType_MessageType_Failure
        : start ? MessageType_MessageType_SolanaRefreshRequest
                : MessageType_MessageType_SolanaSignedTx;
    EXPECT_EQ(std::vector<MessageType>{expected}, replies);
  }

  void consent(bool certified, const std::string& terms) {
    for (int approvals : {0, 1, 2}) {
      SCOPED_TRACE(approvals);
      exchange([&] { fsm_msgSolanaSignTx(&request); }, approvals,
               approvals == 2 ? 0 : FailureType_Failure_ActionCancelled);
      std::vector<std::string> pages{certified ? raydium : jupiter};
      if (approvals) pages.push_back(certified ? confirm : expiry);
      EXPECT_EQ(pages, titles);
      ASSERT_EQ(pages.size(), bodies.size());
      EXPECT_EQ(terms, bodies[0]);
    }
  }

  bool compact() {
    SolanaParsedTx tx = {};
    auto& raw = request.raw_tx;
    if (solana_inspectTx(raw.bytes, raw.size, &tx) == SOL_TX_REVIEW_MALFORMED)
      return false;
    SolanaSwapReview pages = {};
    return request.has_schema_payload
               ? solana_raydiumReview(&request, &tx, genesis.data(), "TEST",
                                      "563A4F5C", &pages)
               : solana_jupiterReview(&request, &tx, device_key, &pages);
  }

  void roles(bool certified) {
    ASSERT_TRUE(compact());
    auto& raw = request.raw_tx;
    auto* p = raw.bytes;
    SolanaParsedTx tx = {};
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE, solana_inspectTx(p, raw.size, &tx));
    // In these small v0 fixtures every account count takes one byte.
    std::vector<size_t> refs;
    for (unsigned i = 0; i < tx.num_instructions; ++i) {
      auto& ix = tx.instructions[i];
      size_t off = ix.acct_indices - p;
      refs.push_back(off - 2);  // program index
      for (unsigned j = 0; j < ix.num_acct_indices; ++j)
        refs.push_back(off + j);
    }
    const auto original = raw;
    for (auto off : refs) {
      SCOPED_TRACE(off);
      p[off] = (p[off] + 1) % p[4];
      EXPECT_FALSE(compact());
      raw = original;
    }
    for (unsigned i = 0; i < p[4]; ++i) {
      SCOPED_TRACE(i);
      p[5 + i * 32] ^= 1;
      EXPECT_FALSE(compact());
      raw = original;
    }
    for (int i : {1, 2, 3}) {
      ++p[i];
      EXPECT_FALSE(compact());
      raw = original;
    }
    // Reorder keys, preserving the public key at every instruction role.
    auto remap = [&](const Bytes& to) {
      raw = original;
      for (size_t i = 0; i < to.size(); ++i)
        memcpy(p + 5 + 32 * to[i], original.bytes + 5 + 32 * i, 32);
      for (auto off : refs) p[off] = to.at(original.bytes[off]);
      return compact();
    };
    const int ro = p[4] - p[3];
    Bytes order;
    for (int i = 0; i < p[4]; ++i) order.push_back(i);
    if (!certified) {
      do {
        EXPECT_TRUE(remap(order));
      } while (std::next_permutation(order.begin() + 2, order.begin() + ro));
    }
    for (int i = p[1]; i < ro; ++i) {
      for (int j = ro; j < p[4]; ++j) {
        std::swap(order[i], order[j]);
        EXPECT_FALSE(remap(order)) << i << " <-> " << j;
        std::swap(order[i], order[j]);
      }
    }
    raw = original;
  }
};

TEST_F(CompactSwapReview, JupiterTakerConsent) {
  const std::string pay = "Pay 0.5 SOL, get 70 USDC\n";
  const std::string fee = "\nMaker pays 15000 (5000 priority) lamports";
  load(kJupiterSetup, false);
  consent(false, pay + "+ SOL rent for my USDC account if new" + fee);
  load(kJupiterExisting, false);
  consent(false, pay + "My USDC account, no setup" + fee);
  load(kJupiterReverse, false);
  consent(false,
          "Pay 70 USDC, get 0.5 SOL\nMaker unwraps WSOL for my payout" + fee);
}

TEST_F(CompactSwapReview, JupiterAccountsAndPrivileges) {
  for (auto hex : {kJupiterSetup, kJupiterExisting, kJupiterReverse}) {
    load(hex, false);
    roles(false);
  }
}

TEST_F(CompactSwapReview, RaydiumConsentAndFallback) {
  for (bool reverse : {false, true}) {
    load(reverse ? kRaydiumReverse : nullptr, true);
    consent(true,
            reverse ? "Pay 70 USDC\nReceive at least 0.5 WSOL\nTo my account"
                    : "Pay 0.5 WSOL\nReceive at least 70 USDC\nTo my account");
    roles(true);
    request.raw_tx.bytes[5 + 32] ^= 1;  // Different pool, expanded review.
    exchange([&] { fsm_msgSolanaSignTx(&request); }, 2,
             FailureType_Failure_ActionCancelled);
    ASSERT_EQ(3u, titles.size());
    EXPECT_NE(raydium, titles[0]);
    EXPECT_NE(confirm, titles[1]);
  }
}

TEST_F(CompactSwapReview, RaydiumRefreshBindsModeAndConsumesChallenge) {
  load(nullptr, true);
  SolanaReviewStart start = {};
  start.transaction = request;
  ASSERT_EQ(32u, genesis.size());
  start.genesis_hash.size = finish.genesis_hash.size = 32;
  memcpy(start.genesis_hash.bytes, genesis.data(), 32);
  memcpy(finish.genesis_hash.bytes, genesis.data(), 32);
  exchange([&] { fsm_msgSolanaReviewStart(&start); }, 0,
           FailureType_Failure_ActionCancelled);
  EXPECT_FALSE(solana_review_active());
  auto submit = [&] { fsm_msgSolanaReviewFinish(&finish); };
  for (int failure : {int(FailureType_Failure_SyntaxError),
                      int(FailureType_Failure_ActionCancelled), 0}) {
    request = start.transaction;
    exchange([&] { fsm_msgSolanaReviewStart(&start); }, 1, 0, true);
    ASSERT_EQ(std::vector<std::string>{raydium}, titles);
    request.raw_tx.bytes[5 + 15 * 32] ^= 1;  // Fresh blockhash.
    if (failure == FailureType_Failure_SyntaxError)
      request.raw_tx.bytes[5 + 32] ^= 1;
    finish.transaction = request;
    exchange(submit, failure ? 0 : 1, failure);
    if (failure == FailureType_Failure_SyntaxError)
      EXPECT_TRUE(titles.empty());
    else
      EXPECT_EQ(std::vector<std::string>{confirm}, titles);
    exchange(submit, 0, FailureType_Failure_UnexpectedMessage);
    EXPECT_TRUE(titles.empty());
  }
  // Hold the refreshed bytes constant. Only the compact digest can match
  // the compact Start. A mismatch consumes the challenge, so test it last.
  exchange([&] { fsm_msgSolanaReviewStart(&start); }, 1, 0, true);
  ASSERT_TRUE(solana_review_take(finish.challenge.bytes, 32, home_clock_ms()));
  request = start.transaction;
  request.raw_tx.bytes[5 + 15 * 32] ^= 1;
  SolanaParsedTx tx = {};
  auto review =
      solana_inspectTx(request.raw_tx.bytes, request.raw_tx.size, &tx);
  for (bool mode : {true, false}) {
    uint8_t digest[32];
    ASSERT_TRUE(solana_review_commitment(&request, &tx, review, true, mode,
                                         device_key, genesis.data(), digest));
    EXPECT_EQ(mode, solana_review_matches(digest, tx.recent_blockhash,
                                          home_clock_ms()));
  }
}

TEST_F(SolanaNativeReview, ConfidentialBalanceWarningPrecedesMessageSigning) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  const std::string prefix = "solana-conf-bal/v1";
  const std::string warning =
      "Private-balance key. Anyone holding this signature can read all "
      "balances under this key. Never share it.";
  for (bool binary : {false, true}) {
    SCOPED_TRACE(binary);
    const std::string bytes =
        binary ? prefix + std::string("\x00\xff\x01", 3) : prefix;
    SolanaSignMessage msg = {};
    msg.address_n_count = request.address_n_count;
    memcpy(msg.address_n, request.address_n, sizeof(msg.address_n));
    msg.has_message = true;
    msg.message.size = bytes.size();
    memcpy(msg.message.bytes, bytes.data(), bytes.size());

    // Decline the warning, decline the bytes, then approve both.
    for (int approvals : {0, 1, 2}) {
      SCOPED_TRACE(approvals);
      ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
      int buttons = 0, signatures = 0, failures = 0;
      kk_test_set_message_hook([&](MessageType id, const void* response) {
        if (id == MessageType_MessageType_ButtonRequest)
          EXPECT_TRUE(kkconfirm_answerButtonRequest(buttons++ < approvals));
        if (id == MessageType_MessageType_Failure) ++failures;
        if (id != MessageType_MessageType_SolanaMessageSignature) return;
        ++signatures;
        EXPECT_EQ(2, buttons);
        const auto& reply =
            *static_cast<const SolanaMessageSignature*>(response);
        EXPECT_TRUE(reply.has_signature);
        EXPECT_EQ(64u, reply.signature.size);
        EXPECT_EQ(0, ed25519_sign_open(
                         reinterpret_cast<const uint8_t*>(bytes.data()),
                         bytes.size(), device_key, reply.signature.bytes));
      });
      fsm_test_clearLastFailure();
      kkconfirm_capture_start();
      fsm_msgSolanaSignMessage(&msg);
      kk_test_set_message_hook({});

      std::vector<std::string> titles{"Private Key Request"}, bodies{warning};
      if (approvals > 0) {
        titles.push_back(binary ? "Raw Message" : "Message");
        bodies.push_back(binary ? prefix + "\\x00\\xFF\\x01" : prefix);
      }
      EXPECT_EQ(bodies, kkconfirm_capture_finish());
      EXPECT_EQ(titles, kkconfirm_captured_titles());
      EXPECT_EQ(titles.size(), static_cast<size_t>(buttons));
      EXPECT_EQ(approvals == 2 ? 1 : 0, signatures);
      EXPECT_EQ(approvals == 2 ? 0 : 1, failures);
      if (approvals == 2) {
        EXPECT_EQ(0, fsm_test_lastFailureCode());
      } else {
        EXPECT_EQ(FailureType_Failure_ActionCancelled,
                  fsm_test_lastFailureCode());
      }
    }
  }
}

std::vector<std::vector<uint8_t>> solana_frames;
void record_solana_frame(const uint8_t* buffer) {
  const Canvas* canvas = layout_get_canvas();
  solana_frames.emplace_back(buffer, buffer + canvas->width * canvas->height);
}

TEST_F(SolanaNativeReview, CertifiedSummaryKeepsWidePageTitleOnOneRow) {
  const std::string name(SOL_SCHEMA_NAME_MAX, 'M');
  const std::vector<uint8_t> disc = {0x0d};
  const auto payload = v3_schema(kPumpAmmProgram, disc, name.c_str(), "Move",
                                 {}, "{a0} to {a0} to {a0}", {{1, "Vault"}});
  uint8_t raw[256];
  const size_t size =
      build_single_instr_tx(raw, kPumpAmmProgram, 2, disc.data(), disc.size());
  memset(raw + 36, 0x66, 32);
  const std::string addr = sol_b58(raw + 36);
  ASSERT_EQ(44u, addr.size());

  const uint8_t root_key[32] = {1}, delegate_key[32] = {2};
  uint8_t root_pub[33], delegate_pub[33], digest[32];
  ecdsa_get_public_key33(&secp256k1, root_key, root_pub);
  ecdsa_get_public_key33(&secp256k1, delegate_key, delegate_pub);
  const auto cert =
      rootCert(root_key, delegate_pub, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
               CLEARSIGN_SCOPE_SOLANA, KK_CLEARSIGN_MIN_EXPIRY + 1, "Test");
  request.has_clearsign_certificate = request.has_schema_payload = true;
  request.clearsign_certificate.size = cert.size();
  memcpy(request.clearsign_certificate.bytes, cert.data(), cert.size());
  request.schema_payload.size = payload.size();
  memcpy(request.schema_payload.bytes, payload.data(), payload.size());
  request.has_schema_signer_key_id = request.has_schema_signature = true;
  request.schema_signer_key_id = METADATA_KEYID_DELEGATE;
  request.schema_signature.size = 64;
  sha256_Raw(payload.data(), payload.size(), digest);
  ASSERT_EQ(
      0, ecdsa_sign_digest(&secp256k1, delegate_key, digest,
                           request.schema_signature.bytes, nullptr, nullptr));

  char fingerprint[METADATA_FINGERPRINT_LEN];
  signed_metadata_pubkey_fingerprint(delegate_pub, fingerprint);
  const std::string continued = addr + " to ";
  solana_frames.clear();
  display_set_dump_callback(record_solana_frame);
  clearsign_root_set_test_root(root_pub);
  check({raw, raw + size}, SOL_TX_REVIEW_OPAQUE,
        {continued, continued, addr, "Network fee up to 0.000005000 SOL", addr,
         "Described by Test " + std::string(fingerprint, 8) +
             "\ncertified by KeepKey",
         final_confirm},
        true);
  clearsign_root_set_test_root(nullptr);
  display_set_dump_callback(nullptr);

  bool wide_needed = false;
  for (unsigned page : {1, 2, 3}) {
    const auto title = name + " " + std::to_string(page) + "/3";
    const char* body = (page == 3 ? addr : continued).c_str();
    Canvas* canvas = layout_get_canvas();
    const size_t pixels = canvas->width * canvas->height;
    /* The standard title column cannot hold this title on one row. */
    layout_standard_notification(title.c_str(), body, NOTIFICATION_REQUEST);
    const std::vector<uint8_t> narrow(canvas->buffer, canvas->buffer + pixels);
    layout_standard_notification_wide_title(title.c_str(), body,
                                            NOTIFICATION_REQUEST);
    const std::vector<uint8_t> expected(canvas->buffer,
                                        canvas->buffer + pixels);
    wide_needed |= narrow != expected;
    EXPECT_TRUE(std::find(solana_frames.begin(), solana_frames.end(),
                          expected) != solana_frames.end())
        << "page " << page << " must show the full title above the body";
  }
  EXPECT_TRUE(wide_needed);
}

TEST_F(SolanaNativeReview, CertifiedLookupBudgetPrecedesConsent) {
  const auto raw = solana_unhex(kJupiterSolUsdcV0Hex);
  request.has_raw_tx = true;
  request.raw_tx.size = raw.size();
  memcpy(request.raw_tx.bytes, raw.data(), raw.size());
  request.has_clearsign_certificate = true;
  request.lut_account_count = SOL_MAX_LUT_ACCOUNTS + 1;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  kkconfirm_capture_start();
  fsm_msgSolanaSignTx(&request);
  EXPECT_TRUE(kkconfirm_capture_finish().empty());
  kkconfirm_drain();
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_STREQ("Invalid certified Solana LUT proof",
               fsm_test_lastFailureMessage());
}

TEST_F(SolanaNativeReview, InlineNewAuthorityDoesNotAcquireLookupMark) {
  std::vector<uint8_t> raw = {0x80, 1, 0, 1, 3};
  raw.insert(raw.end(), 32, 0x11);
  raw.insert(raw.end(), 32, 0x22);
  raw.insert(raw.end(), SOL_TOKEN_PROGRAM, SOL_TOKEN_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);
  raw.insert(raw.end(), {1, 2, 2, 1, 0, 35, 6, 1, 1});
  raw.insert(raw.end(), 32, 0x33);
  raw.push_back(1);
  raw.insert(raw.end(), 32, 0xcd);
  raw.insert(raw.end(), {0, 1, 0});
  request.lut_account_count = 1;
  request.lut_account[0].size = 32;
  memset(request.lut_account[0].bytes, 0x33, 32);
  check(raw, SOL_TX_REVIEW_OPAQUE,
        {"Host supplied 1 lookup table account(s). NOT verified by KeepKey.",
         "Change authority on\n" + sol_b58(raw.data() + 37),
         "Current authority\n" + payer, "Authority role: Freeze accounts",
         "New authority\n" + sol_b58(request.lut_account[0].bytes), blind,
         final_confirm});
}

TEST_F(SolanaNativeReview, OpaqueTokenReviewsAllOperands) {
  uint8_t bytes[256], data[9] = {3, 1};
  size_t size =
      build_single_instr_tx(bytes, SOL_TOKEN_PROGRAM, 3, data, sizeof(data));
  std::vector<uint8_t> raw(bytes, bytes + size);
  const size_t count = raw.size() - 14;
  raw[count] = 0x80;
  raw.insert(raw.begin() + count + 1, 2);  // compact-u16 256
  raw.insert(raw.end() - 10, 253, 1);
  // A non-minimal, but accepted, compact encoding of the data length.
  raw[raw.size() - 10] = 0x89;
  raw.insert(raw.end() - 9, 0);
  std::vector<std::string> bodies = {
      "Transfer from token account\n" + payer,
      "To token account\n" + sol_b58(bytes + 36),
      "Current authority\n" + sol_b58(bytes + 68)};
  bodies.insert(bodies.end(), 253,
                "Additional account\n" + sol_b58(bytes + 36));
  bodies.insert(
      bodies.end(),
      {"1 raw units (token and decimals not stated in this instruction)", blind,
       final_confirm});
  check(raw, SOL_TX_REVIEW_OPAQUE, bodies);
  instruction_titles(257, true);
}

TEST_F(SolanaNativeReview, PartialAtaDoesNotInventAMint) {
  const uint8_t tag = 1;
  uint8_t bytes[256];
  size_t len = build_single_instr_tx(bytes, SOL_ATA_PROGRAM, 3, &tag, 1);
  check(
      {bytes, bytes + len}, SOL_TX_REVIEW_OPAQUE,
      {"Unknown instruction to program "
       "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL. Cannot verify contents.",
       blind, final_confirm});
}

TEST_F(SolanaNativeReview, AtaReviewChangesWithRentFunder) {
  const uint8_t owner[SOL_PUBKEY_SIZE] = {0x33};
  const uint8_t mint[SOL_PUBKEY_SIZE] = {0x44};
  uint8_t ata[SOL_PUBKEY_SIZE];
  ASSERT_TRUE(
      solana_deriveAssociatedTokenAddress(owner, SOL_TOKEN_PROGRAM, mint, ata));
  std::vector<uint8_t> raw = {2, 0, 5, 8};
  raw.insert(raw.end(), 32, 0x11);  // Fee payer stays fixed.
  const size_t funder_offset = raw.size();
  raw.insert(raw.end(), 32, 0);
  raw.insert(raw.end(), ata, ata + sizeof(ata));
  raw.insert(raw.end(), owner, owner + sizeof(owner));
  raw.insert(raw.end(), mint, mint + sizeof(mint));
  raw.insert(raw.end(), SOL_SYSTEM_PROGRAM, SOL_SYSTEM_PROGRAM + 32);
  raw.insert(raw.end(), SOL_TOKEN_PROGRAM, SOL_TOKEN_PROGRAM + 32);
  raw.insert(raw.end(), SOL_ATA_PROGRAM, SOL_ATA_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);  // Recent blockhash.
  raw.insert(raw.end(), {1, 7, 6, 1, 2, 3, 4, 5, 6, 0});
  for (uint8_t funder_byte : {0x22, 0x55}) {
    SCOPED_TRACE(static_cast<unsigned>(funder_byte));
    uint8_t* funder = raw.data() + funder_offset;
    memset(funder, funder_byte, SOL_PUBKEY_SIZE);
    check(raw, SOL_TX_REVIEW_VERIFIED,
          {"Create token account\n" + sol_b58(ata),
           "For wallet owner\n" + sol_b58(owner),
           "Rent, if new, paid by\n" + sol_b58(funder), "Token mint\n" + sol_b58(mint),
           final_confirm});
    instruction_titles(4);
  }
}

TEST_F(SolanaNativeReview, UncheckedMainnetTransfer) {
  const std::string dest = "9FMfVs4rXJNiDAiVNGqRggbMGGxTF7qxKbjkwDQ316o3";
  check(solana_unhex(kUncheckedTransfer), SOL_TX_REVIEW_OPAQUE,
        {"Set compute unit limit to 8000000?",
         "Set compute unit price to 1000?", "Create token account\n" + dest,
         "For wallet owner\nBzgV3fQtas2mGfrUWgHbHozCvwdQn8dsE81ypfApdBBZ",
         "Rent, if new, paid by\n" + payer,
         "Token mint\nEs9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
         "Transfer from token "
         "account\n3UB1ZqSsue4zcKFtKaTNRXjwYNaHbGH4a6yYGKnkXHdr",
         "To token account\n" + dest, "Current authority\n" + payer,
         "126746786 raw units (token and decimals not stated in this "
         "instruction)",
         "Fee payer\n" + payer, "Max priority fee\n0.000001400 SOL", blind,
         final_confirm});
}

TEST_F(SolanaNativeReview, OpaqueLegacyFeeBeforeBlindSign) {
  std::vector<uint8_t> raw = {1, 0, 2, 5};
  raw.insert(raw.end(), 32, 0x11);  // Payer and transfer authority.
  raw.insert(raw.end(), 32, 0x22);  // Source token account.
  raw.insert(raw.end(), 32, 0x33);  // Destination token account.
  raw.insert(raw.end(), SOL_TOKEN_PROGRAM, SOL_TOKEN_PROGRAM + 32);
  raw.insert(raw.end(), SOL_COMPUTE_BUDGET_PROGRAM,
             SOL_COMPUTE_BUDGET_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);  // Recent blockhash.
  raw.insert(raw.end(), {3, 4, 0, 5, 2, 0x40, 0x0d, 0x03, 0});  // 200,000 CU
  raw.insert(raw.end(), {4, 0, 9, 3});
  put_le64(raw, 125001);                         // Micro-lamports per CU.
  raw.insert(raw.end(), {3, 3, 1, 2, 0, 9, 3});  // Unchecked SPL transfer.
  put_le64(raw, 42);
  check(
      raw, SOL_TX_REVIEW_OPAQUE,
      {"Set compute unit limit to 200000?", "Set compute unit price to 125001?",
       "Transfer from token account\n" + sol_b58(raw.data() + 36),
       "To token account\n" + sol_b58(raw.data() + 68),
       "Current authority\n" + payer,
       "42 raw units (token and decimals not stated in this instruction)",
       "Fee payer\n" + payer, "Max priority fee\n0.000025001 SOL", blind,
       final_confirm});
}

TEST_F(SolanaNativeReview, PriorityFeeUnknownWhenInstructionListExceedsLimit) {
  std::vector<uint8_t> raw = {1, 0, 2, 3};
  raw.insert(raw.end(), 32, 0x11);  // Fee payer.
  raw.insert(raw.end(), SOL_COMPUTE_BUDGET_PROGRAM,
             SOL_COMPUTE_BUDGET_PROGRAM + 32);
  raw.insert(raw.end(), SOL_MEMO_PROGRAM, SOL_MEMO_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);  // Recent blockhash.
  raw.insert(raw.end(),
             {SOL_MAX_INSTRUCTIONS + 1, 1, 0, 5, 2, 0x40, 0x0d, 0x03, 0});
  raw.insert(raw.end(), {1, 0, 9, 3});
  put_le64(raw, 125001);
  for (int i = 0; i < SOL_MAX_INSTRUCTIONS - 1; ++i) {
    raw.insert(raw.end(), {2, 0, 1, 'a'});
  }
  const std::vector<std::string> pages = {
      "Fee payer\n" + payer,
      "Priority fee could not be determined from this transaction.", blind,
      final_confirm};
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  EXPECT_EQ(0, tx.num_instructions);
  check(raw, SOL_TX_REVIEW_OPAQUE, pages);

  raw.insert(raw.begin(), 0x80);
  raw.push_back(0);  // No address table lookups.
  check(raw, SOL_TX_REVIEW_OPAQUE, pages);
}

TEST_F(SolanaNativeReview, PriorityFeeUnknownWithUnresolvedLookupOperand) {
  std::vector<uint8_t> raw = {0x80, 1, 0, 1, 2};
  raw.insert(raw.end(), 32, 0x11);  // Fee payer.
  raw.insert(raw.end(), SOL_COMPUTE_BUDGET_PROGRAM,
             SOL_COMPUTE_BUDGET_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);  // Recent blockhash.
  // The 1,400,000 CU limit references the first lookup account (index 2).
  raw.insert(raw.end(), {2, 1, 1, 2, 5, 2, 0xc0, 0x5c, 0x15, 0});
  raw.insert(raw.end(), {1, 0, 9, 3});
  put_le64(raw, 1000000);  // Micro-lamports per CU.
  raw.push_back(1);
  raw.insert(raw.end(), 32, 0xcd);   // Lookup table key.
  raw.insert(raw.end(), {0, 1, 0});  // One readonly lookup account.
  check(raw, SOL_TX_REVIEW_OPAQUE,
        {"Unknown instruction to program "
         "ComputeBudget111111111111111111111111111111. Cannot verify contents.",
         "Set compute unit price to 1000000?", "Fee payer\n" + payer,
         "Priority fee could not be determined from this transaction.", blind,
         final_confirm});
}

TEST_F(SolanaNativeReview, PriorityFeeUnknownWithWrongLengthBudgetInstruction) {
  std::vector<uint8_t> raw = {1, 0, 1, 2};
  raw.insert(raw.end(), 32, 0x11);  // Fee payer.
  raw.insert(raw.end(), SOL_COMPUTE_BUDGET_PROGRAM,
             SOL_COMPUTE_BUDGET_PROGRAM + 32);
  raw.insert(raw.end(), 32, 0xab);  // Recent blockhash.
  raw.insert(raw.end(), {2, 1, 0, 5, 2, 0xc0, 0x5c, 0x15, 0});  // 1,400,000 CU.
  raw.insert(raw.end(), {1, 0, 10, 3});
  put_le64(raw, 1000000);
  raw.push_back(0);  // Extra byte makes the price undecodable.
  check(raw, SOL_TX_REVIEW_OPAQUE,
        {"Set compute unit limit to 1400000?",
         "Unknown instruction to program "
         "ComputeBudget111111111111111111111111111111. Cannot verify contents.",
         "Fee payer\n" + payer,
         "Priority fee could not be determined from this transaction.", blind,
         final_confirm});
  EXPECT_EQ((std::vector<std::string>{"Instr 1/2", "Instr 2/2", "Fee", "Fee", "Blind Sign", "Solana"}), kkconfirm_captured_titles());
}

TEST_F(SolanaNativeReview, OpaqueV1FeeBeforeBlindSign) {
  check(
      solana_unhex(kV1ActionTransferHex), SOL_TX_REVIEW_OPAQUE,
      {"Unknown instruction to program "
       "FW6zUqn4iKRaeopwwhwsquTY6ABWLLgjxtrC3VPnaWBf. Cannot verify contents.",
       "Transfer from\n" + payer,
       "Send 0.000001064 SOL to 3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT?",
       "Fee payer\n" + payer,
       "Priority fee\n0.000000026 SOL\nCompute unit limit 251\n",
       "Loaded account data limit 1048576 bytes", blind,
       final_confirm});
  EXPECT_EQ((std::vector<std::string>{"Instr 1/2", "Instr 2/2", "Instr 2/2", "Fee",
                                      "Fee 1/2", "Fee 2/2", "Blind Sign", "Solana"}), kkconfirm_captured_titles());
}

TEST_F(SolanaNativeReview, V1SettingsShownWithoutPriorityFee) {
  const auto original = solana_unhex(kV1TransferHex);
  const std::string send =
      "Send 0.000114379 SOL to ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49?";
  for (const auto& settings : v1_settings_cases) {
    auto raw = original;
    set_v1_execution_settings(raw, kTransferConfig, settings.units,
                              settings.loaded_bytes, settings.heap_bytes);
    check(raw, SOL_TX_REVIEW_VERIFIED,
          {"Transfer from\n" + payer, send,
           "Compute unit limit " + std::to_string(settings.units) +
               "\nLoaded account data limit " +
               std::to_string(settings.loaded_bytes) + " bytes\nHeap size " +
               std::to_string(settings.heap_bytes) + " bytes",
           final_confirm});
    EXPECT_EQ((std::vector<std::string>{"Instr 1/1", "Instr 1/1", "Fee", "Solana"}), kkconfirm_captured_titles());
  }
  auto raw = original;
  raw[4] = 0;
  raw.erase(raw.begin() + kTransferConfig, raw.begin() + kTransferHeader);
  check(raw, SOL_TX_REVIEW_VERIFIED,
        {"Transfer from\n" + payer, send, final_confirm});
}

TEST_F(SolanaNativeReview, TokenAuthoritiesAndRawAmounts) {
  for (uint8_t tag : {4, 6, 7, 8, 14, 15}) {
    SCOPED_TRACE(unsigned(tag));
    std::vector<uint8_t> data = {tag, 19, 0, 0, 0, 0, 0, 0, 0};
    if (tag >= 14) data.push_back(7);
    if (tag == 6) data = {6, 3, 0};
    uint8_t bytes[512];
    size_t size = build_single_instr_tx(bytes, SOL_TOKEN_PROGRAM, 4,
                                        data.data(), data.size());
    const std::string second = sol_b58(bytes + 36);
    const std::string third = sol_b58(bytes + 68);
    const std::string fourth = sol_b58(bytes + 100);
    std::vector<std::string> pages;
    if (tag == 6) {
      pages = {"Change authority on\n" + payer, "Current authority\n" + second,
               "Additional account\n" + third,  "Additional account\n" + fourth,
               "Authority role: Close account", "Closing authority returns to owner"};
    } else {
      const bool mint = tag == 7 || tag == 14;
      const bool approve = tag == 4;
      pages = {(approve ? "Approve spending from\n"
                : mint  ? "Mint tokens from mint\n"
                        : "Burn from token account\n") +
                   payer,
               (approve ? "Delegate\n"
                : mint  ? "To token account\n"
                        : "Token mint\n") +
                   second,
               "Current authority\n" + third, "Additional account\n" + fourth,
               approve ? "19 raw units (token and decimals not stated in this "
                         "instruction)"
               : tag >= 14
                   ? "19 raw units (signed decimals: 7)"
                   : "19 raw units (decimals not stated in this instruction)"};
    }
    pages.insert(pages.end(), {blind, final_confirm});
    check({bytes, bytes + size}, SOL_TX_REVIEW_OPAQUE, pages);
    instruction_titles(tag == 6 ? 6 : 5, true);
  }
}
TEST_F(SolanaNativeReview, ReplaceAuthority) {
  std::vector<uint8_t> data = {6, 42, 1};
  data.insert(data.end(), 32, 0x41);
  uint8_t raw[256];
  size_t len = build_single_instr_tx(raw, SOL_TOKEN_PROGRAM, 2, data.data(),
                                     data.size());
  check({raw, raw + len}, SOL_TX_REVIEW_OPAQUE,
        {"Change authority on\n" + payer,
         "Current authority\n" + sol_b58(raw + 36), "Authority role: 42",
         "New authority\n" + sol_b58(data.data() + 3), blind, final_confirm});
  instruction_titles(4, true);
}

TEST_F(SolanaNativeReview, OpaqueTransferShowsDestinationAfterOwnerChange) {
  request.token_recipient_owner_count = 1;
  request.token_recipient_owner[0].size = SOL_PUBKEY_SIZE;
  auto* owner = request.token_recipient_owner[0].bytes;
  memcpy(owner, device_key, SOL_PUBKEY_SIZE);
  const uint8_t mint[SOL_PUBKEY_SIZE] = {0x33};
  uint8_t destination[SOL_PUBKEY_SIZE];
  ASSERT_TRUE(solana_deriveAssociatedTokenAddress(owner, SOL_TOKEN_PROGRAM,
                                                  mint, destination));

  std::vector<uint8_t> raw = {1, 0, 2, 5};  // Legacy, one signer, five keys.
  raw.insert(raw.end(), device_key, device_key + SOL_PUBKEY_SIZE);
  raw.insert(raw.end(), destination, destination + SOL_PUBKEY_SIZE);
  raw.insert(raw.end(), SOL_PUBKEY_SIZE, 0x44);  // Transfer source
  raw.insert(raw.end(), mint, mint + SOL_PUBKEY_SIZE);
  raw.insert(raw.end(), SOL_TOKEN_PROGRAM, SOL_TOKEN_PROGRAM + SOL_PUBKEY_SIZE);
  raw.insert(raw.end(), SOL_PUBKEY_SIZE, 0xab);         // Blockhash
  raw.insert(raw.end(), {2, 4, 2, 1, 0, 35, 6, 2, 1});  // SetAuthority (owner)
  const uint8_t new_owner[SOL_PUBKEY_SIZE] = {0x55};
  raw.insert(raw.end(), new_owner, new_owner + SOL_PUBKEY_SIZE);
  raw.insert(raw.end(), {4, 4, 2, 3, 1, 0, 10, 12});  // TransferChecked
  put_le64(raw, 42);
  raw.push_back(0);  // Decimals

  const auto pages = std::vector<std::string>{
      "Change authority on\n" + sol_b58(destination),
      "Current authority\n" + payer,
      "Authority role: Account owner",
      "New authority\n" + sol_b58(new_owner),
      "Transfer from token account\n" + sol_b58(raw.data() + 68),
      "Token mint\n" + sol_b58(mint),
      "Send 42 tokens to " + sol_b58(destination) + "?",
      blind,
      final_confirm};
  check(raw, SOL_TX_REVIEW_OPAQUE, pages);
  // The new owner does not derive this ATA. Opaque review is identical.
  memcpy(owner, new_owner, SOL_PUBKEY_SIZE);
  check(raw, SOL_TX_REVIEW_OPAQUE, pages);
}
}  // namespace

TEST_F(SolanaNativeReview, CloseAccountNamesTokenProgramAndBalanceDestination) {
  const uint8_t data[] = {9};
  for (const uint8_t* program : {SOL_TOKEN_2022_PROGRAM, SOL_TOKEN_PROGRAM}) {
    const bool token_2022 = program == SOL_TOKEN_2022_PROGRAM;
    SCOPED_TRACE(token_2022);
    uint8_t raw[256];
    const size_t size =
        build_single_instr_tx(raw, program, 3, data, sizeof(data));
    const std::string destination = sol_b58(raw + 36);
    if (token_2022) {
      // The longer heading leaves the end of the key on the next OLED page.
      constexpr size_t key_chars_on_first_page = 38;
      check({raw, raw + size}, SOL_TX_REVIEW_VERIFIED,
            {"Close Token-2022 account\nMay be a token account or a mint\n" +
                 payer.substr(0, key_chars_on_first_page),
             payer.substr(key_chars_on_first_page),
             "Send SOL balance to\n" + destination, final_confirm});
      EXPECT_EQ((std::vector<std::string>{"Instr 1/1 1/2", "Instr 1/1 2/2", "Instr 1/1", "Solana"}), kkconfirm_captured_titles());
    } else {
      check({raw, raw + size}, SOL_TX_REVIEW_VERIFIED,
            {"Close token account\n" + payer, "send balance to\n" + destination,
             final_confirm});
      instruction_titles(2);
    }
  }
}

TEST_F(SolanaNativeReview, Token2022CheckedTransferShowsSignedFee) {
  uint8_t raw[512];
  const size_t size = build_single_instr_tx(
      raw, SOL_TOKEN_2022_PROGRAM, 4, kCheckedFee, sizeof(kCheckedFee));
  request.token_recipient_owner_count = 1;
  request.token_recipient_owner[0].size = SOL_PUBKEY_SIZE;
  check({raw, raw + size}, SOL_TX_REVIEW_VERIFIED,
        {"Transfer from Token-2022 account\n" + payer,
         "Token mint\n" + sol_b58(raw + 36),
         "Not the supplied wallet's associated token account.",
         "Transfer fee 0.01 tokens\ndeducted from amount sent",
         "Token-2022: fees may reduce receipt or token code may run. "
         "The sending account is debited at most the amount shown.",
         "Send 1 tokens to " + sol_b58(raw + 68) + "?", final_confirm});
  EXPECT_EQ((std::vector<std::string>{"Instr 1/1", "Instr 1/1", "Warning",
             "Instr 1/1", "Instr 1/1", "Instr 1/1", "Solana"}),
            kkconfirm_captured_titles());
}

TEST_F(SolanaNativeReview, Token2022MainnetTransfer) {
  check(solana_unhex(kToken2022Transfer), SOL_TX_REVIEW_VERIFIED,
        {"Advance nonce account\n5SMQfNtXV4BvJKz4RT8d2q9SWXVZSLJDgxAFi42Fbjby",
         "Transfer from Token-2022 "
         "account\n5VMsz4hzdGcoAoTuUhNMV3EdaRwnovuZUvCMaiCsikjW",
         "Token mint\nENL66PGy8d8j5KNqLtCcg4uidDUac5ibt45wbjH9REzB",
         "Token-2022: fees may reduce receipt or token code may run. "
         "The sending account is debited at most the amount shown.",
         "Send 31.34 tokens to 6rNfVJPdXRHKYNxinJuEdAstsD3WL2PyN2nEgvDRv1qV?",
         "Set compute unit limit to 180000?",
         "Set compute unit price to 107000?", "Fee payer\n" + payer,
         "Max priority fee\n0.000019260 SOL", final_confirm});
}

TEST_F(SolanaNativeReview, Token2022CheckedTransferReviewsAdditionalAccounts) {
  uint8_t raw[512], data[10] = {12, 42};
  const size_t size =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 6, data, sizeof(data));
  for (uint8_t key_byte : {0x15, 0x55}) {
    memset(raw + 4 + 4 * SOL_PUBKEY_SIZE, key_byte, SOL_PUBKEY_SIZE);
    check(
        {raw, raw + size}, SOL_TX_REVIEW_OPAQUE,
        {"Transfer from Token-2022 account\n" + payer,
         "Token mint\n" + sol_b58(raw + 36),
         "Current authority\n" + sol_b58(raw + 100),
         "Additional account\n" + sol_b58(raw + 132),
         "Additional account\n" + sol_b58(raw + 164),
         "Token-2022: fees may reduce receipt or token code may run. "
         "The sending account is debited at most the amount shown.",
         "Send 42 tokens to " + sol_b58(raw + 68) + "?", blind, final_confirm});
    instruction_titles(7, true);
  }
}

TEST(Solana, Token2022BaseAndExtensionClassifications) {
  struct Case {
    std::vector<uint8_t> data;
    int accounts;
    SolanaTxReview review;
  };
  for (const Case& c : std::vector<Case>{
           {{5}, 2, SOL_TX_REVIEW_VERIFIED},
           {{9}, 3, SOL_TX_REVIEW_VERIFIED},
           {{10}, 3, SOL_TX_REVIEW_VERIFIED},
           {{11}, 3, SOL_TX_REVIEW_VERIFIED},
           {{17}, 1, SOL_TX_REVIEW_VERIFIED},
           {{26, 1, 100, 0, 0, 0, 0, 0, 0, 0, 6, 1, 0, 0, 0, 0, 0, 0, 0},
            4,
            SOL_TX_REVIEW_VERIFIED},
           {{3, 1, 0, 0, 0, 0, 0, 0, 0}, 3, SOL_TX_REVIEW_OPAQUE},
           {{12, 1, 0, 0, 0, 0, 0, 0, 0, 6}, 5, SOL_TX_REVIEW_OPAQUE},
           {{12, 1, 0, 0, 0, 0, 0, 0, 0, 6}, 3, SOL_TX_REVIEW_OPAQUE},
           {{12, 1, 0, 0, 0, 0, 0, 0, 0}, 4, SOL_TX_REVIEW_OPAQUE}}) {
    uint8_t raw[512];
    size_t len = build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, c.accounts,
                                       c.data.data(), c.data.size());
    SolanaParsedTx tx;
    EXPECT_EQ(c.review, solana_inspectTx(raw, len, &tx)) << unsigned(c.data[0]);
  }
}

TEST(Solana, CertifiedWrapRequiresSplTokenProgram) {
  const auto raw = solana_unhex(kPumpBuy8MessageHex);
  const auto blob = solana_unhex(kPumpAmmBuySchemaHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
  uint8_t idx;
  ASSERT_TRUE(
      solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
  bool sync = false, close = false;
  for (auto& ix : tx.instructions) {
    if (ix.type != SOL_INSTR_TOKEN_SYNC_NATIVE &&
        ix.type != SOL_INSTR_TOKEN_CLOSE_ACCOUNT)
      continue;
    (ix.type == SOL_INSTR_TOKEN_SYNC_NATIVE ? sync : close) = true;
    memcpy(ix.program_id, SOL_TOKEN_2022_PROGRAM, 32);
    EXPECT_FALSE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    std::vector<Screen> pages;
    EXPECT_FALSE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                          tx.accounts[0], "Test", "12345678",
                                          true, collect, &pages));
    memcpy(ix.program_id, SOL_TOKEN_PROGRAM, 32);
  }
  EXPECT_TRUE(sync);
  EXPECT_TRUE(close);
}

TEST_F(SolanaNativeReview, Token2022UsesItsOwnMintScaleAndRecipientAddress) {
  uint8_t data[] = {12, 100, 0, 0, 0, 0, 0, 0, 0, 2};
  uint8_t raw[512];
  size_t len =
      build_single_instr_tx(raw, SOL_TOKEN_2022_PROGRAM, 4, data, sizeof(data));
  const auto usdc = solana_unhex(
      "c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61");
  memcpy(raw + 36, usdc.data(), 32);
  request.token_recipient_owner_count = 1;
  request.token_recipient_owner[0].size = 32;
  auto owner = request.token_recipient_owner[0].bytes;
  memset(owner, 0x77, 32);
  ASSERT_TRUE(solana_deriveAssociatedTokenAddress(owner, SOL_TOKEN_2022_PROGRAM,
                                                  usdc.data(), raw + 68));
  check({raw, raw + len}, SOL_TX_REVIEW_VERIFIED,
        {"Transfer from Token-2022 account\n" + payer,
         "Token mint\nEPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
         "Token account derived for wallet\n" + sol_b58(owner),
         "Token-2022: fees may reduce receipt or token code may run. "
         "The sending account is debited at most the amount shown.",
         "Send 1 tokens to " + sol_b58(raw + 68) + "?", final_confirm});
  instruction_titles(5);
}

TEST(Solana, Token2022AtaDoesNotDescribeAnSplWrap) {
  const auto raw = solana_unhex(kPumpSellMessageHex);
  const auto blob = solana_unhex(kPumpAmmSellSchemaHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
  const auto& ata = tx.instructions[3];
  ASSERT_EQ(SOL_INSTR_ATA_CREATE, ata.type);
  memcpy(tx.accounts[ata.acct_indices[5]], SOL_TOKEN_2022_PROGRAM, 32);
  uint8_t idx;
  ASSERT_TRUE(
      solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
  std::vector<Screen> pages;
  ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                       tx.accounts[0], "Test", "12345678", true,
                                       collect, &pages));
  EXPECT_TRUE(std::any_of(pages.begin(), pages.end(), [](const Screen& screen) {
    return screen.body ==
           "May open your token account for "
           "mint\nSo11111111111111111111111111111111111111112"
           "\nYou pay its rent deposit if new";
  }));
}

TEST(Solana, CertifiedTokenAccountReviewShowsWhenDevicePaysRent) {
  auto raw = solana_unhex(kPumpBuy9MessageHex);
  ASSERT_EQ(1, raw[1]);
  raw[1] = 2;
  const auto blob = solana_unhex(kPumpAmmBuySchemaHex);
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));

  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(9, tx.num_instructions);
  ASSERT_EQ(SOL_INSTR_ATA_CREATE, tx.instructions[6].type);
  const size_t funder_slot = tx.instructions[6].acct_indices - raw.data();
  ASSERT_EQ(0, raw[funder_slot]);
  const std::string creates = "May open your token account for mint\n" +
                              sol_b58(tx.instructions[6].mint);

  for (uint8_t funder : {0, 1}) {
    SCOPED_TRACE(funder);
    raw[funder_slot] = funder;
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    uint8_t idx;
    ASSERT_TRUE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    std::vector<Screen> pages;
    ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                         tx.accounts[0], "Test", "12345678",
                                         true, collect, &pages));
    std::vector<std::string> effects;
    for (const auto& screen : pages) {
      if (screen.title == "Side effects") effects.push_back(screen.body);
    }
    const std::vector<std::string> expected = {
        "Opens your wSOL account if needed, then closes it: all its SOL returns to you",
        creates + (funder == 0 ? "\nYou pay its rent deposit if new" : "")};
    EXPECT_EQ(expected, effects);
  }
}

TEST(Solana, CertifiedWrapReviewFollowsCreateAndCloseOrder) {
  const auto raw = solana_unhex(kPumpSellMessageHex);
  const auto blob = solana_unhex(kPumpAmmSellSchemaHex);
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(6, tx.num_instructions);
  ASSERT_EQ(SOL_INSTR_ATA_CREATE, tx.instructions[3].type);
  ASSERT_EQ(SOL_INSTR_TOKEN_CLOSE_ACCOUNT, tx.instructions[5].type);
  const auto create = tx.instructions[3];
  const auto close = tx.instructions[5];
  const std::string account = sol_b58(create.to);
  const std::string creates = "May open your wSOL account\n" + account +
                              "\nYou pay its rent deposit if new";
  const std::string closes =
      "Closes token account\n" + account + "\nall its SOL returns to you";

  for (bool recreate : {false, true}) {
    SCOPED_TRACE(recreate ? "create, close, create" : "close, create");
    tx.instructions[3] = recreate ? create : close;
    tx.instructions[5] = recreate ? close : create;
    tx.instructions[6] = create;
    tx.num_instructions = recreate ? 7 : 6;
    uint8_t idx;
    ASSERT_TRUE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
    std::vector<Screen> pages;
    ASSERT_TRUE(solana_buildIntentReview(nullptr, &tx, &schema, idx,
                                         tx.accounts[0], "Test", "12345678",
                                         true, collect, &pages));
    std::vector<std::string> effects;
    for (const auto& screen : pages) {
      if (screen.title == "Side effects") effects.push_back(screen.body);
    }
    const std::vector<std::string> expected =
        recreate ? std::vector<std::string>{creates, closes, creates}
                 : std::vector<std::string>{closes, creates};
    EXPECT_EQ(expected, effects);
  }
}

namespace {
std::vector<uint8_t> one_instruction(const uint8_t* program, int accounts,
                                     const std::vector<uint8_t>& data) {
  uint8_t raw[640];
  size_t len =
      build_single_instr_tx(raw, program, accounts, data.data(), data.size());
  return {raw, raw + len};
}

void expect_undecoded(const std::vector<uint8_t>& raw) {
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(1, tx.num_instructions);
  EXPECT_EQ(SOL_INSTR_UNKNOWN, tx.instructions[0].type);
}

// Independent construction, including the account address, for the optional
// base signer and seed boundary cases.
std::vector<uint8_t> seeded_create(const std::string& seed,
                                   const uint8_t* owner, unsigned accounts) {
  std::vector<uint8_t> base(32, accounts == 3 ? 0x13 : 0x11);
  std::vector<uint8_t> data = {3, 0, 0, 0};
  data.insert(data.end(), base.begin(), base.end());
  put_le64(data, seed.size());
  data.insert(data.end(), seed.begin(), seed.end());
  put_le64(data, 1000000000);
  put_le64(data, 2048);
  data.insert(data.end(), owner, owner + 32);
  auto raw = one_instruction(SOL_SYSTEM_PROGRAM, accounts, data);
  if (accounts >= 2) {
    base.insert(base.end(), seed.begin(), seed.end());
    base.insert(base.end(), owner, owner + 32);
    sha256_Raw(base.data(), base.size(), raw.data() + 36);
  }
  if (accounts == 3) raw[0] = 3;
  return raw;
}
}  // namespace

TEST_F(SolanaNativeReview, MainnetCreateInitializeDelegate) {
  auto raw = solana_unhex(kSeededStake);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  ASSERT_EQ(5, tx.num_instructions);
  ASSERT_EQ(SOL_INSTR_SYSTEM_CREATE_ACCOUNT_WITH_SEED, tx.instructions[2].type);
  ASSERT_EQ(SOL_INSTR_STAKE_INITIALIZE, tx.instructions[3].type);
  ASSERT_EQ(SOL_INSTR_STAKE_DELEGATE, tx.instructions[4].type);

  // The payer is also the base. Re-key both and replace the derived address
  // with SHA256(device key || "stake:4" || Stake program), computed offline.
  const size_t base = tx.instructions[2].data - raw.data() + 4;
  memcpy(raw.data() + base, device_key, 32);
  memcpy(raw.data() + 4, device_key, 32);
  const auto derived = solana_unhex(
      "c3a12aa8d6ea92a48c63c8a4b485a8d370e3217b3ce68d4c6a1d7aa27f983d33");
  memcpy(raw.data() + 36, derived.data(), 32);
  const std::string stake = "EAf3Bg6ix4bKJtrfkQ1eHsdSRJHKqjRYr2mrK6dBEfZt";
  const std::string authority = "ABBDCfxnDHRHBezNjJeRbiYfVnAhdEsXnBbNttYsM931";
  check(raw, SOL_TX_REVIEW_VERIFIED,
        {"Set compute unit price to 350000?",
         "Set compute unit limit to 36380?",
         "Fund from\n" + payer,
         "Create account\n" + stake,
         "Base\n" + payer,
         "Seed: \"stake:4\"",
         "Fund with 2.522251548 SOL",
         "Space 200 bytes",
         "Owner program: Stake",
         "Initialize stake account\n" + stake,
         "Staker\n" + authority,
         "Withdrawer\n" + authority,
         "Lockup Unix timestamp: 0",
         "Lockup epoch: 0",
         "Lockup custodian\n" + authority,
         "Delegate stake account\n" + stake,
         "to vote account\n48Za4qpPrYz7v7aDhPhjHZwh7ahtWkye8vjqDYEUy9iV",
         "Fee payer\n" + payer,
         "Max priority fee\n0.000012733 SOL",
         final_confirm});
}

TEST_F(SolanaNativeReview, OptionalSeedBaseAndOwnerPrograms) {
  const uint8_t unknown[32] = {0x41};
  for (const auto& owner : std::vector<std::pair<const uint8_t*, std::string>>{
           {SOL_SYSTEM_PROGRAM, "Owner program: System"},
           {SOL_TOKEN_PROGRAM, "Owner program: SPL Token"},
           {SOL_TOKEN_2022_PROGRAM, "Owner program: Token-2022"},
           {unknown, "Owner program\n" + sol_b58(unknown)}}) {
    const std::string seed = owner.first == unknown ? std::string(32, '}') : "";
    auto raw = seeded_create(seed, owner.first, 3);
    check(raw, SOL_TX_REVIEW_VERIFIED,
          {"Fund from\n" + payer, "Create account\n" + sol_b58(raw.data() + 36),
           "Base\n" + sol_b58(raw.data() + 68), "Seed: \"" + seed + "\"",
           "Fund with 1.000000000 SOL", "Space 2048 bytes", owner.second,
           final_confirm});
    instruction_titles(7);
  }
}

TEST(Solana, SeededCreateRejectsSpaceAndAcceptsPrintableBounds) {
  expect_undecoded(seeded_create("a b", SOL_STAKE_PROGRAM, 2));
  expect_undecoded(seeded_create("a~b", SOL_STAKE_PROGRAM, 2));
  for (const char* seed : {"!", "}"}) {
    SCOPED_TRACE(seed);
    const auto raw = seeded_create(seed, SOL_STAKE_PROGRAM, 2);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    ASSERT_EQ(1, tx.num_instructions);
    EXPECT_EQ(SOL_INSTR_SYSTEM_CREATE_ACCOUNT_WITH_SEED,
              tx.instructions[0].type);
  }
}

TEST(Solana, SeededCreateRequiresExactSignedFields) {
  for (auto seed :
       {std::string("\x1f"), std::string("\x7f"), std::string(33, 's')})
    expect_undecoded(seeded_create(seed, SOL_STAKE_PROGRAM, 2));
  expect_undecoded(seeded_create("s", SOL_STAKE_PROGRAM, 1));
  auto valid = seeded_create("s", SOL_STAKE_PROGRAM, 3);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
            solana_inspectTx(valid.data(), valid.size(), &tx));
  const auto data = tx.instructions[0].data - valid.data();
  const auto slots = tx.instructions[0].acct_indices - valid.data();
  auto raw = valid;
  raw[36] ^= 1;  // derived address
  expect_undecoded(raw);
  raw = valid;
  raw[data] = 11;  // TransferWithSeed is a different instruction.
  expect_undecoded(raw);
  raw = valid;
  raw[data + 36 + 7] = 1;  // full u64 seed length
  expect_undecoded(raw);
  raw = valid;
  raw[data - 1]++;
  raw.push_back(0);
  expect_undecoded(raw);
  raw = valid;
  raw[data - 1] = 91;
  raw.resize(data + 91);
  expect_undecoded(raw);
  raw = valid;
  raw[slots + 2] = 0;  // optional signer does not match embedded base
  expect_undecoded(raw);
  raw = valid;
  raw[0] = 1;  // base exists but does not sign
  expect_undecoded(raw);
  raw = valid;
  raw.insert(raw.begin() + slots + 3, 0);
  ++raw[slots - 1];
  expect_undecoded(raw);
}

TEST_F(SolanaNativeReview, InitializeCheckedAndLockups) {
  auto captured = solana_unhex(kSeededStake);
  const uint8_t* rent = captured.data() + 4 + 5 * 32;
  auto checked = one_instruction(SOL_STAKE_PROGRAM, 4, {9, 0, 0, 0});
  // The withdrawer is the payer, the stake account is the fourth key.
  std::swap(checked[checked.size() - 9], checked[checked.size() - 6]);
  memcpy(checked.data() + 36, rent, 32);
  check(checked, SOL_TX_REVIEW_VERIFIED,
        {"Initialize stake account\n" + sol_b58(checked.data() + 100),
         "Staker\n" + sol_b58(checked.data() + 68), "Withdrawer\n" + payer,
         "No lockup", final_confirm});
  instruction_titles(4);
  std::vector<uint8_t> data(116, 0);
  std::fill_n(data.begin() + 4, 32, 0xab);
  std::fill_n(data.begin() + 36, 32, 0xcd);
  for (int field : {0, 68, 76, 84}) {
    auto d = data;
    if (field) d[field] = 1;
    if (field == 68) std::fill_n(d.begin() + 69, 7, 0xff);  // -255
    if (field == 76) d[83] = 1;                             // 2^56 + 1
    auto raw = one_instruction(SOL_STAKE_PROGRAM, 2, d);
    memcpy(raw.data() + 36, rent, 32);
    std::vector<std::string> screens = {
        "Initialize stake account\n" + payer,
        "Staker\n" + sol_b58(d.data() + 4),
        "Withdrawer\n" + sol_b58(d.data() + 36)};
    if (field) {
      screens.push_back(field == 68 ? "Lockup Unix timestamp: -255"
                                    : "Lockup Unix timestamp: 0");
      screens.push_back(field == 76 ? "Lockup epoch: 72057594037927937"
                                    : "Lockup epoch: 0");
      screens.push_back("Lockup custodian\n" + sol_b58(d.data() + 84));
    } else
      screens.push_back("No lockup");
    screens.push_back(final_confirm);
    check(raw, SOL_TX_REVIEW_VERIFIED, screens);
    instruction_titles(screens.size() - 1);
  }
}

TEST(Solana, StakeInitializeRequiresCanonicalLayout) {
  const auto captured = solana_unhex(kSeededStake);
  for (uint8_t tag : {0, 9}) {
    const int size = tag == 0 ? 116 : 4;
    const int count = tag == 0 ? 2 : 4;
    for (auto shape : std::vector<std::pair<int, int>>{{size - 1, count},
                                                       {size + 1, count},
                                                       {size, count - 1},
                                                       {size, count}}) {
      std::vector<uint8_t> data(shape.first, 0);
      data[0] = tag;
      auto raw = one_instruction(SOL_STAKE_PROGRAM, shape.second, data);
      const bool canonical = shape.first == size && shape.second == count;
      if (shape.second >= 2 && !canonical)
        memcpy(raw.data() + 36, captured.data() + 4 + 5 * 32, 32);
      if (tag == 9 && shape.second >= 4) raw[0] = 4;
      expect_undecoded(raw);
      if (canonical && tag == 9) {
        memcpy(raw.data() + 36, captured.data() + 4 + 5 * 32, 32);
        raw[0] = 1;
        expect_undecoded(raw);
      }
    }
  }
}

TEST(Solana, StakeSetupCannotAccompanyCertifiedSchema) {
  const auto raw = solana_unhex(kPumpSellMessageHex);
  const auto blob = solana_unhex(kPumpAmmSellSchemaHex);
  SolanaParsedTx tx;
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTx(raw.data(), raw.size(), &tx));
  SolanaInstrSchema schema;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &schema));
  uint8_t idx;
  ASSERT_TRUE(
      solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
  for (auto type :
       {SOL_INSTR_SYSTEM_CREATE_ACCOUNT_WITH_SEED, SOL_INSTR_STAKE_INITIALIZE,
        SOL_INSTR_STAKE_INITIALIZE_CHECKED}) {
    tx.instructions[0].type = type;
    EXPECT_FALSE(
        solana_schemaAppliesCertified(&schema, &tx, tx.accounts[0], &idx));
  }
}

TEST_F(SolanaNativeReview, SignedStakeAuthoritiesKeepTheirProvenance) {
  const auto captured = solana_unhex(kSeededStake);
  std::vector<uint8_t> data(116, 0x33);
  std::fill_n(data.begin(), 4, 0);
  std::fill_n(data.begin() + 68, 16, 0);
  auto raw = one_instruction(SOL_STAKE_PROGRAM, 2, data);
  memcpy(raw.data() + 36, captured.data() + 4 + 5 * 32, 32);
  raw.insert(raw.begin(), 0x80);
  raw.push_back(1);
  raw.insert(raw.end(), 32, 0xcd);
  raw.insert(raw.end(), {0, 1, 0});
  request.lut_account_count = 1;
  request.lut_account[0].size = 32;
  memset(request.lut_account[0].bytes, 0x33, 32);
  const auto key = sol_b58(request.lut_account[0].bytes);
  check(raw, SOL_TX_REVIEW_OPAQUE,
        {"Host supplied 1 lookup table account(s). NOT verified by KeepKey.",
         "Initialize stake account\n" + payer, "Staker\n" + key,
         "Withdrawer\n" + key, "Lockup Unix timestamp: 0", "Lockup epoch: 0",
         "Lockup custodian\n" + key, blind, final_confirm});
}
