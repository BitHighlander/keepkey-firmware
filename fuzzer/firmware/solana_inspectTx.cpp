extern "C" {
#include "keepkey/firmware/solana.h"
}

#include "fuzz_check.h"

// Input: a Solana message or unsigned transaction (SolanaSignTx.raw_tx).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  SolanaParsedTx tx;
  const SolanaTxReview review = solana_inspectTx(data, size, &tx);
  if (review == SOL_TX_REVIEW_MALFORMED) return 0;
  fuzz_check(review == SOL_TX_REVIEW_OPAQUE ||
             review == SOL_TX_REVIEW_VERIFIED);

  fuzz_check(tx.num_static_accounts <= tx.num_accounts &&
             tx.num_accounts <= SOL_MAX_ACCOUNTS);
  // No lookup keys were supplied, so every loaded key is a static one.
  fuzz_check(tx.num_static_accounts == tx.num_accounts && !tx.lut_unverified);
  fuzz_check(tx.num_instructions <= SOL_MAX_INSTRUCTIONS);
  if (review == SOL_TX_REVIEW_VERIFIED)
    fuzz_check(tx.num_instructions > 0 && !tx.has_lookup_tables);

  for (uint8_t i = 0; i < tx.num_instructions; i++) {
    const SolanaParsedInstruction* ix = &tx.instructions[i];
    fuzz_check_slice(data, size, ix->data, ix->data_len);
    fuzz_check_slice(data, size, ix->acct_indices, ix->num_acct_indices);
    if (review == SOL_TX_REVIEW_VERIFIED) fuzz_check(!ix->external);
    if (ix->external) continue;
    for (uint8_t k = 0; k < ix->num_acct_indices; k++)
      fuzz_check(ix->acct_indices[k] < tx.num_accounts);
  }

  // The fsm requires the derived key to be a signer: every signer key loaded.
  fuzz_check(tx.num_required_sigs <= tx.num_accounts);
  for (uint8_t i = 0; i < tx.num_required_sigs; i++)
    fuzz_check(solana_signerInTx(tx.accounts[i], &tx));
  return 0;
}
