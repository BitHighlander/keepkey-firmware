extern "C" {
#include "keepkey/firmware/solana.h"
}

#include "fuzz_check.h"

// Input: one byte N, then N 32-byte host-resolved lookup-table keys
// (SolanaSignTx.lut_account), then the message (SolanaSignTx.raw_tx).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  const size_t num_keys = data[0];
  if (size - 1 < num_keys * SOL_PUBKEY_SIZE) return 0;
  const uint8_t* keys = data + 1;
  const uint8_t* raw = keys + num_keys * SOL_PUBKEY_SIZE;
  const size_t raw_len = size - 1 - num_keys * SOL_PUBKEY_SIZE;

  SolanaParsedTx tx;
  const SolanaTxReview review = solana_inspectTxWithHostLut(
      raw, raw_len, keys, SOL_PUBKEY_SIZE, num_keys, &tx);
  // The host's word is never verification.
  fuzz_check(review != SOL_TX_REVIEW_VERIFIED);
  if (review == SOL_TX_REVIEW_MALFORMED) return 0;
  fuzz_check(review == SOL_TX_REVIEW_OPAQUE);

  // Every key the host sent is loaded after the static keys, in order, and is
  // the only kind of key solana_isHostLutKey marks.
  fuzz_check(tx.lut_unverified && num_keys > 0);
  fuzz_check(tx.num_accounts <= SOL_MAX_ACCOUNTS &&
             tx.num_static_accounts + num_keys == tx.num_accounts);
  for (uint8_t i = 0; i < tx.num_accounts; i++) {
    const bool host = i >= tx.num_static_accounts;
    fuzz_check(solana_isHostLutKey(&tx, tx.accounts[i]) == host);
    if (host) {
      const uint8_t* sent =
          keys + (i - tx.num_static_accounts) * SOL_PUBKEY_SIZE;
      for (size_t b = 0; b < SOL_PUBKEY_SIZE; b++)
        fuzz_check(tx.accounts[i][b] == sent[b]);
    }
  }

  fuzz_check(tx.num_instructions <= SOL_MAX_INSTRUCTIONS);
  for (uint8_t i = 0; i < tx.num_instructions; i++) {
    const SolanaParsedInstruction* ix = &tx.instructions[i];
    fuzz_check_slice(raw, raw_len, ix->data, ix->data_len);
    fuzz_check_slice(raw, raw_len, ix->acct_indices, ix->num_acct_indices);
    if (ix->external) continue;
    // Solana only invokes a static program id, never a lookup-table key.
    fuzz_check(!solana_isHostLutKey(&tx, ix->program_id));
    for (uint8_t k = 0; k < ix->num_acct_indices; k++)
      fuzz_check(ix->acct_indices[k] < tx.num_accounts);
  }

  fuzz_check(tx.num_required_sigs <= tx.num_static_accounts);
  for (uint8_t i = 0; i < tx.num_required_sigs; i++)
    fuzz_check(solana_signerInTx(tx.accounts[i], &tx));
  return 0;
}
