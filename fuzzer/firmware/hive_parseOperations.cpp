extern "C" {
#include "keepkey/firmware/hive.h"
}

#include "fuzz_check.h"

#include <string.h>

// Input: a host-serialized Hive transaction (HiveSignOperations.serialized_tx).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  HiveParsedTx tx;
  if (hive_parseOperations(data, size, &tx) != NULL) return 0;

  fuzz_check(tx.num_ops >= 1 && tx.num_ops <= HIVE_MAX_TX_OPS);
  for (uint8_t i = 0; i < tx.num_ops; i++) {
    const HiveTxOp* op = &tx.ops[i];
    fuzz_check_slice(data, size, op->acct, op->acct_len);
    fuzz_check_slice(data, size, op->target, op->target_len);
    fuzz_check_slice(data, size, op->detail, op->detail_len);
    fuzz_check_slice(data, size, op->parent_author, op->parent_author_len);
    fuzz_check_slice(data, size, op->parent_permlink, op->parent_permlink_len);
    fuzz_check_slice(data, size, op->permlink, op->permlink_len);
    fuzz_check_slice(data, size, op->json_metadata, op->json_metadata_len);

    fuzz_check(op->n_auths <= HIVE_MAX_CUSTOM_JSON_AUTHS);
    for (uint8_t k = 0; k < op->n_auths; k++)
      fuzz_check_slice(data, size, op->auth_acct[k], op->auth_acct_len[k]);

    fuzz_check(op->n_assets <= HIVE_MAX_OP_ASSETS);
    for (uint8_t k = 0; k < op->n_assets; k++) {
      fuzz_check_slice(data, size, op->assets[k], HIVE_ASSET_LEN);
      // The accessors' contract: a validated, NUL-terminated display symbol.
      fuzz_check(strlen(hive_assetSymbol(op->assets[k])) <= 5);
      (void)hive_assetAmount(op->assets[k]);
      (void)hive_assetPrecision(op->assets[k]);
    }

    fuzz_check(op->n_benef <= HIVE_MAX_BENEFICIARIES);
    for (uint8_t k = 0; k < op->n_benef; k++)
      fuzz_check_slice(data, size, op->benef_acct[k], op->benef_acct_len[k]);
  }
  return 0;
}
