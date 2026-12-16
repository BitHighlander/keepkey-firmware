#ifndef KEEPKEY_FIRMWARE_NEAR_DEPOSIT_H
#define KEEPKEY_FIRMWARE_NEAR_DEPOSIT_H

#include "messages-ethereum.pb.h"
#include <stdbool.h>
#include <stdint.h>

/* All values are computed from a verified quote or the exact Ethereum
 * payment. Never retain this record beyond the current dispatch. */
typedef struct {
  uint8_t deposit[20], payment_hash[32];
  uint64_t amount_in, minimum, max_fee, nonce, refund_fee, withdraw_fee;
  char deadline[25], inactive[25], issued[25];
  bool token_in, has_refund_fee, has_withdraw_fee;
} NearDepositReview;

bool near_deposit_supported(const EthereumSignNearDeposit* request);
bool near_deposit_verify(const EthereumSignNearDeposit* request,
                         const uint8_t account[20], NearDepositReview* out);
bool near_deposit_confirm(const NearDepositReview* v, const EthereumSignTx* tx);

#endif
