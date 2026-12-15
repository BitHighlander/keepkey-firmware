#ifndef KEEPKEY_FIRMWARE_SOLANA_JUPITER_H
#define KEEPKEY_FIRMWARE_SOLANA_JUPITER_H

#include "keepkey/firmware/solana.h"

typedef struct {
  const char* title;
  char terms[160];
  char confirmation[48];
  char consent[160];
} SolanaJupiterReview;

/* For a standard-path single signing request with the result of inspecting
 * this same message. On false keep the existing review. */
bool solana_jupiterReview(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                          const uint8_t signer[32], SolanaJupiterReview* pages);

#endif
