#ifndef KEEPKEY_FIRMWARE_SOLANA_SWAP_H
#define KEEPKEY_FIRMWARE_SOLANA_SWAP_H

#include "keepkey/firmware/solana.h"

extern const uint8_t SOL_WSOL_MINT[32];

typedef struct {
  const char* title;
  char terms[160];
  char confirmation[48];
  char consent[160];
} SolanaSwapReview;

/* Check both pages before showing either. */
bool solana_swapReviewFits(const SolanaSwapReview* pages);

/* Only for a single, already certified schema at instruction zero. The
 * caller has checked the device signer, derivation path and certificate.
 * A false result always leaves the full existing review in force. */
bool solana_raydiumReview(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                          const uint8_t* genesis, const char* alias,
                          const char* fp, SolanaSwapReview* pages);

/* For a standard-path single signing request with the result of inspecting
 * this same message. On false keep the existing review. */
bool solana_jupiterReview(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                          const uint8_t signer[32], SolanaSwapReview* pages);

#endif
