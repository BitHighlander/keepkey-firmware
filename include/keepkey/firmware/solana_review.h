#ifndef KEEPKEY_FIRMWARE_SOLANA_REVIEW_H
#define KEEPKEY_FIRMWARE_SOLANA_REVIEW_H

#include "keepkey/firmware/solana.h"

#define SOLANA_REVIEW_TIMEOUT_MS 30000u

/* Call only after the regular signer and (when present) root certificate,
 * schema and transaction-bound LUT checks. No host-supplied offsets. */
bool solana_review_commitment(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                              SolanaTxReview review, bool certified,
                              bool compact, const uint8_t signer[32],
                              const uint8_t genesis[32], uint8_t digest[32]);

/* The one volatile continuation. Neither the message nor a key is retained. */
/* A transport change must also stop Start before a challenge exists and
 * interrupt a blocked Finish after the challenge has been consumed. */
void solana_review_begin_handler(void);
void solana_review_end_handler(void);
void solana_review_interrupt(void);
bool solana_review_interrupted(void);
bool solana_review_take_redraw(void);
void solana_review_abort(void);
bool solana_review_active(void);
bool solana_review_expire(uint32_t now);
bool solana_review_arm(const uint8_t digest[32], const uint8_t challenge[32],
                       const uint8_t blockhash[32], uint32_t now);
bool solana_review_take(const uint8_t* challenge, size_t len, uint32_t now);
bool solana_review_matches(const uint8_t digest[32],
                           const uint8_t blockhash[32], uint32_t now);

#endif
