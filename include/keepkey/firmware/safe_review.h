#ifndef KEEPKEY_FIRMWARE_SAFE_REVIEW_H
#define KEEPKEY_FIRMWARE_SAFE_REVIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "trezor/crypto/sha3.h"

/* ── Safe's own libraries ─────────────────────────────────────────────
 * The contracts Safe{Wallet} delegatecalls, at their deployed addresses on
 * each chain. A delegatecall to any other address keeps the full-authority
 * warning. */
enum {
  SAFE_LIB_NONE,
  SAFE_LIB_MULTISEND, /* MultiSend and MultiSendCallOnly */
  SAFE_LIB_MIGRATION,
  SAFE_LIB_TO_L2_SETUP,
  SAFE_LIB_TO_L2_MIGRATION,
  SAFE_ARG_L2_SINGLETON, /* never a delegatecall target: arguments only */
  SAFE_ARG_HANDLER,
};

uint8_t safe_contract_on(const uint8_t* address, uint64_t chain);
uint8_t safe_library_call(uint64_t chain, const uint8_t* data, size_t len);
bool safe_migration_call(const uint8_t* data, size_t len);
uint8_t safe_exec_words(const uint8_t selector[4]);

/* Including the leaf. The plan records one bit per depth per first action.
 * A larger batch is reviewed as one opaque call, never as a prefix. */
#define SAFE_REVIEW_DEPTH 6u
#define SAFE_REVIEW_MAX_ACTIONS 255u

typedef enum {
  SAFE_UNKNOWN,
  SAFE_SEND,
  SAFE_CANCEL,
  SAFE_TRANSFER,
  SAFE_TRANSFER_FROM,
  SAFE_APPROVE,
  SAFE_INCREASE,
  SAFE_DECREASE,
  SAFE_INCREASE_APPROVAL,
  SAFE_PERMIT2,
  SAFE_OPERATOR,
  SAFE_NFT,
  SAFE_DEPOSIT,
  SAFE_WITHDRAW,
  SAFE_ADD_OWNER,
  SAFE_REMOVE_OWNER,
  SAFE_SWAP_OWNER,
  SAFE_THRESHOLD,
  SAFE_ENABLE,
  SAFE_DISABLE,
  SAFE_GUARD,
  SAFE_MODULE_GUARD,
  SAFE_FALLBACK,
  SAFE_APPROVE_HASH,
  SAFE_MIGRATION,
  SAFE_SETUP,
  SAFE_MIGRATE,
  SAFE_CONTAINER,  /* canonical wrapper head, before its children */
  SAFE_SIGNATURES, /* nonempty exec signatures, after its children */
} SafeActionKind;

/* Valid only within emit(). data includes the selector: the entire fixed
 * call, the head through the dynamic length for a container, or at least
 * min(length,4) bytes for an unknown. hash covers all length bytes of an
 * unknown or of the signatures (data == NULL for signatures). */
typedef struct {
  SafeActionKind kind;
  const uint8_t *actor, *to, *value, *data;
  uint8_t hash[32];
  uint32_t length;
  uint8_t operation;
  uint8_t index; /* 1-based, containers don't consume an action */
  uint8_t depth;
  uint8_t words; /* validated head size for SAFE_CONTAINER */
} SafeAction;

typedef struct {
  bool (*emit)(void* ctx, const SafeAction* action);
  bool (*known_token)(void* ctx, const uint8_t token[20]);
  void* ctx;
} SafeReviewCallbacks;

typedef struct {
  const uint8_t* actor;
  uint8_t to[20], value[32];
  uint32_t start, end, content_end;
  uint8_t operation, words, first;
} SafeReviewFrame;

typedef struct {
  struct {
    uint32_t length;
    uint8_t count, operation;
    uint8_t opaque[SAFE_REVIEW_MAX_ACTIONS];
  } plan;
  const SafeReviewCallbacks* callbacks;
  uint64_t chain;
  uint32_t pos, stop;
  uint16_t captured;
  uint8_t phase, depth, actions;
  SafeReviewFrame frames[SAFE_REVIEW_DEPTH];
  uint8_t head[4 + 11 * 32]; /* execTransaction head and data length */
  SHA3_CTX hash;
} SafeReview;

/* Feed data twice, with the same SafeReview. First pass: callbacks == NULL,
 * finish takes the operation (it follows data) and publishes plan.count.
 * Second: supply callbacks and recheck operation, length and action count.
 * The caller also checks the full signed message hash before signing.
 * safe and callbacks must remain live through finish. */
bool safe_review_begin(SafeReview* review, const SafeReviewCallbacks* callbacks,
                       uint64_t chain, const uint8_t safe[20],
                       const uint8_t to[20], const uint8_t value[32],
                       uint32_t length);
bool safe_review_feed(SafeReview* review, const uint8_t* bytes, size_t length);
bool safe_review_finish(SafeReview* review, uint8_t operation);

#endif
