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
  SAFE_ARG_SINGLETON,
};

uint8_t safe_contract_on(const uint8_t* address, uint64_t chain);
uint8_t safe_library_call(uint64_t chain, const uint8_t* data, size_t len);
bool safe_migration_call(const uint8_t* data, size_t len);
uint8_t safe_exec_words(const uint8_t selector[4]);
/* True only for execTransaction, which only a Safe has. Delay and Roles also
 * have execTransactionFromModule, so its callee need not be the Safe. */
bool safe_exec_actor(const uint8_t selector[4]);
bool safe_wallet_call(const uint8_t* selector, uint32_t length,
                      size_t available);

/* Including the leaf. The plan records one bit per depth per first action.
 * A larger batch is reviewed as one opaque call, never as a prefix. */
#define SAFE_REVIEW_DEPTH 6u
#define SAFE_REVIEW_MAX_ACTIONS 255u
/* 132-byte factory prefix + setup selector, eight words and owner count. */
#define SAFE_CREATION_HEAD 424u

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
  SAFE_DOMAIN_VERIFIER,
  SAFE_COW_ORDER,
  SAFE_VAULT_DEPOSIT,
  SAFE_VAULT_MINT,
  SAFE_VAULT_WITHDRAW,
  SAFE_VAULT_REDEEM,
  SAFE_ASSIGN_ROLES,
  SAFE_SCOPE_TARGET,
  SAFE_ALLOW_TARGET,
  SAFE_REVOKE_TARGET,
  SAFE_ALLOW_FUNCTION,
  SAFE_REVOKE_FUNCTION,
  SAFE_UNWRAPPER,
  SAFE_DEFAULT_ROLE,
  SAFE_ALLOWANCE,
  SAFE_SCOPE_FUNCTION,
  SAFE_LIMITS_HIDDEN,
  SAFE_MIGRATION,
  SAFE_SETUP,
  SAFE_MIGRATE,
  SAFE_CREATE, /* one leaf; followed by OWNERs and CONFIGURATION */
  SAFE_OWNER,
  SAFE_CONFIGURATION,
  SAFE_CONTAINER,  /* canonical wrapper head, before its children */
  SAFE_SIGNATURES, /* length only, after the exec's children */
  SAFE_NEW_MODULE, /* Zodiac factory, with owner, avatar and target */
  SAFE_ERC1155,
} SafeActionKind;

/* Classification only. Display still requires a complete canonical call. */
SafeActionKind safe_fixed_selector(const uint8_t selector[4]);
uint8_t safe_vault_words(const uint8_t selector[4]);

/* A condition array arrives in breadth-first order. Keep only the fields
 * needed for review, never the array or any of its ABI padding. */
typedef struct {
  uint16_t size; /* expected tuple offset until the tuple arrives */
  uint8_t parent, depth, type, op;
} SafeCondition;

#define SAFE_MAX_CONDITIONS 32
#define SAFE_MAX_ROLES 16
typedef struct {
  union {
    SafeCondition nodes[SAFE_MAX_CONDITIONS];
    uint8_t enabled[SAFE_MAX_ROLES];
  };
  uint8_t values[SAFE_MAX_ROLES * 32]; /* comparison bytes or role keys */
  uint16_t used, remaining;
  uint8_t count, index, part;
} SafeRules;

/* The arrays are separate on the wire. Keep complete pairs in the same
 * storage used for role conditions. Validate every word beyond the limit. */
#define SAFE_MAX_ITEMS 11u
typedef struct {
  uint32_t count, size;
  uint8_t pair[SAFE_MAX_ITEMS][2][32];
} SafeItems;

/* Valid only within emit(). data includes the selector: the entire fixed
 * call, the head through the dynamic length for a container, or at least
 * min(length,4) bytes for an unknown. hash covers all length bytes of an
 * unknown (data == NULL for signatures). A zero index means a streamed
 * wrapper proved malformed: withdraw the preview and show the WHOLE call. */
typedef struct {
  SafeActionKind kind;
  const uint8_t *actor, *to, *value, *data;
  union {
    const SafeRules* rules; /* assignRoles or a fully checked scopeFunction */
    const SafeItems* items;
  };
  uint8_t hash[32];
  uint32_t length;
  /* Creation: after the head, the current owner word or up to 36 bytes of
   * setup data. number is the owner index or the setup data byte length. */
  uint32_t number;
  uint8_t operation;
  uint8_t index; /* 1-based, containers don't consume an action */
  uint8_t depth;
  uint8_t words; /* validated head size for SAFE_CONTAINER */
  bool from_safe;
  bool too_deep; /* a wrapper at the last available frame */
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
  bool from_safe;
} SafeReviewFrame;

typedef struct {
  struct {
    uint32_t length;
    uint8_t count, operation;
    bool too_many;
    union {
      uint8_t opaque[SAFE_REVIEW_MAX_ACTIONS]; /* two walks */
      uint8_t prefix[132]; /* one walk: selector through operation */
    };
  } plan;
  const SafeReviewCallbacks* callbacks;
  uint64_t chain;
  uint32_t pos, stop;
  uint16_t captured;
  uint8_t phase, depth, actions;
  bool too_deep;
  SafeReviewFrame frames[SAFE_REVIEW_DEPTH];
  uint8_t head[SAFE_CREATION_HEAD + 36];
  union {
    SafeRules rules;
    SafeItems items;
  };
  SafeActionKind kind;
  SHA3_CTX hash;
  SHA3_CTX* whole; /* on-chain stream only, independent of leaf hashes */
} SafeReview;

/* Feed data twice, with the same SafeReview. First pass: callbacks == NULL,
 * finish takes the operation (it follows data) and publishes plan.count.
 * Second: supply callbacks and recheck operation, length and action count.
 * The caller also checks the full signed message hash before signing.
 * safe and callbacks must remain live through finish. */
bool safe_review_begin(SafeReview* r, const SafeReviewCallbacks* cb,
                       uint64_t chain, const uint8_t safe[20],
                       const uint8_t to[20], const uint8_t value[32],
                       uint32_t length);
bool safe_review_feed(SafeReview* r, const uint8_t* bytes, size_t length);
bool safe_review_finish(SafeReview* r, uint8_t operation);

/* On-chain CALL. Count locally if the whole call is already in memory.
 * Otherwise consume once, hashing even a malformed suffix. As with begin,
 * feed ALL bytes, including the initial chunk, and finish with operation 0. */
bool safe_review_call_begin(SafeReview* r, const SafeReviewCallbacks* cb,
                            uint64_t chain, const uint8_t to[20],
                            const uint8_t value[32], uint32_t length,
                            const uint8_t* initial, size_t size,
                            SHA3_CTX* whole);

/* Validate the outer execute or executeBatch and replay its actions. */
bool safe_review_account(SafeReview* r, const SafeReviewCallbacks* cb,
                         uint64_t chain, const uint8_t sender[20],
                         const uint8_t* data, uint32_t len);

#endif
