#include "keepkey/firmware/solana_review.h"

#include "trezor/crypto/memzero.h"
#include "trezor/crypto/sha2.h"

#include <string.h>

static const uint8_t zero[32] = {0};

static bool eligible(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                     SolanaTxReview review, bool certified) {
  /* No opaque or runtime fallback, including unused metadata. A certified
   * program may itself be unknown to the native parser. Its LUTs, if any,
   * must ALL have been resolved with a proof on this pass. */
  if (tx->is_v1 || !msg->has_raw_tx || msg->raw_tx.size < 5 ||
      msg->raw_tx.size > 1232 - 65 || tx->num_required_sigs != 1 ||
      tx->num_readonly_signed || !tx->num_static_accounts ||
      !tx->num_instructions || tx->has_lookup_tables || tx->lut_unverified ||
      review == SOL_TX_REVIEW_MALFORMED ||
      certified != msg->has_clearsign_certificate) {
    return false;
  }
  if (!certified &&
      (review != SOL_TX_REVIEW_VERIFIED || msg->has_schema_payload ||
       msg->has_schema_signature || msg->has_schema_signer_key_id ||
       msg->lut_account_count || msg->has_lut_signature ||
       msg->has_lut_signer_key_id || tx->has_address_lookups)) {
    return false;
  }
  if (certified &&
      (!msg->has_schema_payload || !msg->has_schema_signature ||
       (!tx->has_address_lookups &&
        (msg->lut_account_count || msg->has_lut_signature ||
         msg->has_lut_signer_key_id)) ||
       !msg->has_schema_signer_key_id ||
       msg->schema_signer_key_id != METADATA_KEYID_DELEGATE ||
       (tx->has_address_lookups &&
        (!msg->has_lut_signature || msg->lut_signature.size != 64 ||
         !msg->has_lut_signer_key_id ||
         msg->lut_signer_key_id != METADATA_KEYID_DELEGATE ||
         !msg->lut_account_count ||
         msg->lut_account_count > SOL_MAX_LUT_ACCOUNTS ||
         msg->lut_account_count != tx->num_loaded_accounts)))) {
    return false;
  }
  for (size_t i = 0; i < msg->token_info_count; i++) {
    const SolanaTokenInfo* ti = &msg->token_info[i];
    if ((ti->has_signature || ti->has_signer_key_id) &&
        (!certified || !ti->has_signature || !ti->has_signer_key_id ||
         ti->signer_key_id != METADATA_KEYID_DELEGATE)) {
      return false;
    }
  }
  for (size_t i = 0; i < tx->num_instructions; i++) {
    const SolanaParsedInstruction* ix = &tx->instructions[i];
    /* Check the actual opcode, even for a certified schema over a System
     * instruction that the native parser classified as unknown. */
    if (!memcmp(ix->program_id, SOL_SYSTEM_PROGRAM, 32) && ix->data_len >= 4 &&
        !ix->data[1] && !ix->data[2] && !ix->data[3] &&
        ((ix->data[0] >= SOL_SYS_ADVANCE_NONCE &&
          ix->data[0] <= SOL_SYS_AUTHORIZE_NONCE) ||
         ix->data[0] == 12 /* UpgradeNonceAccount */)) {
      return false;
    }
  }
  return true;
}

bool solana_review_commitment(const SolanaSignTx* msg, const SolanaParsedTx* tx,
                              SolanaTxReview review, bool certified,
                              bool compact, const uint8_t signer[32],
                              const uint8_t genesis[32], uint8_t digest[32]) {
  if (!eligible(msg, tx, review, certified) || !memcmp(genesis, zero, 32) ||
      memcmp(signer, tx->accounts[0], 32)) {
    return false;
  }
  /* One signature and <=64 static keys imply a one-byte canonical shortvec.
   * Do not accept a signature wrapper or a future message version. */
  const uint8_t* raw = msg->raw_tx.bytes;
  const size_t prefix = raw[0] == SOL_VERSION_FLAG ? 1 : 0;
  const size_t hash = prefix + 4 + 32u * tx->num_static_accounts;
  if (raw[prefix] != 1 || raw[prefix + 3] != tx->num_static_accounts ||
      hash + 32 >= msg->raw_tx.size ||
      memcmp(raw + hash, tx->recent_blockhash, 32)) {
    return false;
  }

  /* This is a same-boot, same-firmware comparison. The transport zeroes the
   * full decode buffer before each request and nanopb uses fixed fields only.
   * Commit to their entire object representation, including presence flags,
   * lengths, counters, path, ordered LUT keys and all certified metadata.
   * Exclude precisely the parsed blockhash and the 64-byte proof recomputed
   * over it. Never modify the buffer that will be signed or copy it to stack.
   */
  static const uint8_t tag[] = "KeepKeySolanaReview/1";
  const uint8_t* bytes = (const uint8_t*)msg;
  const size_t start = offsetof(SolanaSignTx, raw_tx.bytes) + hash;
  const size_t proof = offsetof(SolanaSignTx, lut_signature.bytes);
  _Static_assert(
      offsetof(SolanaSignTx, raw_tx.bytes) + sizeof(msg->raw_tx.bytes) <=
          offsetof(SolanaSignTx, lut_signature.bytes),
      "review commitment requires the LUT signature after raw_tx");
  SHA256_CTX ctx;
  sha256_Init(&ctx);
  sha256_Update(&ctx, tag, sizeof(tag) - 1);
  /* Start must never skip disclosures that Finish expects it to have shown. */
  const uint8_t mode = compact ? 1 : 0;
  sha256_Update(&ctx, &mode, 1);
  sha256_Update(&ctx, genesis, 32);
  sha256_Update(&ctx, signer, 32);
  sha256_Update(&ctx, bytes, start);
  sha256_Update(&ctx, zero, 32);
  sha256_Update(&ctx, bytes + start + 32, proof - start - 32);
  const size_t tail = proof + (certified && tx->has_address_lookups ? 64u : 0u);
  sha256_Update(&ctx, bytes + tail, sizeof(*msg) - tail);
  sha256_Final(&ctx, digest);
  memzero(&ctx, sizeof(ctx));
  return true;
}

static struct {
  enum { IDLE, WAITING, FINISHING } phase;
  uint32_t started;
  uint8_t digest[32];
  uint8_t challenge[32];
  uint8_t blockhash[32];
} pending;

/* USB is polled inside confirmation waits. Keep interruption separate from
 * the pending challenge so erasing the latter cannot resume a prompt. */
static bool in_handler;
static bool interrupted;
static bool redraw;

void solana_review_begin_handler(void) {
  interrupted = false;
  in_handler = true;
}

void solana_review_end_handler(void) {
  in_handler = false;
  interrupted = false;
}

bool solana_review_interrupted(void) { return interrupted; }

void solana_review_interrupt(void) {
  if (in_handler) interrupted = true;
  if (pending.phase == WAITING && !in_handler) redraw = true;
  solana_review_abort();
}

bool solana_review_take_redraw(void) {
  const bool requested = redraw;
  redraw = false;
  return requested;
}

void solana_review_abort(void) { memzero(&pending, sizeof(pending)); }

bool solana_review_active(void) { return pending.phase != IDLE; }

bool solana_review_expire(uint32_t now) {
  if (solana_review_active() &&
      now - pending.started >= SOLANA_REVIEW_TIMEOUT_MS) {
    solana_review_abort();
    return true;
  }
  return false;
}

bool solana_review_arm(const uint8_t digest[32], const uint8_t challenge[32],
                       const uint8_t blockhash[32], uint32_t now) {
  solana_review_abort();
  if (interrupted || !memcmp(challenge, zero, 32)) return false;
  memcpy(pending.digest, digest, 32);
  memcpy(pending.challenge, challenge, 32);
  memcpy(pending.blockhash, blockhash, 32);
  /* The new progress screen supersedes any queued home redraw from an
   * earlier interrupted refresh. Do not defer this review's expiry tick. */
  redraw = false;
  pending.started = now;
  pending.phase = WAITING;
  return true;
}

bool solana_review_take(const uint8_t* challenge, size_t len, uint32_t now) {
  if (pending.phase != WAITING || solana_review_expire(now) || len != 32 ||
      memcmp(pending.challenge, challenge, 32)) {
    solana_review_abort();
    return false;
  }
  memzero(pending.challenge, sizeof(pending.challenge));
  pending.phase = FINISHING;
  return true;
}

bool solana_review_matches(const uint8_t digest[32],
                           const uint8_t blockhash[32], uint32_t now) {
  /* A different hash is required. Freshness and cluster membership still
   * need an independent host check because this device has no chain state. */
  if (interrupted || pending.phase != FINISHING || solana_review_expire(now) ||
      !memcmp(blockhash, zero, 32) ||
      !memcmp(blockhash, pending.blockhash, 32) ||
      memcmp(pending.digest, digest, 32)) {
    solana_review_abort();
    return false;
  }
  return true;
}
