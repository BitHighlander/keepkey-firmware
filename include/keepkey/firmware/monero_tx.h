/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2026 KeepKey
 *
 * This library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef KEEPKEY_FIRMWARE_MONERO_TX_H
#define KEEPKEY_FIRMWARE_MONERO_TX_H

/* Monero streamed transaction signing (wire messages 1810-1825). Full builds
 * only (MONERO_SIGNING).
 *
 *   review -> begin -> set_input x n -> input_vini x n (key images strictly
 *   decreasing) -> all_inputs_set -> set_output x 2 (the second proves BP+)
 *   -> all_out_set -> sign_input x n (vini order) -> final
 *
 * The device builds the transaction itself, exactly as Monero Core's
 * construct_tx_with_tx_key does for RingCT type 6 (CLSAG + Bulletproofs+,
 * view tags, hard fork 16 or later): the tx prefix, the tx extra, every
 * output key, view tag, commitment and encrypted amount, the range proof and
 * every CLSAG. The host stores only public pieces. Those it must hand back
 * carry a device MAC: each output (dst_hmacs), each vini and each
 * pseudo-output. Output data, the tx extra, the range proof and the sealed
 * CLSAGs are only relayed and carry none.
 *
 * SECRETS. The spend and view keys, the per-transaction master K, the
 * output masks and pseudo-output masks never leave the device. Only final,
 * after every input is signed, releases the per-transaction secret r and
 * additional transaction keys for payment proofs. Wallet keys never leave
 * through signing. The device derives session secrets as follows.
 *
 * H is HMAC-SHA256 with the key first. padN right-pads with zeroes.
 * D(label, k, i) = Keccak(pad16(label) || k || le32(i)).
 * S reduces D modulo the scalar order. T is the reviewed plan digest.
 *
 * K0 = Keccak(pad32("KKXMR-K") || le32(32) || b || le32(32) || T || rng32).
 * Init derives Kmac = D("KKXMR-mac", K0, 0) before issuing tickets.
 * SetInput authenticates each source in plan order. For source i,
 *   digest_i = Keccak(le64(amount) || real_index_byte || vini ||
 *                     each ring member's destination and commitment in order)
 *   B_i = H(Kmac, pad12("tx-source") || le32(i) || digest_i)
 *   K[i+1] = H(K[i], B_i), starting at K[0] = K0.
 * The initial pseudo-output mask is S("KKXMR-pa", B_i, i). The balancing
 * input adjusts its mask when signing. Wire tags use H(Kmac, pad12(purpose)
 * || le32(index) || optional first 16 bytes of B_i || canonical data).
 * Only source-bound tags include those 16 bytes.
 *
 * After the last source, K = K[input_count]. The transaction key is
 * S("KKXMR-r", K, 0) and additional keys are S("KKXMR-ra", K, j).
 * M = Keccak(prefix hash || rctSigBase hash || proof hash) is the CLSAG
 * message. Kopen = H(D("KKXMR-open", K, 0), M). Each CLSAG is sealed with
 * ChaCha20-Poly1305 using le32(position) followed by eight zero bytes as
 * the nonce. Only final releases Kopen after signing every input in order.
 *
 * FAILURE. Every session step (begin through final) that fails ends the
 * session and wipes it; review is stateless and only refuses. The host
 * restarts from review. There is no half state. The session lives in
 * the shared CONFIDENTIAL signing-session arena (signing_session.h, owner
 * SIGNING_SESSION_MONERO_TX) and expires MONERO_TX_SESSION_MS after begin.
 *
 * SCOPE (7.17). Exactly 2 outputs. Change is optional; when declared,
 * exactly one output must pay the device-derived own (account, 0) address
 * the declared amount. Every other output is shown as a recipient, even
 * when its amount is zero. Without declared change both are recipients.
 * Ring size 16, 1..64 inputs, at most one integrated destination with an
 * 8-byte payment ID and no other distinct paid recipient. Additional
 * tx keys are produced when distinct recipients include both standard
 * addresses and subaddresses, or more than one subaddress. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "keepkey/firmware/monero.h"
#include "keepkey/firmware/monero/crypto.h"
#include "messages-monero.pb.h"

#define MONERO_TX_RING_SIZE 16u
/* An encoded vini: 02 00 count, a varint per ring offset, the key image.
 * Offsets are strictly increasing deltas that sum below 2^64, so at most
 * one needs 10 bytes and the rest at most 9. */
#define MONERO_TX_VINI_MIN_BYTES (3u + MONERO_TX_RING_SIZE + 32u)
#define MONERO_TX_VINI_MAX_BYTES \
  (3u + 10u + (MONERO_TX_RING_SIZE - 1u) * 9u + 32u)
#define MONERO_TX_OUTPUTS 2u
#define MONERO_TESTNET_ZERO "Monero TESTNET zero"
#define MONERO_STAGENET_ZERO "Monero STAGENET zero"
#define MONERO_TX_MAX_INPUTS 64u
#define MONERO_TX_SESSION_MS 600000u
#define MONERO_TX_RCT_TYPE 6u
/* An integrated address is 106 characters. */
#define MONERO_TX_ADDRESS_CAPACITY 107u

/* Scratch each proving step needs, 8-byte aligned. The firmware lends
 * frame_arena (lib/board/messages.c); both fit its 12 KiB floor. */
#define MONERO_TX_BPP_SCRATCH_BYTES XMR_BPP_WORKSPACE_BYTES
#define MONERO_TX_CLSAG_SCRATCH_BYTES \
  (XMR_CLSAG_WORKSPACE_BYTES + 2u * MONERO_TX_RING_SIZE * 32u)

typedef enum {
  MONERO_TX_OK = 0,
  MONERO_TX_ERR_STEP,         /* wrong step, or no session */
  MONERO_TX_ERR_EXPIRED,      /* session older than MONERO_TX_SESSION_MS */
  MONERO_TX_ERR_REQUEST,      /* path, network or a missing field */
  MONERO_TX_ERR_UNLOCK_TIME,  /* relay requires unlock_time == 0 */
  MONERO_TX_ERR_OUTPUT_COUNT, /* not exactly 2 outputs */
  MONERO_TX_ERR_RING_SIZE,    /* ring size is not 16 */
  MONERO_TX_ERR_HARD_FORK,    /* hard fork below 16 */
  MONERO_TX_ERR_RCT_TYPE,     /* range proof version is not 4 (BP+) */
  MONERO_TX_ERR_INPUT_COUNT,  /* not 1..64 inputs */
  MONERO_TX_ERR_PAYMENT_ID,   /* payment ID is not 8 bytes, or unpaired */
  MONERO_TX_ERR_INTEGRATED,   /* >1 integrated address or another payee */
  MONERO_TX_ERR_POINT,        /* a key is not a canonical prime-order point */
  MONERO_TX_ERR_SCALAR,       /* a scalar is not canonical */
  MONERO_TX_ERR_CHANGE,       /* no unique own-address and amount match */
  MONERO_TX_ERR_AMOUNT,       /* amounts overflow 64 bits */
  MONERO_TX_ERR_RING,         /* ring unsorted, duplicated or malformed */
  MONERO_TX_ERR_NOT_OWNED,    /* the real output is not this wallet's */
  MONERO_TX_ERR_COMMITMENT,   /* amount and mask do not open the commitment */
  MONERO_TX_ERR_MAC,          /* host-held state was changed or replayed */
  MONERO_TX_ERR_ORDER,        /* key images out of order, or input repeated */
  MONERO_TX_ERR_BALANCE,      /* inputs != outputs + fee */
  MONERO_TX_ERR_APPROVAL,     /* the plan differs from the reviewed one */
  MONERO_TX_ERR_PROOF,        /* proving failed (RNG) or was cancelled */
  MONERO_TX_ERR_INTERNAL,
} MoneroTxResult;

/* A short reason for a Failure message. Never NULL. */
const char* monero_tx_result_text(MoneroTxResult result);

typedef struct {
  uint64_t amount;
  bool is_change; /* the device's own classification, never a host label */
  bool is_subaddress;
  bool is_integrated;
  /* Re-encoded by the device from the keys, the network and the payment ID. */
  char address[MONERO_TX_ADDRESS_CAPACITY];
} MoneroTxReviewOutput;

typedef struct {
  uint32_t network;
  uint32_t account;
  uint32_t num_inputs;
  uint64_t fee;
  uint64_t total; /* every recipient amount plus the fee */
  bool has_payment_id;
  uint8_t payment_id[8];
  MoneroTxReviewOutput outputs[MONERO_TX_OUTPUTS];
  uint8_t digest[32]; /* binds begin to exactly this review */
} MoneroTxReview;

/* Read-only, including when expired; safe from activity interrupts. */
bool monero_tx_active(void);

/* Validates the plan, classifies the outputs and fills what the user must
 * see. Opens no session and keeps no state. */
MoneroTxResult monero_tx_review(const uint8_t node_key[32],
                                const MoneroTxInitRequest* request,
                                MoneroTxReview* review);

/* Opens the session for the plan whose review digest the user approved. */
MoneroTxResult monero_tx_begin(const uint8_t node_key[32],
                               const MoneroTxInitRequest* request,
                               const uint8_t approved_digest[32],
                               MoneroTxInitAck* ack);

MoneroTxResult monero_tx_set_input(const MoneroTxSetInputRequest* request,
                                   MoneroTxSetInputAck* ack);
MoneroTxResult monero_tx_input_vini(const MoneroTxInputViniRequest* request);
MoneroTxResult monero_tx_all_inputs_set(void);

/* True when the next set_output proves the range proof (the long step). */
bool monero_tx_next_output_proves(void);

/* scratch: MONERO_TX_BPP_SCRATCH_BYTES, used only by the proving output.
 * The progress callback follows the abort contract in monero/crypto.h: when
 * it returns false this function never touches scratch again. */
MoneroTxResult monero_tx_set_output(const MoneroTxSetOutputRequest* request,
                                    MoneroTxSetOutputAck* ack, void* scratch,
                                    size_t scratch_size,
                                    xmr_progress_fn progress,
                                    void* progress_ctx);
MoneroTxResult monero_tx_all_out_set(MoneroTxAllOutSetAck* ack);

/* scratch: MONERO_TX_CLSAG_SCRATCH_BYTES; same abort contract. */
MoneroTxResult monero_tx_sign_input(const MoneroTxSignInputRequest* request,
                                    MoneroTxSignInputAck* ack, void* scratch,
                                    size_t scratch_size,
                                    xmr_progress_fn progress,
                                    void* progress_ctx);
/* Releases Kopen and payment-proof transaction keys only after all inputs. */
MoneroTxResult monero_tx_final(MoneroTxFinalAck* ack);

/* Reviewed network for signing progress. Defaults to mainnet when idle. */
uint32_t monero_tx_network(void);

/* Inputs and position, for the progress display. False without a session. */
bool monero_tx_progress(uint32_t* inputs, uint32_t* signed_inputs);

#endif
