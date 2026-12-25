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

/* Monero address, view-key export, key-image sync and transaction signing.
 * Included in fsm.c, full builds only. No private node or key is held across a
 * confirmation wait: each handler derives, scrubs, asks, and rederives if it
 * must. */

#include "keepkey/firmware/monero.h"

/* Validates the path and network; on failure answers and returns false. */
static bool monero_check_request(const uint32_t* address_n, size_t count,
                                 bool has_network, uint32_t network) {
  if (!monero_path_valid(address_n, count)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Expected Monero path m/44'/128'/account'"));
    layoutHome();
    return false;
  }
  if (!monero_network_name(has_network ? network : 0)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Monero network"));
    layoutHome();
    return false;
  }
  return true;
}

/* "Monero <network>\n<path>", for the start of a confirmation body. */
static bool monero_describe(char* out, size_t size, const uint32_t* address_n,
                            size_t count, uint32_t network) {
  char path[NODE_STRING_LENGTH] = {0};
  if (!bip32_path_to_string(path, sizeof(path), address_n, count)) return false;
  const int n =
      snprintf(out, size, "Monero %s\n%s", monero_network_name(network), path);
  return n >= 0 && (size_t)n < size;
}

void fsm_msgMoneroGetAddress(const MoneroGetAddress* msg) {
  CHECK_INITIALIZED
  if (!monero_check_request(msg->address_n, msg->address_n_count,
                            msg->has_network_type, msg->network_type))
    return;
  /* The device does not generate integrated addresses (it signs payments
   * to them). Refuse even an empty payment ID, so a host never takes a
   * plain address for an integrated one. */
  if (msg->has_payment_id) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Monero integrated address generation is not supported"));
    layoutHome();
    return;
  }
  const uint32_t network = msg->has_network_type ? msg->network_type : 0;
  const uint32_t major = msg->has_account ? msg->account : 0;
  const uint32_t minor = msg->has_minor ? msg->minor : 0;

  CHECK_PIN

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  char address[MONERO_ADDRESS_CAPACITY] = {0};
  const bool derived =
      monero_get_address(node->private_key, network, major, minor, address);
  FSM_SCRUB_OBJ(*node);
  if (!derived) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Monero address derivation failed"));
    layoutHome();
    return;
  }

  if (msg->has_show_display && msg->show_display) {
    char description[160] = {0};
    bool described =
        monero_describe(description, sizeof(description), msg->address_n,
                        msg->address_n_count, network);
    if (described && (major || minor)) {
      const size_t used = strlen(description);
      const int n = snprintf(description + used, sizeof(description) - used,
                             "\nSubaddress %lu/%lu", (unsigned long)major,
                             (unsigned long)minor);
      described = n >= 0 && (size_t)n < sizeof(description) - used;
    }
    if (!described) {
      memzero(address, sizeof(address));
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Cannot display Monero address"));
      layoutHome();
      return;
    }
    /* The complete address, paged, then its QR. Never shortened. */
    if (!confirm_address(description, address)) {
      memzero(address, sizeof(address));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Show address cancelled"));
      layoutHome();
      return;
    }
  }

  RESP_INIT(MoneroAddress);
  resp->has_address = true;
  resp->address.size = MONERO_ADDRESS_LENGTH;
  memcpy(resp->address.bytes, address, MONERO_ADDRESS_LENGTH);
  memzero(address, sizeof(address));
  msg_write(MessageType_MessageType_MoneroAddress, resp);
  layoutHome();
}

static void monero_watch_key(const MoneroGetWatchKey* msg) {
  CHECK_INITIALIZED
  if (!monero_check_request(msg->address_n, msg->address_n_count,
                            msg->has_network_type, msg->network_type))
    return;
  const uint32_t network = msg->has_network_type ? msg->network_type : 0;
  const uint32_t major = msg->has_account ? msg->account : 0;
  uint32_t path[3];
  memcpy(path, msg->address_n, sizeof(path));

  CHECK_PIN

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, path, 3, NULL);
  if (!node) return;
  char approved[MONERO_ADDRESS_CAPACITY] = {0};
  const bool ready =
      monero_get_address(node->private_key, network, major, 0, approved);
  FSM_SCRUB_OBJ(*node);
  char description[128] = {0};
  if (!ready ||
      !monero_describe(description, sizeof(description), path, 3, network)) {
    memzero(approved, sizeof(approved));
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Cannot derive Monero wallet"));
    layoutHome();
    return;
  }

  /* Fresh consent on every request: the view key shows every incoming
   * payment of the wallet, now and in the future. */
  if (!confirm(ButtonRequestType_ButtonRequest_Other, _("Export view key"),
               _("%s\nThis computer can see incoming payments for all "
                 "subaddresses on all networks at this path. It cannot spend."),
               description) ||
      !confirm(ButtonRequestType_ButtonRequest_Address, _("Selected address"),
               "%s", approved)) {
    memzero(approved, sizeof(approved));
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Monero view key export cancelled"));
    layoutHome();
    return;
  }

  /* Recheck authorization and rederive after consent, and export only for
   * the wallet whose address was approved. */
  CHECK_PIN
  node = fsm_getDerivedNode(ED25519_NAME, path, 3, NULL);
  if (!node) {
    memzero(approved, sizeof(approved));
    return;
  }
  uint8_t view_key[32] = {0};
  char address[MONERO_ADDRESS_CAPACITY] = {0};
  const bool derived = monero_get_watch_key(node->private_key, network, major,
                                            view_key, address);
  FSM_SCRUB_OBJ(*node);
  const bool same = derived && memcmp(address, approved, sizeof(address)) == 0;
  memzero(approved, sizeof(approved));
  if (!same) {
    FSM_SCRUB(view_key);
    memzero(address, sizeof(address));
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Monero wallet changed during export"));
    layoutHome();
    return;
  }
  RESP_INIT(MoneroWatchKey);
  resp->has_watch_key = true;
  resp->watch_key.size = sizeof(view_key);
  memcpy(resp->watch_key.bytes, view_key, sizeof(view_key));
  resp->has_address = true;
  resp->address.size = MONERO_ADDRESS_LENGTH;
  memcpy(resp->address.bytes, address, MONERO_ADDRESS_LENGTH);
  FSM_SCRUB(view_key);
  memzero(address, sizeof(address));
  msg_write(MessageType_MessageType_MoneroWatchKey, resp);
  /* The encoder has copied the key out; leave no copy in the arena. */
  FSM_SCRUB_OBJ(*resp);
  layoutHome();
}

void fsm_msgMoneroGetWatchKey(const MoneroGetWatchKey* msg) {
  monero_initializing = true;
  monero_watch_key(msg);
  monero_initializing = false;
}

static void monero_ack(MessageType id, const void* resp) {
  if (msg_write(id, resp)) return;
  monero_session_abort();
  layoutHome();
}

static void monero_key_image_init(const MoneroKeyImageExportInitRequest* msg) {
  monero_session_abort();
  CHECK_INITIALIZED
  if (!monero_check_request(msg->address_n, msg->address_n_count,
                            msg->has_network_type, msg->network_type))
    return;
  bool valid = msg->subs_count <= 4;
  for (pb_size_t i = 0; valid && i < msg->subs_count; ++i) {
    const MoneroSubAddressIndicesList* list = &msg->subs[i];
    valid = list->has_account && list->minor_indices_count &&
            list->minor_indices_count <= 8;
  }
  if (!msg->has_num || !msg->num || msg->num > MONERO_KEY_IMAGE_MAX_OUTPUTS ||
      !msg->has_hash || msg->hash.size != 32 || !valid) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid key-image sync request"));
    layoutHome();
    return;
  }
  const uint32_t network = msg->has_network_type ? msg->network_type : 0;

  CHECK_PIN

  char description[128] = {0};
  if (!monero_describe(description, sizeof(description), msg->address_n,
                       msg->address_n_count, network)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Cannot display Monero request"));
    layoutHome();
    return;
  }
  if (!confirm(ButtonRequestType_ButtonRequest_ProtectCall,
               _("Sync key images"),
               _("%s\nSync key images of %lu outputs? This computer will "
                 "see which of them are spent."),
               description, (unsigned long)msg->num)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Key-image sync cancelled"));
    layoutHome();
    return;
  }
  CHECK_PIN
  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  const bool ok = monero_key_image_begin(node->private_key, msg);
  FSM_SCRUB_OBJ(*node);
  if (!ok) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Cannot start key-image sync"));
    layoutHome();
    return;
  }
  layoutProgress(_("Syncing key images"), 0);
  RESP_INIT(MoneroKeyImageExportInitAck);
  monero_ack(MessageType_MessageType_MoneroKeyImageExportInitAck, resp);
}

void fsm_msgMoneroKeyImageExportInit(
    const MoneroKeyImageExportInitRequest* msg) {
  monero_initializing = true;
  monero_key_image_init(msg);
  monero_initializing = false;
}

void fsm_msgMoneroKeyImageSyncStep(const MoneroKeyImageSyncStepRequest* msg) {
  RESP_INIT(MoneroKeyImageSyncStepAck);
  uint32_t permil = 0;
  if (!monero_key_image_step(msg, resp, &permil)) {
    if (permil == MONERO_KEY_IMAGE_EXPORT_FAILED)
      fsm_sendFailure(FailureType_Failure_Other, _("Cannot export key image"));
    else if (permil == MONERO_KEY_IMAGE_BAD_BATCH)
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Invalid key-image batch count"));
    else
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Invalid or unowned key-image output"));
    layoutHome();
    return;
  }
  note_workflow_progress();
  layoutProgress(_("Syncing key images"), permil);
  monero_ack(MessageType_MessageType_MoneroKeyImageSyncStepAck, resp);
}

void fsm_msgMoneroKeyImageSyncFinal(const MoneroKeyImageSyncFinalRequest* msg) {
  (void)msg;
  RESP_INIT(MoneroKeyImageSyncFinalAck);
  if (!monero_key_image_finish(resp->enc_key.bytes)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Key-image count or transcript mismatch"));
    layoutHome();
    return;
  }
  resp->has_enc_key = true;
  resp->enc_key.size = 32;
  msg_write(MessageType_MessageType_MoneroKeyImageSyncFinalAck, resp);
  FSM_SCRUB_OBJ(*resp);
  layoutHome();
}

/* ---------------------------------------------------------------------
 * Streamed transaction signing (1810-1825). The engine is monero_tx.c;
 * these handlers add the review, the progress display, the shared-arena
 * wiring and the wire replies.
 *
 * FRAME ARENA. The range proof and each CLSAG need 5-7 KB of scratch, lent
 * from frame_arena (lib/board/messages.c) through frame_arena_scratch().
 * It is idle for exactly as long as it is lent:
 *  - The request is already out of it: usb_rx_helper() reassembles into
 *    frame_arena.rx and dispatch() decodes that into decode_buffer before it
 *    calls the handler.
 *  - Nothing is encoded into it until the handler replies: msg_write() and
 *    msg_debug_write() are the only frame_arena_tx() callers (lib/board/
 *    usb.c), and the handler makes no confirm, ButtonRequest or reply while
 *    the scratch is live. The whole review happens in TxInit, which uses no
 *    scratch.
 *  - No new frame lands in it while the handler computes: usbPoll() runs
 *    only where it is called (no USB interrupt), and the one place a proving
 *    step calls it is check_for_tiny_msg(), where handle_usb_rx() and
 *    handle_debug_usb_rx() route every packet to msg_read_tiny() and its own
 *    64-byte buffer.
 *  - A tiny packet that is refused does touch the arena:
 *    msg_reject_short_tiny_packet() resets it and reject_tiny_message()
 *    answers through msg_write(). Both set msg_handler_rejected().
 * So monero_proving_step() below ends the proof the moment a poll reports
 * anything at all, or a rejection: the prover then returns without reading
 * or writing the scratch again (monero/crypto.h, ABORT CONTRACT), the engine
 * ends and wipes the session, and the handler wipes the arena. A message in
 * the middle of a proof therefore always ends the whole signing session;
 * nothing half-done survives. */

#include "keepkey/firmware/monero_tx.h"

static void monero_tx_fail(MoneroTxResult result) {
  FailureType code = FailureType_Failure_SyntaxError;
  if (result == MONERO_TX_ERR_STEP || result == MONERO_TX_ERR_EXPIRED)
    code = FailureType_Failure_UnexpectedMessage;
  else if (result >= MONERO_TX_ERR_NOT_OWNED)
    code = FailureType_Failure_Other;
  fsm_sendFailure(code, monero_tx_result_text(result));
  layoutHome();
}

/* "1.234567890123 XMR": all 12 decimals, never rounded. */
static bool monero_format_amount(uint64_t amount, char* out, size_t size) {
  return bn_format_uint64(amount, NULL, " XMR", 12, 0, true, out, size) != 0;
}

/* Every screen names a network other than mainnet. */
static const char* monero_tx_title(uint32_t network, const char* mainnet,
                                   const char* testnet, const char* stagenet) {
  return network == MoneroNetworkType_MONERO_NETWORK_TESTNET    ? testnet
         : network == MoneroNetworkType_MONERO_NETWORK_STAGENET ? stagenet
                                                                : mainnet;
}

/* The one review of the whole transaction, before any signing step: each
 * output in transaction order with its complete address (change shown as
 * change only because the device classified it; an integrated recipient
 * followed at once by its payment ID), then one approval screen with the
 * fee and total. Everything shown was derived or re-encoded on the device.
 */
static bool monero_tx_confirm(const MoneroTxReview* review) {
  char amount[40] = {0}, total[40] = {0};
  for (unsigned j = 0; j < MONERO_TX_OUTPUTS; ++j) {
    const MoneroTxReviewOutput* out = &review->outputs[j];
    if (!monero_format_amount(out->amount, amount, sizeof(amount)))
      return false;
    if (out->is_change) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   monero_tx_title(review->network, _("Monero change"),
                                   _("Monero TESTNET change"),
                                   _("Monero STAGENET change")),
                   _("Change %s returns to this wallet (account %lu), to "
                     "your address\n%s"),
                   amount, (unsigned long)review->account, out->address))
        return false;
      continue;
    }
    if (out->amount == 0) {
      if (!confirm(
              ButtonRequestType_ButtonRequest_ConfirmOutput,
              monero_tx_title(review->network, _("Monero zero-amount output"),
                              _(MONERO_TESTNET_ZERO), _(MONERO_STAGENET_ZERO)),
              _("Zero-amount output: %s to %s\n%s"), amount,
              out->is_subaddress ? _("subaddress") : _("standard address"),
              out->address))
        return false;
      continue;
    }
    const char* contact_network =
        review->network == MoneroNetworkType_MONERO_NETWORK_TESTNET
            ? "monero:48ca7cd3c8de5b6a4d53d2861fbdaedc"
        : review->network == MoneroNetworkType_MONERO_NETWORK_STAGENET
            ? "monero:76ee3cc98646292206cd3e86f74d88b4"
            : "monero:418015bb9ae982a1975da7d79277c270";
    if (!contact_book_confirm_address(contact_network, out->address) ||
        !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 monero_tx_title(review->network, _("Monero send"),
                                 _("Monero TESTNET send"),
                                 _("Monero STAGENET send")),
                 _("Send %s to %s\n%s"), amount,
                 out->is_integrated   ? _("integrated address")
                 : out->is_subaddress ? _("subaddress")
                                      : _("standard address"),
                 out->address))
      return false;
    if (out->is_integrated) {
      /* Lowercase hex, as Monero wallets show a payment ID. */
      char payment_id[17] = {0};
      for (unsigned i = 0; i < 16; ++i)
        payment_id[i] =
            "0123456789abcdef"[(review->payment_id[i / 2] >> (i % 2 ? 0 : 4)) &
                               15];
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   monero_tx_title(review->network, _("Monero payment ID"),
                                   _("Monero TESTNET payment ID"),
                                   _("Monero STAGENET payment ID")),
                   _("Payment ID %s is sent with this payment."), payment_id))
        return false;
    }
  }
  if (!monero_format_amount(review->fee, amount, sizeof(amount)) ||
      !monero_format_amount(review->total, total, sizeof(total)))
    return false;
  /* The range proof takes most of it (13-21 s), each CLSAG a second or two.
   * One screen: this is the one that is held to approve. */
  return confirm(
      ButtonRequestType_ButtonRequest_SignTx,
      monero_tx_title(review->network, _("Sign Monero"),
                      _("Sign Monero TESTNET"), _("Sign Monero STAGENET")),
      _("Fee %s\nTotal %s\n%lu input(s), ring 16, about %lu s"), amount, total,
      (unsigned long)review->num_inputs,
      18ul + 2ul * (unsigned long)review->num_inputs);
}

/* Milestones in thousandths: init 0, each input 25, each ordered input 50,
 * all inputs 60, first output 70, range proof 70-850, all outputs 850,
 * each CLSAG a share of 850-990. */
static void monero_tx_show_progress(const char* text, uint32_t permil) {
  note_workflow_progress();
  layoutProgress(text, (int)permil);
}

static void monero_signing_progress(uint32_t permil) {
  monero_tx_show_progress(
      monero_tx_title(monero_tx_network(), _("Signing Monero"),
                      _("Signing Monero TESTNET"),
                      _("Signing Monero STAGENET")),
      permil);
}

typedef struct {
  const char* text;
  uint32_t base, span, last;
  bool interrupted, expired;
} MoneroProving;

/* The crypto module's progress callback: redraw, and poll the host. Any
 * message at all ends the proof (see FRAME ARENA above). */
static bool monero_proving_step(void* context, uint32_t done, uint32_t total) {
  MoneroProving* proving = (MoneroProving*)context;
  uint8_t tiny[MSG_TINY_BFR_SZ];
  const MessageType message = check_for_tiny_msg(tiny);
  memzero(tiny, sizeof(tiny));
  if (message != MSG_TINY_TYPE_ERROR || msg_handler_rejected()) {
    if (message == MessageType_MessageType_Initialize) reset_msg_stack = true;
    proving->interrupted = true;
    return false;
  }
  /* The handler still owns its arena pointer. Stop before crypto reads it
   * again; the engine wipes the expired session after unwinding. */
  if (!monero_tx_active()) {
    proving->expired = true;
    return false;
  }
  const uint32_t permil =
      proving->base + (total ? proving->span * done / total : 0);
  if (permil != proving->last) {
    proving->last = permil;
    layoutProgress(proving->text, (int)permil);
  }
  return true;
}

/* After a proving step that failed: the session is already gone. */
static void monero_tx_fail_proving(MoneroTxResult result,
                                   const MoneroProving* proving) {
  frame_arena_scratch_wipe();
  if (proving->interrupted) {
    /* A refused packet was already answered; fsm_sendFailure then stays
     * silent. Otherwise this is the host's Cancel or Initialize. */
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Monero signing cancelled"));
    layoutHome();
    return;
  }
  monero_tx_fail(proving->expired ? MONERO_TX_ERR_EXPIRED : result);
}

static void monero_tx_init(const MoneroTxInitRequest* msg) {
  monero_session_abort();
  CHECK_INITIALIZED
  /* Refuse unrelayable transactions before even a PIN prompt. */
  if (msg->has_tsx_data && msg->tsx_data.has_unlock_time &&
      msg->tsx_data.unlock_time != 0) {
    monero_tx_fail(MONERO_TX_ERR_UNLOCK_TIME);
    return;
  }
  if (!monero_check_request(msg->address_n, msg->address_n_count,
                            msg->has_network_type, msg->network_type))
    return;

  CHECK_PIN

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  /* Public data only: nothing secret is held across the review. */
  MoneroTxReview plan;
  MoneroTxResult result = monero_tx_review(node->private_key, msg, &plan);
  FSM_SCRUB_OBJ(*node);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  if (!monero_tx_confirm(&plan)) {
    memzero(&plan, sizeof(plan));
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Monero signing cancelled"));
    layoutHome();
    return;
  }

  /* Recheck authorization and rederive after consent; the session opens
   * only for the plan whose digest was just approved. */
  uint8_t approved[32];
  memcpy(approved, plan.digest, sizeof(approved));
  memzero(&plan, sizeof(plan));
  CHECK_PIN
  node = fsm_getDerivedNode(ED25519_NAME, msg->address_n, msg->address_n_count,
                            NULL);
  if (!node) return;
  RESP_INIT(MoneroTxInitAck);
  result = monero_tx_begin(node->private_key, msg, approved, resp);
  FSM_SCRUB_OBJ(*node);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  monero_signing_progress(0);
  monero_ack(MessageType_MessageType_MoneroTxInitAck, resp);
}

void fsm_msgMoneroTxInit(const MoneroTxInitRequest* msg) {
  monero_initializing = true;
  monero_tx_init(msg);
  monero_initializing = false;
}

void fsm_msgMoneroTxSetInput(const MoneroTxSetInputRequest* msg) {
  RESP_INIT(MoneroTxSetInputAck);
  const MoneroTxResult result = monero_tx_set_input(msg, resp);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  monero_signing_progress(25);
  monero_ack(MessageType_MessageType_MoneroTxSetInputAck, resp);
}

void fsm_msgMoneroTxInputVini(const MoneroTxInputViniRequest* msg) {
  const MoneroTxResult result = monero_tx_input_vini(msg);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  monero_signing_progress(50);
  RESP_INIT(MoneroTxInputViniAck);
  monero_ack(MessageType_MessageType_MoneroTxInputViniAck, resp);
}

void fsm_msgMoneroTxAllInputsSet(const MoneroTxAllInputsSetRequest* msg) {
  (void)msg;
  const MoneroTxResult result = monero_tx_all_inputs_set();
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  monero_signing_progress(60);
  RESP_INIT(MoneroTxAllInputsSetAck);
  monero_ack(MessageType_MessageType_MoneroTxAllInputsSetAck, resp);
}

void fsm_msgMoneroTxSetOutput(const MoneroTxSetOutputRequest* msg) {
  MoneroProving proving = {
      .text = monero_tx_title(monero_tx_network(), _("Monero: range proof"),
                              _("TESTNET: range proof"),
                              _("STAGENET: range proof")),
      .base = 70,
      .span = 780};
  void* scratch = NULL;
  if (monero_tx_next_output_proves()) {
    scratch = frame_arena_scratch(MONERO_TX_BPP_SCRATCH_BYTES);
    layoutProgress(proving.text, (int)proving.base);
  }
  RESP_INIT(MoneroTxSetOutputAck);
  const MoneroTxResult result =
      monero_tx_set_output(msg, resp, scratch, MONERO_TX_BPP_SCRATCH_BYTES,
                           monero_proving_step, &proving);
  if (result != MONERO_TX_OK) {
    monero_tx_fail_proving(result, &proving);
    return;
  }
  if (scratch) frame_arena_scratch_wipe();
  monero_signing_progress(scratch ? 850 : 70);
  monero_ack(MessageType_MessageType_MoneroTxSetOutputAck, resp);
}

void fsm_msgMoneroTxAllOutSet(const MoneroTxAllOutSetRequest* msg) {
  (void)msg;
  RESP_INIT(MoneroTxAllOutSetAck);
  const MoneroTxResult result = monero_tx_all_out_set(resp);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  monero_signing_progress(850);
  monero_ack(MessageType_MessageType_MoneroTxAllOutSetAck, resp);
}

void fsm_msgMoneroTxSignInput(const MoneroTxSignInputRequest* msg) {
  uint32_t inputs = 1, position = 0;
  char text[40] = "Signing Monero";
  if (monero_tx_progress(&inputs, &position) && inputs)
    snprintf(text, sizeof(text), _("%s: signing input %lu/%lu"),
             monero_tx_title(monero_tx_network(), _("Monero"), _("TESTNET"),
                             _("STAGENET")),
             (unsigned long)(position + 1), (unsigned long)inputs);
  else
    inputs = 1;
  MoneroProving proving = {.text = text,
                           .base = 850 + 140 * position / inputs,
                           .span = 140 / inputs};
  void* scratch = frame_arena_scratch(MONERO_TX_CLSAG_SCRATCH_BYTES);
  RESP_INIT(MoneroTxSignInputAck);
  const MoneroTxResult result =
      monero_tx_sign_input(msg, resp, scratch, MONERO_TX_CLSAG_SCRATCH_BYTES,
                           monero_proving_step, &proving);
  if (result != MONERO_TX_OK) {
    monero_tx_fail_proving(result, &proving);
    return;
  }
  frame_arena_scratch_wipe();
  monero_tx_show_progress(text, 850 + 140 * (position + 1) / inputs);
  monero_ack(MessageType_MessageType_MoneroTxSignInputAck, resp);
  /* The encoder has copied the sealed signature out. */
  FSM_SCRUB_OBJ(*resp);
}

void fsm_msgMoneroTxFinal(const MoneroTxFinalRequest* msg) {
  (void)msg;
  RESP_INIT(MoneroTxFinalAck);
  const MoneroTxResult result = monero_tx_final(resp);
  if (result != MONERO_TX_OK) {
    monero_tx_fail(result);
    return;
  }
  msg_write(MessageType_MessageType_MoneroTxFinalAck, resp);
  FSM_SCRUB_OBJ(*resp);
  layoutHome();
}
