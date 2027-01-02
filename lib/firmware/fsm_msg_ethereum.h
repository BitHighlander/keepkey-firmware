
#include "keepkey/firmware/erc7730_capabilities.h"
#include "keepkey/firmware/erc7730_field.h"
#include "keepkey/firmware/erc7730_workflow.h"
#include "keepkey/firmware/contact_book.h"

/* Defined in fsm_msg_clearsign_attestor.h, included later into fsm.c. */
static HDNode* attestor_getNode(void);

/*
 * This file is part of the Keepkey project
 *
 * Copyright (C) 2022 markrypto
 * Copyright (C) 2018 keepkey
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

static int process_ethereum_xfer(const CoinInfo* coin, EthereumSignTx* msg,
                                 bool* needs_confirm) {
  /* Account routing accepts only a complete canonical ERC20 transfer. Check
   * the declared total too, so streaming a suffix cannot change the signing
   * classifier after the account confirmation has replaced output review. */
  if ((msg->data_length != 0 || msg->data_initial_chunk.size != 0) &&
      (msg->data_length != 68 || !ethereum_isStandardERC20Transfer(msg)))
    return TXOUT_COMPILE_ERROR;

  char node_str[NODE_STRING_LENGTH];
  if (!bip32_node_to_string(node_str, sizeof(node_str), coin, msg->to_address_n,
                            msg->to_address_n_count, /*whole_account=*/false,
                            /*show_addridx=*/false))
    return TXOUT_COMPILE_ERROR;

  char amount_str[128 + sizeof(msg->token_shortcut) + 3];
  const bool amount_is_reviewable =
      ethereumFormatTransferAmount(msg, amount_str, sizeof(amount_str));
  if (!amount_is_reviewable &&
      !(ethereum_isStandardERC20Transfer(msg) &&
        tokenByChainAddress(msg->chain_id, msg->to.bytes) == UnknownToken)) {
    return TXOUT_COMPILE_ERROR;
  }
  if (amount_is_reviewable) {
    if (!confirm_transfer_output(
            ButtonRequestType_ButtonRequest_ConfirmTransferToAccount,
            amount_str, node_str))
      return TXOUT_CANCEL;
    *needs_confirm = false;
  }

  /* `node` is the shared fsm_derived_node scratch, scrubbed only by the NEXT
   * derivation or by fsm_abort_workflows(). Neither runs on the error paths
   * below: fsm_msgEthereumSignTx answers a compile error with
   * ethereum_signing_abort(), which scrubs ethereum.c's own privkey and
   * nothing else. So every exit past this point has to scrub the node itself,
   * exactly as fsm_msgEthereumSignTypedHash does. */
  const HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->to_address_n,
                                          msg->to_address_n_count, NULL);
  if (!node) return TXOUT_COMPILE_ERROR;

  uint8_t to_bytes[20];
  if (!hdnode_get_ethereum_pubkeyhash(node, to_bytes)) {
    fsm_clearDerivedNode();
    return TXOUT_COMPILE_ERROR;
  }

  if (ethereum_isStandardERC20Transfer(msg)) {
    if (memcmp(msg->data_initial_chunk.bytes + 4 + (32 - 20), to_bytes, 20) !=
        0) {
      fsm_clearDerivedNode();
      return TXOUT_COMPILE_ERROR;
    }
  } else {
    msg->has_to = true;
    msg->to.size = 20;
    memcpy(msg->to.bytes, to_bytes, sizeof(to_bytes));
  }

  fsm_clearDerivedNode();
  return TXOUT_OK;
}

static int process_ethereum_msg(EthereumSignTx* msg, bool* needs_confirm) {
  const CoinInfo* coin = fsm_getCoin(true, ETHEREUM);
  if (!coin) return TXOUT_COMPILE_ERROR;

  switch (msg->address_type) {
    case OutputAddressType_TRANSFER: {
      // prep transfer type transaction
      return process_ethereum_xfer(coin, msg, needs_confirm);
    }
    default:
      return TXOUT_OK;
  }
}

static void eip712_pump(void);
static void fail_erc7730_field(Erc7730Workflow* workflow, FailureType type,
                               const char* message);

static void send_erc7730_definition_request(void) {
  Erc7730Workflow* workflow = erc7730_workflow_state();
  const Erc7730CatalogIdentity* identity = erc7730_workflow_identity(workflow);
  uint8_t definition_id[32];
  uint32_t offset = 0, total_length = 0;
  if (!identity ||
      !erc7730_workflow_waiting(workflow, definition_id, &offset,
                                &total_length) ||
      offset >= total_length) {
    memzero(definition_id, sizeof(definition_id));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 replay state"));
    return;
  }
  note_workflow_progress();
  /* Never skip an inner-definition fetch or a transaction-data request.
   * A hit only changes where the replay bytes come from. Always finish the
   * current envelope before falling back to the wire. */
  size_t cached_len;
  if (local_replays &&
      erc7730_catalog_cached_chunk(offset, total_length, &cached_len)) {
    replay_pending = true;
    return;
  }
  RESP_INIT(EthereumClearSignDefinitionRequest);
  resp->kind = identity->kind == ERC7730_DEFINITION_EIP712
                   ? EthereumClearSignDefinitionKind_ERC7730_EIP712
                   : EthereumClearSignDefinitionKind_ERC7730_CALLDATA;
  resp->chain_id = identity->chain_id;
  resp->has_contract_address = true;
  resp->contract_address.size = sizeof(identity->contract_address);
  memcpy(resp->contract_address.bytes, identity->contract_address,
         sizeof(identity->contract_address));
  resp->has_selector_or_type_hash = true;
  resp->selector_or_type_hash.size =
      identity->kind == ERC7730_DEFINITION_EIP712 ? 32 : 4;
  memcpy(resp->selector_or_type_hash.bytes, identity->selector_or_type_hash,
         resp->selector_or_type_hash.size);
  resp->has_definition_id = true;
  resp->definition_id.size = sizeof(definition_id);
  memcpy(resp->definition_id.bytes, definition_id, sizeof(definition_id));
  resp->offset = offset;
  const uint32_t remaining = total_length - offset;
  resp->length = remaining < ERC7730_TRANSPORT_CHUNK_MAX
                     ? remaining
                     : ERC7730_TRANSPORT_CHUNK_MAX;
  memzero(definition_id, sizeof(definition_id));
  step_reply(MessageType_MessageType_EthereumClearSignDefinitionRequest, resp);
}

/* HDWallet checks for a definition request to detect a dropped preload in
 * both signing protocols. Keep the first request on the wire even on a hit. */
static void request_first_definition(void) {
  local_replays = 0;
  send_erc7730_definition_request();
}

/* dispatch() still exclusively owns the decoded request buffer. The
 * original handler has returned and retained no pointers into that buffer.
 * Reuse it instead of nesting 1 KiB messages on the signing stack. */
static void drain_local_replays(void) {
  while (replay_pending) {
    replay_pending = false;
    fsm_clearDerivedNode();
    auto_lock_if_due();
    if (msg_handler_rejected()) {
      fsm_abort_signing_workflows();
      return;
    }
    Erc7730Workflow* workflow = erc7730_workflow_state();
    EthereumClearSignDefinitionChunk* chunk =
        msg_decoded_request_response_scratch();
    memzero(chunk, sizeof(*chunk));
    size_t len = 0;
    const uint8_t* bytes = NULL;
    if (local_replays &&
        erc7730_workflow_waiting(workflow, chunk->definition_id.bytes,
                                 &chunk->offset, &chunk->total_length))
      bytes = erc7730_catalog_cached_chunk(chunk->offset, chunk->total_length,
                                           &len);
    if (!bytes || !len || len > sizeof(chunk->data.bytes)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 replay state"));
      return;
    }
    chunk->definition_id.size = 32;
    chunk->data.size = (pb_size_t)len;
    memcpy(chunk->data.bytes, bytes, len);
    if (len == chunk->total_length - chunk->offset) local_replays--;
    fsm_msgEthereumClearSignDefinitionChunk(chunk);
  }
}

/* Phase E2: ask for the inner definition by what the signed calldata says
 * (chain, callee, selector, depth), or for the level above again by its id.
 * The host answers with chunks, or with an empty chunk for "none". */
static void send_erc7730_fetch_request(void) {
  Erc7730Workflow* workflow = erc7730_workflow_state();
  if (workflow->phase != ERC7730_WORKFLOW_FETCH ||
      (workflow->fetch_total != 0 &&
       workflow->fetch_offset >= workflow->fetch_total)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 replay state"));
    return;
  }
  RESP_INIT(EthereumClearSignDefinitionRequest);
  resp->kind = workflow->typed_root && workflow->fetch_depth == 0
                   ? EthereumClearSignDefinitionKind_ERC7730_EIP712
                   : EthereumClearSignDefinitionKind_ERC7730_CALLDATA;
  resp->chain_id = workflow->identity.chain_id;
  if (workflow->fetch_depth > workflow->depth) {
    resp->has_contract_address = true;
    resp->contract_address.size = 20;
    memcpy(resp->contract_address.bytes, workflow->field.address, 20);
    resp->has_selector_or_type_hash = true;
    resp->selector_or_type_hash.size = 4;
    memcpy(resp->selector_or_type_hash.bytes, workflow->field.inner_selector,
           4);
    resp->has_recursion_depth = true;
    resp->recursion_depth = workflow->fetch_depth;
  } else {
    resp->has_definition_id = true;
    resp->definition_id.size = 32;
    memcpy(resp->definition_id.bytes,
           workflow->frames[workflow->fetch_depth].definition_id, 32);
  }
  resp->offset = workflow->fetch_offset;
  const uint32_t remaining =
      workflow->fetch_total ? workflow->fetch_total - workflow->fetch_offset
                            : ERC7730_TRANSPORT_CHUNK_MAX;
  resp->length = remaining < ERC7730_TRANSPORT_CHUNK_MAX
                     ? remaining
                     : ERC7730_TRANSPORT_CHUNK_MAX;
  note_workflow_progress();
  step_reply(MessageType_MessageType_EthereumClearSignDefinitionRequest, resp);
}

static void send_erc7730_calldata_request(void) {
  size_t remaining = 0;
  if (!erc7730_workflow_calldata_waiting(erc7730_workflow_state(),
                                         &remaining)) {
    fail_erc7730_field(erc7730_workflow_state(),
                       FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 calldata state"));
    return;
  }
  RESP_INIT(EthereumTxRequest);
  resp->has_data_length = true;
  resp->data_length = remaining < ERC7730_TRANSPORT_CHUNK_MAX
                          ? remaining
                          : ERC7730_TRANSPORT_CHUNK_MAX;
  note_workflow_progress();
  step_reply(MessageType_MessageType_EthereumTxRequest, resp);
}

static void continue_ethereum_sign_tx(EthereumSignTx* msg) {
  bool needs_confirm = true;
  int msg_result = process_ethereum_msg(msg, &needs_confirm);

  if (msg_result < TXOUT_OK) {
    ethereum_signing_abort();
    erc7730_workflow_abort(erc7730_workflow_state());
    signed_metadata_tokens_clear();
    send_fsm_co_error_message(msg_result);
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) {
    erc7730_workflow_abort(erc7730_workflow_state());
    signed_metadata_tokens_clear();
    return;
  }

  ethereum_signing_init(msg, node, needs_confirm);
  memzero(node, sizeof(*node));
}

typedef enum {
  ERC7730_UI_OK,
  ERC7730_UI_INVALID,
  ERC7730_UI_CANCELLED,
} Erc7730UiResult;

/* The end of the longest part of `value` starting at `offset` that fits
 * `budget` characters without cutting an erc7730_format_text() escape. */
static size_t erc7730_part_end(const char* value, size_t offset,
                               size_t budget) {
  size_t end = offset;
  while (value[end]) {
    const size_t step =
        value[end] != '\\' ? 1u : (value[end + 1] == 'x' ? 4u : 2u);
    if (end + step - offset > budget) break;
    end += step;
  }
  /* Split between lines when there is one: a number, an address or a token
   * name is never cut across two screens unless its own line is too long. */
  if (value[end]) {
    for (size_t i = end; i > offset + 1u; i--)
      if (value[i - 1u] == '\n') return i;
  }
  return end;
}

/* Show escaped `text` under a device-owned title, led by `label` when one is
 * given. confirm() refuses a body longer than BODY_CHAR_MAX, so text that does
 * not fit is split across numbered screens; each repeats the label and each
 * must be confirmed. */
static bool confirm_erc7730_text(const char* title, const char* label,
                                 const char* text) {
  const size_t label_length = label ? strlen(label) + 2u : 0u; /* ":\n" */
  const size_t text_length = strlen(text);
  if ((label && label_length == 2u) || label_length + 1u + 4u >= BODY_CHAR_MAX)
    return false;
  const size_t budget = BODY_CHAR_MAX - 1u - label_length;
  if (text_length <= budget)
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "%s%s%s", label ? label : "", label ? ":\n" : "", text);
  size_t parts = 0;
  for (size_t offset = 0; offset < text_length;
       offset = erc7730_part_end(text, offset, budget))
    parts++;
  if (parts > 999) return false;
  char numbered[TITLE_CHAR_MAX];
  size_t offset = 0;
  for (size_t i = 0; i < parts; i++) {
    const size_t end = erc7730_part_end(text, offset, budget);
    snprintf(numbered, sizeof(numbered), "%s (%u/%u)", title,
             (unsigned)(i + 1u), (unsigned)parts);
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, numbered,
                 "%s%s%.*s", label ? label : "", label ? ":\n" : "",
                 (int)(end - offset), text + offset))
      return false;
    offset = end;
  }
  return true;
}

/* Signer-authored strings are escaped as labels: raw text is not shown
 * one-to-one (non-ASCII glyphs, dropped edge spaces). */
static bool confirm_erc7730_escaped(const char* title, const char* label,
                                    const char* raw) {
  char text[ERC7730_FORMATTED_VALUE_MAX + 1u];
  const bool shown = erc7730_format_label((const uint8_t*)raw, strlen(raw),
                                          text, sizeof(text)) &&
                     confirm_erc7730_text(title, label, text);
  memzero(text, sizeof(text));
  return shown;
}

static Erc7730UiResult confirm_erc7730_source_and_intent(
    Erc7730Workflow* workflow) {
  if (!workflow ||
      (!workflow->intent_confirmed && workflow->intent[0] == '\0') ||
      workflow->identity.delegate_alias[0] == '\0' ||
      workflow->identity.delegate_fingerprint[0] == '\0')
    return ERC7730_UI_INVALID;
  const bool inner = workflow->depth != 0;
  if (!workflow->identity_confirmed) {
    /* Every tier names who vouches for the screens that follow (D-007:
     * certified needs no AdvancedMode, so this is what it rests on). Only a
     * root-certified definition for a named contract (for an inner call, its
     * outer definition was too) reads "Verified by KeepKey"; any other, and
     * one for any address, shows its signer and says it is not verified. */
    static const uint8_t any_address[20] = {0};
    const bool any =
        !workflow->typed_data &&
        memcmp(workflow->identity.contract_address, any_address, 20) == 0;
    if (!any && erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Verified by KeepKey", "%s (%s)\ndescribes %s.",
                   workflow->identity.delegate_alias,
                   workflow->identity.delegate_fingerprint,
                   inner                  ? "the inner call"
                   : workflow->typed_data ? "this message"
                                          : "this transaction"))
        return ERC7730_UI_CANCELLED;
    } else if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                        inner ? "Inner signer" : "Runtime signer", "%s (%s)",
                        workflow->identity.delegate_alias,
                        workflow->identity.delegate_fingerprint) ||
               !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                        "Unverified data", "%s",
                        any ? "Unknown contract. Its behavior is NOT verified."
                            : "NOT verified by KeepKey")) {
      return ERC7730_UI_CANCELLED;
    }
    workflow->identity_confirmed = true;
  }
  if (!workflow->intent_confirmed) {
    if (!confirm_erc7730_escaped(inner ? "Inner action" : "Contract action",
                                 NULL, workflow->intent))
      return ERC7730_UI_CANCELLED;
    workflow->intent_confirmed = true;
    /* A Safe delegatecall, read from the signed calldata: said before any
     * field, whatever the definition shows, at whatever level. Safe{Wallet}'s
     * own setup() module is said calmly at its field instead. */
    if (workflow->safe_delegatecall &&
        !erc7730_workflow_safe_setup_to_l2(workflow, NULL)) {
      char to[43] = "0x";
      ethereum_address_checksum(workflow->safe_module_to, to + 2, false,
                                workflow->identity.chain_id);
      if (!confirm(ButtonRequestType_ButtonRequest_Other, "DELEGATECALL",
                   "Runs %s as the Safe, with its full authority.", to))
        return ERC7730_UI_CANCELLED;
    }
  }
  return ERC7730_UI_OK;
}

/* The per-field title is device-owned: a signer-chosen label in the title
 * line could imitate a firmware screen such as "Ethereum Data Hash", so the
 * escaped label leads the body instead. `value` is already escaped. */
static bool confirm_erc7730_field(const char* title, const char* label,
                                  const char* value) {
  char escaped[ERC7730_FORMATTED_VALUE_MAX + 1u];
  const bool shown = erc7730_format_label((const uint8_t*)label, strlen(label),
                                          escaped, sizeof(escaped)) &&
                     confirm_erc7730_text(title, escaped, value);
  memzero(escaped, sizeof(escaped));
  return shown;
}

static void start_erc7730_calldata(Erc7730Workflow* workflow,
                                   const Erc7730Path* path);
static void resolve_erc7730_argument(Erc7730Workflow* workflow);
static void show_erc7730_token_call(Erc7730Workflow* workflow);

/* A failure while resolving a field ends the workflow, and with it any
 * typed-data review the field belongs to. */
static void abort_erc7730_review(Erc7730Workflow* workflow) {
  const bool typed = workflow->typed_data || workflow->typed_root;
  erc7730_workflow_abort(workflow);
  if (typed) eip712_stream_abort();
  signed_metadata_tokens_clear();
}

static void fail_erc7730_field(Erc7730Workflow* workflow, FailureType type,
                               const char* message) {
  abort_erc7730_review(workflow);
  fsm_sendFailure(type, message);
  layoutHome();
}

/* A refused source/intent screen: invalid identity or a user decline. */
static void fail_erc7730_ui(Erc7730Workflow* workflow, Erc7730UiResult ui) {
  fail_erc7730_field(
      workflow,
      ui == ERC7730_UI_INVALID ? FailureType_Failure_SyntaxError
                               : FailureType_Failure_ActionCancelled,
      ui == ERC7730_UI_INVALID ? _("Invalid ERC-7730 signer or intent")
                               : _("Signing cancelled by user"));
}

typedef enum {
  ERC7730_SIGNER_OK,
  ERC7730_SIGNER_FAILED,
  ERC7730_SIGNER_REPORTED, /* fsm_getDerivedNode() already sent a Failure */
} Erc7730SignerResult;

/* The signing account's address, derived on device. The node is scrubbed
 * before returning, so no key material is held across a confirmation. */
static Erc7730SignerResult erc7730_signer_address(
    const Erc7730Workflow* workflow, uint8_t address[20]) {
  uint32_t address_n[8];
  size_t count = 0;
  if (workflow->typed_data || workflow->typed_root) {
    if (!eip712_stream_signer_path(address_n, &count))
      return ERC7730_SIGNER_FAILED;
  } else {
    EthereumSignTx tx;
    const bool restored =
        erc7730_tx_continuation_restore(&workflow->continuation, &tx) &&
        tx.address_n_count <= sizeof(address_n) / sizeof(address_n[0]);
    if (restored) {
      count = tx.address_n_count;
      memcpy(address_n, tx.address_n, count * sizeof(address_n[0]));
    }
    memzero(&tx, sizeof(tx));
    if (!restored) return ERC7730_SIGNER_FAILED;
  }
  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, address_n, count, NULL);
  if (!node) return ERC7730_SIGNER_REPORTED;
  const bool derived = hdnode_get_ethereum_pubkeyhash(node, address);
  memzero(node, sizeof(*node));
  return derived ? ERC7730_SIGNER_OK : ERC7730_SIGNER_FAILED;
}

/* The device-owned title of a field: whose program it belongs to, and in an
 * iteration which element it shows. */
static void erc7730_field_title(const Erc7730Workflow* workflow, char* title,
                                size_t title_size) {
  if (workflow->iterating) {
    snprintf(title, title_size,
             workflow->depth ? "Inner field %u of %u" : "Signer field %u of %u",
             (unsigned)workflow->iteration_index + 1u,
             (unsigned)workflow->iteration_count);
  } else {
    strlcpy(title, workflow->depth ? "Inner field" : "Signer field",
            title_size);
  }
}

/* Show one fully resolved field, then move to the next display instruction.
 * `formatted` is already escaped. */
static void show_erc7730_field(Erc7730Workflow* workflow,
                               const char* formatted) {
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  bool confirmed;
  if (workflow->intent_part != 0) {
    /* A part of the interpolated intent: a device-owned numbered title and
     * no label. */
    char title[TITLE_CHAR_MAX];
    /* "i of n", never the pager's "i/n"; the signer's text and the device's
     * values are titled apart. Inner parts drop "intent" so the title still
     * fits the OLED with the pager's page suffix. */
    snprintf(title, sizeof(title), "%s%s %u of %u",
             workflow->depth ? "Inner" : "Intent",
             workflow->intent_value ? " value" : " text",
             (unsigned)workflow->intent_part, (unsigned)workflow->intent_parts);
    confirmed = confirm_erc7730_text(title, NULL, formatted);
  } else {
    /* In an iteration, one screen per element, numbered by the device. */
    char title[TITLE_CHAR_MAX];
    erc7730_field_title(workflow, title, sizeof(title));
    confirmed = confirm_erc7730_field(title, workflow->label, formatted);
  }
  if (!confirmed) {
    fail_erc7730_field(workflow, FailureType_Failure_ActionCancelled,
                       _("Signing cancelled by user"));
    return;
  }
  if (!erc7730_workflow_advance_display(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 display continuation"));
    return;
  }
  send_erc7730_definition_request();
}

/* After a settlement definition's last field: what the order gives and
 * pays this wallet, said by the device. The definition cannot skip or word
 * it, but picks the items it counts: only a KeepKey-certified definition
 * (`trusted`) gets the neutral title. A decline aborts. False when the
 * review has ended (a Failure was sent). */
static bool confirm_erc7730_settle(Erc7730Workflow* workflow, bool trusted) {
  erc7730_settle_end_item(&workflow->settle, workflow->identity.chain_id);
  Erc7730SettleVerdict verdict;
  char body[ERC7730_SETTLE_BODY_MAX];
  bool ok =
      erc7730_settle_review(&workflow->settle, workflow->identity.chain_id,
                            &verdict, body, sizeof(body));
  const bool shown =
      ok && confirm_erc7730_text(verdict == ERC7730_SETTLE_CALM && trusted
                                     ? "Order summary"
                                     : "WARNING",
                                 NULL, body);
  memzero(body, sizeof(body));
  if (!shown) {
    abort_erc7730_review(workflow);
    fsm_sendFailure(ok ? FailureType_Failure_ActionCancelled
                       : FailureType_Failure_SyntaxError,
                    ok ? _("Signing cancelled by user")
                       : _("Unable to format ERC-7730 field"));
    layoutHome();
  }
  return shown;
}

/* A raw or addressName value that is an address. */
static void show_erc7730_address(Erc7730Workflow* workflow,
                                 const uint8_t address[20]) {
  bool this_wallet = false;
  if (workflow->field.kind == 10) {
    uint8_t signer[20];
    const Erc7730SignerResult result = erc7730_signer_address(workflow, signer);
    if (result != ERC7730_SIGNER_OK) {
      memzero(signer, sizeof(signer));
      if (result == ERC7730_SIGNER_REPORTED) {
        abort_erc7730_review(workflow);
      } else {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Unable to derive the signing address"));
      }
      return;
    }
    this_wallet = memcmp(signer, address, 20) == 0;
    memzero(signer, sizeof(signer));
  }
  if (workflow->identity.settlement &&
      (workflow->field.flags & ERC7730_FORMATTER_FLAG_SETTLE_TO))
    erc7730_settle_to(&workflow->settle, this_wallet);
  char formatted[64];
  if (!((workflow->field.flags & ERC7730_FORMATTER_FLAG_RECIPIENT)
            ? erc7730_format_recipient(address, this_wallet, formatted,
                                       sizeof(formatted))
            : erc7730_format_address(address, this_wallet, formatted,
                                     sizeof(formatted)))) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Unable to format ERC-7730 field"));
    return;
  }
  show_erc7730_field(workflow, formatted);
}

/* Render the field's value word as raw does, for an enum's value. */
static bool format_erc7730_word(const Erc7730Field* field, char* output,
                                size_t output_size) {
  const Erc7730AbiNode node = {field->value_class,
                               field->value_class == ERC7730_ABI_BOOL ? 0 : 256,
                               0, 0, 0};
  const Erc7730AbiProgram program = {&node, 1, 0};
  Erc7730AbiCapture word;
  memcpy(word.data, field->value, 32);
  word.length = 32;
  word.node = 0;
  const bool ok = erc7730_format_raw(&program, &word, output, output_size);
  memzero(&word, sizeof(word));
  return ok;
}

/* A multi-argument field, once every argument is in hand. `text` is the one
 * program string an argument named (tokenAmount message, date encoding, unit
 * base, enum label), unescaped, or NULL. */
static void show_erc7730_value(Erc7730Workflow* workflow, const char* text) {
  const Erc7730Field* field = &workflow->field;
  char escaped[ERC7730_FORMATTED_VALUE_MAX + 1u];
  char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
  bool ok = field->has_value &&
            (!text || erc7730_format_label((const uint8_t*)text, strlen(text),
                                           escaped, sizeof(escaped)));
  const uint64_t chain_id = workflow->identity.chain_id;
  if (ok) {
    switch (field->kind) {
      case 2:
        if ((field->flags & ERC7730_FORMATTER_FLAG_TX_VALUE) &&
            !erc7730_workflow_field_matches_tx_value(workflow)) {
          memzero(escaped, sizeof(escaped));
          fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                             _("ERC-7730 value does not match the call"));
          return;
        }
        ok = erc7730_format_native_amount(field->value, chain_id, formatted,
                                          sizeof(formatted));
        break;
      case 3: {
        const bool settle_amount =
            workflow->identity.settlement &&
            (field->flags & ERC7730_FORMATTER_FLAG_SETTLE_AMOUNT);
        /* An NFT item's amount is not an amount of its token: Seaport moves
         * it by its identifier. */
        if (settle_amount && !erc7730_settle_item_is_coin(&workflow->settle))
          ok = field->has_address &&
               erc7730_settle_format_nft_amount(&workflow->settle, field->value,
                                                field->address, chain_id,
                                                formatted, sizeof(formatted));
        else
          ok = field->has_address &&
               !(settle_amount && erc7730_settle_placeholder_refused(
                                      &workflow->settle, field->address)) &&
               erc7730_format_token_amount(
                   field->value, field->address, field->token_native, chain_id,
                   text ? escaped : NULL, formatted, sizeof(formatted));
        if (ok && settle_amount)
          erc7730_settle_amount(&workflow->settle, field->value, field->address,
                                field->token_native);
        break;
      }
      case 4:
        ok = field->has_address &&
             erc7730_format_nft(field->value, field->address, formatted,
                                sizeof(formatted));
        break;
      case 5: {
        /* The verifier admitted only "timestamp" and "blockheight". */
        const bool block_height = text && strcmp(text, "blockheight") == 0;
        ok = (!text || block_height || strcmp(text, "timestamp") == 0) &&
             erc7730_format_date(field->value, block_height, formatted,
                                 sizeof(formatted));
        break;
      }
      case 6:
        ok =
            erc7730_format_duration(field->value, formatted, sizeof(formatted));
        break;
      case 7:
        ok = text && erc7730_format_unit(field->value, field->decimals, escaped,
                                         formatted, sizeof(formatted));
        break;
      case 8: {
        char
            value[80]; /* an integer or a boolean: at most 78 digits and sign */
        ok = format_erc7730_word(field, value, sizeof(value)) &&
             erc7730_format_enum(value, text ? escaped : NULL, formatted,
                                 sizeof(formatted));
        memzero(value, sizeof(value));
        if (ok && workflow->identity.settlement &&
            (field->flags & ERC7730_FORMATTER_FLAG_SETTLE_TYPE)) {
          if (field->value_class == ERC7730_ABI_UINT)
            ok = erc7730_settle_type(&workflow->settle, field->value);
          else
            erc7730_settle_unreadable(&workflow->settle);
        }
        break;
      }
      default:
        ok = false;
    }
  }
  memzero(escaped, sizeof(escaped));
  if (!ok) {
    memzero(formatted, sizeof(formatted));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Unable to format ERC-7730 field"));
    return;
  }
  show_erc7730_field(workflow, formatted);
  memzero(formatted, sizeof(formatted));
}

/* Refused: an embedded call without a usable inner definition. */
static void show_erc7730_embedded(Erc7730Workflow* workflow) {
  workflow->inner_refused = false; /* consumed: the next call may fetch */
  fail_erc7730_field(workflow, FailureType_Failure_Other,
                     _("Inner call cannot be clear-signed"));
}

/* Refused: a Safe delegatecall runs the callee's code as the Safe, so no
 * definition of the callee describes what it does. The DELEGATECALL screen
 * comes first; a decline there is the user's. */
static void show_erc7730_delegatecall(Erc7730Workflow* workflow) {
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  fail_erc7730_field(workflow, FailureType_Failure_Other,
                     _("DELEGATECALL cannot be clear-signed"));
}

/* setup()'s module call is Safe{Wallet}'s own SafeToL2Setup, with Safe's
 * SafeL2 (erc7730_workflow_safe_setup_to_l2): the device knows what it does
 * and says so, in place of the callee's definition. */
static void show_erc7730_safe_to_l2(Erc7730Workflow* workflow) {
  const uint64_t chain = workflow->identity.chain_id;
  char to[43] = "0x";
  char l2[43] = "0x";
  char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
  ethereum_address_checksum(workflow->safe_module_to, to + 2, false, chain);
  ethereum_address_checksum(workflow->safe_module_call + 16, l2 + 2, false,
                            chain);
  snprintf(formatted, sizeof(formatted),
           "To %s\nSafe's SafeToL2Setup: off Ethereum, your Safe runs "
           "Safe's SafeL2 %s",
           to, l2);
  show_erc7730_field(workflow, formatted);
}

/* A raw bytes/string value longer than the device captures: refused in
 * calldata; typed data has already shown it in full during its walk, or,
 * for SafeTx.data an embedded field covered, decoded it. */
static void show_erc7730_long_value(Erc7730Workflow* workflow, size_t length) {
  if (!workflow->typed_data) {
    fail_erc7730_field(workflow, FailureType_Failure_Other,
                       _("Value too long to clear-sign"));
    return;
  }
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  char formatted[48];
  snprintf(formatted, sizeof(formatted),
           eip712_stream_safe_data_covered() ? "Decoded above: %lu bytes"
                                             : "Shown above in full: %lu bytes",
           (unsigned long)length);
  show_erc7730_field(workflow, formatted);
}

/* Record an argument's value and resolve the next argument. */
static void deliver_erc7730_argument(Erc7730Workflow* workflow, uint8_t cls,
                                     const uint8_t* value, size_t length) {
  if (!erc7730_workflow_field_value(workflow, cls, value, length)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return;
  }
  resolve_erc7730_argument(workflow);
}

/* A value captured from calldata or typed data has arrived. */
static void deliver_erc7730_capture(Erc7730Workflow* workflow) {
  Erc7730AbiCapture capture;
  uint8_t cls = 0;
  if (!erc7730_workflow_captured(workflow, &capture, &cls) ||
      !erc7730_cap_value(workflow->field.kind, workflow->field.pending_role,
                         cls)) {
    memzero(&capture, sizeof(capture));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Unable to format ERC-7730 field"));
    return;
  }
  if (workflow->field.kind == 10) {
    /* An address word: twelve zero bytes, then the address. */
    bool clean = capture.length == 32;
    for (size_t i = 0; clean && i < 12; i++) clean = capture.data[i] == 0;
    if (!clean) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unable to format ERC-7730 field"));
    } else {
      show_erc7730_address(workflow, capture.data + 12);
    }
  } else if (workflow->field.kind == 15) {
    /* A bytes32 that is a Solana account, shown as its full base58 text. */
    char solana[48];
    size_t solana_length = sizeof(solana);
    Erc7730AbiProgram abi;
    /* Every bytesN arrives as one word; only a full bytes32 is an account. */
    if (cls != ERC7730_CLASS_FIXED_BYTES || capture.length != 32 ||
        !erc7730_program_loader_complete(&workflow->loader, &abi) ||
        capture.node >= abi.node_count || abi.nodes[capture.node].size != 32 ||
        !b58enc(solana, &solana_length, capture.data, 32)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unable to format ERC-7730 field"));
    } else {
      show_erc7730_field(workflow, solana);
    }
    memzero(solana, sizeof(solana));
  } else if (workflow->field.kind == 16) {
    /* A packed Uniswap V3 path: every token and hop, nothing shortened. */
    char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
    if (cls != ERC7730_CLASS_BYTES || workflow->calldata.capture_overflow ||
        !uniswap_v3_path_format(capture.data, capture.length,
                                workflow->identity.chain_id, formatted,
                                sizeof(formatted))) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unable to format ERC-7730 field"));
    } else {
      show_erc7730_field(workflow, formatted);
    }
    memzero(formatted, sizeof(formatted));
  } else if (workflow->field.kind == 1 && workflow->calldata.capture_overflow) {
    if (workflow->identity.settlement &&
        (workflow->field.flags & (ERC7730_FORMATTER_FLAG_SETTLE_TYPE |
                                  ERC7730_FORMATTER_FLAG_SETTLE_ID)))
      erc7730_settle_unreadable(&workflow->settle);
    show_erc7730_long_value(workflow, workflow->calldata.located_length);
  } else if (workflow->field.kind == 1) {
    const uint8_t role =
        workflow->identity.settlement
            ? workflow->field.flags & (ERC7730_FORMATTER_FLAG_SETTLE_TYPE |
                                       ERC7730_FORMATTER_FLAG_SETTLE_ID)
            : 0u;
    bool ok = true;
    if (role && (cls != ERC7730_ABI_UINT || capture.length != 32))
      erc7730_settle_unreadable(&workflow->settle);
    else if (role == ERC7730_FORMATTER_FLAG_SETTLE_TYPE)
      ok = erc7730_settle_type(&workflow->settle, capture.data);
    else if (role == ERC7730_FORMATTER_FLAG_SETTLE_ID)
      erc7730_settle_id(&workflow->settle, capture.data);
    char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
    if (!ok || !erc7730_workflow_format_captured_raw(workflow, formatted,
                                                     sizeof(formatted))) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unable to format ERC-7730 field"));
    } else {
      show_erc7730_field(workflow, formatted);
    }
    memzero(formatted, sizeof(formatted));
  } else if (workflow->field.kind == 13 && workflow->field.pending_role == 1) {
    /* The inner call: located, never copied. */
    if (!erc7730_workflow_field_embedded(workflow) ||
        !erc7730_workflow_resume_field(workflow)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 embedded call"));
    } else {
      resolve_erc7730_argument(workflow);
    }
  } else if (!erc7730_workflow_resume_field(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 display continuation"));
  } else {
    deliver_erc7730_argument(workflow, cls, capture.data, capture.length);
  }
  memzero(&capture, sizeof(capture));
}

/* Select the next literal of the field's list (native aliases or enum keys),
 * one replay each. */
static bool select_next_erc7730_list_item(Erc7730Workflow* workflow,
                                          uint8_t stage) {
  Erc7730Field* field = &workflow->field;
  const uint16_t literal = stage == ERC7730_DISPLAY_ARG_ALIAS
                               ? field->list.aliases[field->list_next]
                               : field->list.enum_entries[field->list_next][0];
  field->list_next++;
  if (!erc7730_workflow_select_literal(workflow, literal)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return false;
  }
  workflow->display_stage = stage;
  send_erc7730_definition_request();
  return true;
}

static void next_erc7730_alias(Erc7730Workflow* workflow) {
  const Erc7730Field* field = &workflow->field;
  if (field->token_native || field->list_next >= field->list_count) {
    resolve_erc7730_argument(workflow);
    return;
  }
  select_next_erc7730_list_item(workflow, ERC7730_DISPLAY_ARG_ALIAS);
}

static void next_erc7730_enum_key(Erc7730Workflow* workflow) {
  const Erc7730Field* field = &workflow->field;
  if (field->list_next >= field->list_count) {
    show_erc7730_value(workflow, NULL); /* unmapped */
    return;
  }
  select_next_erc7730_list_item(workflow, ERC7730_DISPLAY_ARG_ENUM_KEY);
}

/* Fetch one string an argument named, then show the field with it. */
static void fetch_erc7730_text(Erc7730Workflow* workflow, uint16_t index) {
  if (!erc7730_workflow_select_string(workflow, index)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return;
  }
  workflow->display_stage = ERC7730_DISPLAY_ARG_MESSAGE;
  send_erc7730_definition_request();
}

/* Fetch the field's next argument. Arguments arrive in ascending role order,
 * so the value comes first. The one string argument (a tokenAmount message,
 * a date encoding or a unit base) is fetched last; a tokenAmount message only
 * when the threshold is met. */
static void resolve_erc7730_argument(Erc7730Workflow* workflow) {
  Erc7730Field* field = &workflow->field;
  while (field->next_argument < field->argument_count) {
    const Erc7730FormatterArgument* argument =
        &field->arguments[field->next_argument++];
    field->pending_role = argument->role;
    if (argument->source == 3) {
      field->text = argument->index;
      field->has_text = true;
      continue;
    }
    bool selected = false;
    if (argument->source == 1) {
      selected = erc7730_workflow_select_path(workflow, argument->index);
      workflow->display_stage = ERC7730_DISPLAY_PATH;
    } else if (argument->source == 2) {
      selected = erc7730_workflow_select_literal(workflow, argument->index);
      workflow->display_stage = ERC7730_DISPLAY_ARG_LITERAL;
    }
    if (!selected) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 formatter argument"));
      return;
    }
    send_erc7730_definition_request();
    return;
  }
  if (field->kind == 13) {
    /* A fixed budget of inner calls per review (ERC7730_EMBED_MAX_CALLS). */
    if (!erc7730_workflow_count_embedded(workflow)) {
      fail_erc7730_field(workflow, FailureType_Failure_Other,
                         _("Too many inner calls to clear-sign"));
      return;
    }
    if (!erc7730_workflow_safe_exec_field(workflow)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Not the Safe's call"));
      return;
    }
    if (workflow->safe_delegatecall &&
        erc7730_workflow_safe_batch_call(workflow)) {
      char of[32];
      snprintf(of, sizeof(of), "Call %u of %u",
               (unsigned)workflow->batch_index + 1u,
               (unsigned)workflow->safe_batch.count);
      if (!confirm(ButtonRequestType_ButtonRequest_Other, "Safe batch", "%s",
                   of)) {
        fail_erc7730_ui(workflow, ERC7730_UI_CANCELLED);
        return;
      }
    }
    /* A Safe delegatecall is never shown as the callee's own action. */
    if (workflow->safe_delegatecall) {
      if (erc7730_workflow_safe_setup_to_l2(workflow, field))
        show_erc7730_safe_to_l2(workflow);
      else
        show_erc7730_delegatecall(workflow);
      return;
    }
    /* No data and nothing a definition could describe: the call's
     * context is all of it. */
    if (erc7730_workflow_inner_empty_call(workflow)) {
      char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
      if (!erc7730_format_embedded(field->address, NULL, 0, 0,
                                   field->has_value ? field->value : NULL,
                                   workflow->identity.chain_id,
                                   field->has_spender ? field->spender : NULL,
                                   formatted, sizeof(formatted))) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 embedded call"));
      } else {
        show_erc7730_field(workflow, formatted);
      }
      memzero(formatted, sizeof(formatted));
      return;
    }
    /* Clear-sign the inner call (7.17: nested up to ERC7730_EMBED_MAX_DEPTH,
     * also inside iterations) for whole ABI words; otherwise it is refused. */
    if (!erc7730_workflow_inner_fetchable(workflow)) {
      if (erc7730_workflow_inner_token_call(workflow))
        show_erc7730_token_call(workflow);
      else
        show_erc7730_embedded(workflow);
      return;
    }
    /* The outer signer and intent come first: the fetch replaces the
     * preloaded definition. */
    const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
    if (ui != ERC7730_UI_OK) {
      fail_erc7730_ui(workflow, ui);
      return;
    }
    if (!erc7730_workflow_begin_fetch(workflow,
                                      (uint8_t)(workflow->depth + 1u))) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 embedded call"));
      return;
    }
    send_erc7730_fetch_request();
  } else if (field->kind == 8) {
    field->list_next = 0;
    next_erc7730_enum_key(workflow);
  } else if (field->has_text &&
             (field->kind != 3 || field->threshold_reached)) {
    fetch_erc7730_text(workflow, field->text);
  } else if (field->kind == 7) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
  } else {
    show_erc7730_value(workflow, NULL);
  }
}

/* A raw or addressName value that did not come from a capture. */
static void show_erc7730_single(Erc7730Workflow* workflow, uint8_t cls,
                                const uint8_t* value, size_t length) {
  if (cls == ERC7730_CLASS_ADDRESS && length == 20) {
    show_erc7730_address(workflow, value);
    return;
  }
  if (workflow->field.kind != 1 ||
      (cls != ERC7730_CLASS_UINT && cls != ERC7730_CLASS_UINT_SMALL) ||
      length > 32) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return;
  }
  /* An integer: format it through a uint256 node, as a captured word. */
  static const Erc7730AbiNode uint256 = {ERC7730_ABI_UINT, 256, 0, 0, 0};
  const Erc7730AbiProgram program = {&uint256, 1, 0};
  Erc7730AbiCapture word = {{0}, 32, 0};
  memcpy(word.data + 32 - length, value, length);
  char formatted[80];
  if (erc7730_format_raw(&program, &word, formatted, sizeof(formatted))) {
    show_erc7730_field(workflow, formatted);
  } else {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Unable to format ERC-7730 field"));
  }
  memzero(&word, sizeof(word));
  memzero(formatted, sizeof(formatted));
}

/* A value path has been selected: capture it, read the container, or fetch
 * the literal it names. */
static void follow_erc7730_path(Erc7730Workflow* workflow,
                                const Erc7730Path* path) {
  if (!erc7730_cap_path(path)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 value path"));
    return;
  }
  if (path->source == 3) {
    if (!erc7730_workflow_select_literal(workflow, path->source_index)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 value path"));
      return;
    }
    workflow->display_stage = ERC7730_DISPLAY_ARG_LITERAL;
    send_erc7730_definition_request();
    return;
  }
  if (path->source == 2) {
    uint8_t value[32];
    size_t length = 0;
    uint8_t cls = ERC7730_CLASS_ADDRESS;
    if (workflow->typed_data) {
      /* Typed data has one container, @.to: the domain's verifyingContract,
       * the deployment this definition was bound to when its review began
       * (preload refuses any other container). */
      if (path->source_index != 2) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 value path"));
        return;
      }
      memcpy(value, workflow->inner_to, 20);
      length = 20;
    } else if (workflow->depth != 0) {
      /* Inside an inner call its own context stands in for the transaction.
       */
      if (path->source_index == 3) {
        memcpy(value, workflow->inner_value, 32);
        length = 32;
        cls = ERC7730_CLASS_UINT;
      } else {
        memcpy(
            value,
            path->source_index == 1 ? workflow->inner_from : workflow->inner_to,
            20);
        length = 20;
      }
    } else if (path->source_index == 1) {
      const Erc7730SignerResult result =
          erc7730_signer_address(workflow, value);
      if (result == ERC7730_SIGNER_REPORTED) {
        abort_erc7730_review(workflow);
        return;
      }
      if (result != ERC7730_SIGNER_OK) {
        memzero(value, sizeof(value));
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Unable to derive the signing address"));
        return;
      }
      length = 20;
    } else {
      EthereumSignTx tx;
      bool restored =
          erc7730_tx_continuation_restore(&workflow->continuation, &tx);
      if (restored && path->source_index == 2) {
        restored = tx.has_to && tx.to.size == 20;
        if (restored) memcpy(value, tx.to.bytes, 20);
        length = 20;
      } else if (restored) { /* @.value: an unsigned word */
        restored = tx.value.size <= 32;
        if (restored) {
          memzero(value, sizeof(value));
          memcpy(value + 32 - tx.value.size, tx.value.bytes, tx.value.size);
        }
        length = 32;
        cls = ERC7730_CLASS_UINT;
      }
      memzero(&tx, sizeof(tx));
      if (!restored) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 value path"));
        return;
      }
    }
    if (workflow->field.kind == 1 || workflow->field.kind == 10) {
      show_erc7730_single(workflow, cls, value, length);
    } else {
      deliver_erc7730_argument(workflow, cls, value, length);
    }
    memzero(value, sizeof(value));
    return;
  }
  if (workflow->typed_data) {
    if (!erc7730_workflow_start_eip712_capture(workflow, path) ||
        !eip712_stream_resume_for_field()) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unsupported ERC-7730 typed-data path"));
      return;
    }
    eip712_pump();
  } else {
    start_erc7730_calldata(workflow, path);
  }
}

/* A literal argument, or the literal a path names, has been selected. */
static void follow_erc7730_literal(Erc7730Workflow* workflow) {
  Erc7730Literal literal;
  if (!erc7730_program_literal_complete(&workflow->selection.literal,
                                        &literal)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return;
  }
  Erc7730Field* field = &workflow->field;
  const uint16_t count =
      (literal.kind == 8 || literal.kind == 9) && literal.length >= 2
          ? (uint16_t)((literal.value[0] << 8) | literal.value[1])
          : 0;
  const uint8_t cls = erc7730_cap_literal_class(
      literal.kind, literal.kind == 1 ? literal.length : count);
  const size_t stride = literal.kind == 8 ? 4u : 2u;
  if (!erc7730_cap_value(field->kind, field->pending_role, cls) ||
      ((cls == ERC7730_CLASS_ALIAS_SET || cls == ERC7730_CLASS_ENUM_MAP) &&
       literal.length != 2u + stride * count)) {
    memzero(&literal, sizeof(literal));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 formatter argument"));
    return;
  }
  if (cls == ERC7730_CLASS_ALIAS_SET || cls == ERC7730_CLASS_ENUM_MAP) {
    field->list_count = (uint8_t)count;
    field->list_next = 0;
    for (uint16_t i = 0; i < count; i++) {
      const uint8_t* entry = literal.value + 2 + stride * i;
      if (cls == ERC7730_CLASS_ALIAS_SET) {
        field->list.aliases[i] = (uint16_t)((entry[0] << 8) | entry[1]);
      } else {
        field->list.enum_entries[i][0] = (uint16_t)((entry[0] << 8) | entry[1]);
        field->list.enum_entries[i][1] = (uint16_t)((entry[2] << 8) | entry[3]);
      }
    }
    memzero(&literal, sizeof(literal));
    if (cls == ERC7730_CLASS_ALIAS_SET) {
      next_erc7730_alias(workflow);
    } else {
      resolve_erc7730_argument(workflow);
    }
    return;
  }
  if (cls == ERC7730_CLASS_STRING_REF) { /* raw: a signed constant string */
    const bool well_formed = literal.length == 2;
    const uint16_t string_index =
        (uint16_t)((literal.value[0] << 8) | literal.value[1]);
    memzero(&literal, sizeof(literal));
    if (!well_formed ||
        !erc7730_workflow_select_string(workflow, string_index)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 formatter argument"));
      return;
    }
    workflow->display_stage = ERC7730_DISPLAY_ARG_STRING;
    send_erc7730_definition_request();
    return;
  }
  if (field->kind == 1 || field->kind == 10) {
    show_erc7730_single(workflow, cls, literal.value, literal.length);
  } else {
    deliver_erc7730_argument(workflow, cls, literal.value, literal.length);
  }
  memzero(&literal, sizeof(literal));
}

/* The word an enum key literal stands for: unsigned integers zero-extend,
 * signed ones sign-extend, booleans are 0 or 1. Anything else matches no
 * value. */
static bool erc7730_enum_key_word(const Erc7730Literal* key, uint8_t word[32]) {
  if (key->length == 0 || key->length > 32 ||
      (key->kind != 1 && key->kind != 2 && key->kind != 6))
    return false;
  memset(word, key->kind == 2 && (key->value[0] & 0x80u) ? 0xff : 0, 32);
  memcpy(word + 32 - key->length, key->value, key->length);
  return true;
}

/* The amount and spender come from signed ABI words, independently of any
 * field labels or display coverage the definition provides. False when
 * declined: these fixed-size values always fit their buffers. A catalog
 * chain id is bounded to 32 bits by validate_header(), so the callers that
 * cast one to uint32_t truncate nothing. */
static bool confirm_erc7730_approval(uint32_t chain_id, const uint8_t token[20],
                                     const uint8_t spender[20],
                                     const uint8_t amount[32],
                                     bool shared_selector, bool certified_nft,
                                     bool safe) {
  if (!certified_nft && ethereum_allowanceAmountIsUnlimited(amount))
    return ethereum_confirmUnlimitedApproval(chain_id, spender, token, safe);
  char address[43], contract[43], digits[80];
  bignum256 number;
  bn_read_be(amount, &number);
  if (!erc7730_format_address(spender, false, address, sizeof(address)) ||
      !erc7730_format_address(token, false, contract, sizeof(contract)) ||
      !bn_format(&number, NULL, NULL, 0, 0, false, digits, sizeof(digits)))
    return false;
  const char* label = certified_nft      ? "Token ID"
                      : !shared_selector ? "Increase in base units"
                      : tokenByChainAddress(chain_id, token) != UnknownToken
                          ? "Amount in base units"
                          : "Base units or token ID";
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Token approval", "Contract %s\nSpender %s\n%s: %s", contract,
                 address, label, digits);
}

/* An inner ERC-20 transfer() or approve() that no definition describes, or
 * one below the deepest level: the device reads its two words itself, as it
 * does a top-level token call (native parsing, SRS R-1.4), after the call's
 * context, and the review goes on. */
static void show_erc7730_token_call(Erc7730Workflow* workflow) {
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  const Erc7730Field* f = &workflow->field;
  const uint64_t chain = workflow->identity.chain_id;
  char title[TITLE_CHAR_MAX];
  char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
  char to[43];
  erc7730_field_title(workflow, title, sizeof(title));
  const bool approve = f->inner_selector[0] == 0x09;
  bool ok =
      erc7730_format_embedded(f->address, f->inner_selector, 4, f->inner_length,
                              f->has_value ? f->value : NULL, chain,
                              f->has_spender ? f->spender : NULL, formatted,
                              sizeof(formatted)) &&
      erc7730_format_address(f->approve_spender, false, to, sizeof(to));
  bool confirmed =
      ok && confirm_erc7730_field(title, workflow->label, formatted);
  if (confirmed && approve) {
    confirmed = confirm_erc7730_approval((uint32_t)chain, f->address,
                                         f->approve_spender, f->approval_amount,
                                         true, false, workflow->safe_reviewed);
  } else if (confirmed) {
    ok = erc7730_format_token_amount(f->approval_amount, f->address, false,
                                     chain, NULL, formatted, sizeof(formatted));
    confirmed =
        ok && confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                      "Token transfer", "Sends %s\nTo %s", formatted, to);
  }
  memzero(formatted, sizeof(formatted));
  if (!confirmed) {
    fail_erc7730_field(workflow,
                       ok ? FailureType_Failure_ActionCancelled
                          : FailureType_Failure_SyntaxError,
                       ok ? _("Signing cancelled by user")
                          : _("Unable to format ERC-7730 field"));
    return;
  }
  if (!erc7730_workflow_advance_display(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 display continuation"));
    return;
  }
  send_erc7730_definition_request();
}

/* An allowance call (approve(), increaseAllowance() or increaseApproval()):
 * the top-level allowance policy, on the words the first pass fixed, before
 * any screen (ethereum.c). */
static bool erc7730_allowance_policy(Erc7730Workflow* workflow,
                                     const EthereumSignTx* tx) {
  if ((workflow->allowance & ERC7730_ALLOWANCE_CALL) == 0) return true;
  if (workflow->allowance & ERC7730_ALLOWANCE_DIRTY) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Malformed ERC20 approval"));
    return false;
  }
  /* ERC-721 approve(to, tokenId) shares approve()'s selector; a certified
   * definition that shows the second word only as a token id grants one
   * token, so a high id (an ENS-style hash) is not an UNLIMITED allowance. */
  if (!confirm_erc7730_approval(
          tx->chain_id, tx->to.bytes, workflow->allowance_spender,
          workflow->field.approval_amount,
          tx->data_initial_chunk.bytes[0] == 0x09,
          erc7730_workflow_token_id_exempt(workflow), false)) {
    fail_erc7730_field(workflow, FailureType_Failure_ActionCancelled,
                       _("Signing cancelled by user"));
    return false;
  }
  workflow->allowance |= ERC7730_ALLOWANCE_CHECKED;
  return true;
}

/* A pass captured the element count of the array an iteration walks (from
 * calldata or typed data): run the iteration's fields once per element. */
static void begin_erc7730_iteration(Erc7730Workflow* workflow) {
  Erc7730AbiCapture capture;
  uint8_t cls = 0;
  const bool counted = erc7730_workflow_captured(workflow, &capture, &cls) &&
                       cls == ERC7730_ABI_ARRAY && capture.length == 32;
  uint16_t count = 0;
  if (counted) count = (uint16_t)((capture.data[30] << 8) | capture.data[31]);
  memzero(&capture, sizeof(capture));
  if (!counted || count > ERC7730_ABI_MAX_ARRAY_ELEMENTS ||
      !erc7730_workflow_resume_field(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 iteration"));
    return;
  }
  workflow->iteration_index = 0;
  workflow->iteration_count = (uint8_t)count;
  workflow->iterating = count != 0;
  /* An empty array shows nothing: continue after the iteration's end. */
  if (count == 0) workflow->display_index = workflow->iteration_end;
  if (!erc7730_workflow_advance_display(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 display continuation"));
    return;
  }
  send_erc7730_definition_request();
}

static void confirm_erc7730_intent_and_continue(const EthereumSignTx* tx) {
  Erc7730Workflow* workflow = erc7730_workflow_state();
  if (!workflow->calldata_validated) {
    /* The first pass only checked the calldata and fixed its digest; every
     * later pass must match it. Now run the display program. */
    if (workflow->depth == 0 && !erc7730_allowance_policy(workflow, tx)) return;
    workflow->calldata_validated = true;
    if (!erc7730_workflow_resume_field(workflow) ||
        !erc7730_workflow_select_display(workflow, 0)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 display program"));
      return;
    }
    send_erc7730_definition_request();
    return;
  }
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  if (workflow->display_stage == ERC7730_DISPLAY_ITERATION) {
    begin_erc7730_iteration(workflow);
    return;
  }
  /* A field or intent value in progress: this pass captured its argument. */
  if (workflow->field.kind == 0) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 display continuation"));
    return;
  }
  deliver_erc7730_capture(workflow);
}

/* The display program has ended: sign, replaying the calldata once more
 * against the digest every earlier pass matched. */
static void finish_erc7730_calldata(Erc7730Workflow* workflow) {
  if (erc7730_workflow_safe_unshown(workflow)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Safe call or refund not shown"));
    return;
  }
  const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
  if (ui == ERC7730_UI_OK && workflow->depth != 0) {
    /* The inner program ended: restore the level above by its id and
     * continue after the instruction that held the inner call. */
    if (!erc7730_workflow_begin_fetch(workflow,
                                      (uint8_t)(workflow->depth - 1u))) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 embedded call"));
      return;
    }
    send_erc7730_fetch_request();
    return;
  }
  if (ui != ERC7730_UI_OK) {
    fail_erc7730_ui(workflow, ui);
    return;
  }
  /* The validation pass refused any suffix larger than the retained tail. */
  if (workflow->suffix_length != 0) {
    uint8_t suffix[ERC7730_SUFFIX_SHOWN_MAX];
    char hex[2u + 2u * ERC7730_SUFFIX_SHOWN_MAX + 1u];
    const size_t shown = erc7730_workflow_suffix(workflow, suffix);
    if (shown != workflow->suffix_length ||
        !erc7730_format_hex(suffix, shown, hex, sizeof(hex))) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Extra data cannot be displayed"));
      return;
    }
    const bool one = shown == 1;
    const bool confirmed =
        confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Extra data",
                "%lu more byte%s the arguments. The description above does "
                "not cover %s:\n%s",
                (unsigned long)shown, one ? " follows" : "s follow",
                one ? "it" : "them", hex);
    memzero(suffix, sizeof(suffix));
    memzero(hex, sizeof(hex));
    if (!confirmed) {
      fail_erc7730_field(workflow, FailureType_Failure_ActionCancelled,
                         _("Signing cancelled by user"));
      return;
    }
  }
  EthereumSignTx tx;
  if (!erc7730_workflow_start_signing(workflow, &tx)) {
    memzero(&tx, sizeof(tx));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 signing replay"));
    return;
  }
  continue_ethereum_sign_tx(&tx);
  memzero(&tx, sizeof(tx));
}

static void start_erc7730_calldata(Erc7730Workflow* workflow,
                                   const Erc7730Path* path) {
  if (workflow->typed_root) {
    if (!erc7730_workflow_start_typed_inner(
            workflow, path,
            workflow->display_stage == ERC7730_DISPLAY_ITERATION) ||
        !eip712_stream_resume_for_field()) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid Safe typed-data inner call"));
      return;
    }
    eip712_pump();
    return;
  }
  EthereumSignTx tx;
  const bool started =
      !path ? erc7730_workflow_restore_and_start_calldata(workflow, &tx)
      : workflow->display_stage == ERC7730_DISPLAY_ITERATION
          ? erc7730_workflow_restore_and_start_length(workflow, &tx, path)
          : erc7730_workflow_restore_and_start_capture(workflow, &tx, path);
  if (!started) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 execution program"));
    return;
  }
  size_t remaining = 0;
  if (erc7730_workflow_calldata_waiting(workflow, &remaining)) {
    send_erc7730_calldata_request();
  } else if (erc7730_workflow_calldata_finish(workflow) == ERC7730_ABI_OK) {
    confirm_erc7730_intent_and_continue(&tx);
  } else {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("ERC-7730 calldata does not match definition"));
  }
  memzero(&tx, sizeof(tx));
}

static void start_ethereum_tx(EthereumSignTx* msg) {
  /* A new start supersedes any old Ethereum stream before validation. */
  ethereum_signing_abort();
  erc7730_workflow_abort(erc7730_workflow_state());

  CHECK_INITIALIZED

  CHECK_PIN

  /* Validate the replay-protection domain before any transaction-specific
   * review. process_ethereum_msg() can draw a transfer-to-account screen, so
   * leaving this to ethereum_signing_init() meant OutputAddressType_TRANSFER
   * emitted a ButtonRequest before an omitted chain_id was refused. */
  if (!ethereum_chainIdIsValid(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Chain Id out of bounds"));
    layoutHome();
    return;
  }

  /* A host that explicitly supplied a certified definition has selected the
   * clear-sign path. Bind it to the exact transaction before any review UI or
   * key derivation. A mismatch is an error, never permission to silently fall
   * back to blind signing. */
  Erc7730CatalogIdentity definition;
  if (erc7730_catalog_preloaded(&definition)) {
    /* D-007: a KeepKey signature needs no AdvancedMode; any other does. */
    if (!definition.root_signed && !storage_isPolicyEnabled("AdvancedMode")) {
      memzero(&definition, sizeof(definition));
      erc7730_catalog_clear_preload();
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("AdvancedMode required for ERC-7730"));
      layoutHome();
      return;
    }
    /* A definition describes an Ethereum call; a Wanchain transaction
     * (tx_type) names its value in WAN, which the review would call ETH. */
    const bool calldata_shape =
        msg->has_to && msg->to.size == 20 && msg->has_data_length &&
        msg->data_length >= 4 && msg->has_data_initial_chunk &&
        msg->data_initial_chunk.size == 4 && !msg->has_tx_type;
    const bool matches =
        calldata_shape && erc7730_catalog_matches_calldata(
                              &definition, msg->chain_id, msg->to.bytes,
                              msg->data_initial_chunk.bytes);
    if (!matches) {
      memzero(&definition, sizeof(definition));
      erc7730_catalog_clear_preload();
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("ERC-7730 definition does not match transaction"));
      layoutHome();
      return;
    }
    if (!erc7730_workflow_begin(erc7730_workflow_state(), &definition, msg)) {
      memzero(&definition, sizeof(definition));
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Unable to start ERC-7730 verification"));
      layoutHome();
      return;
    }
    memzero(&definition, sizeof(definition));
    request_first_definition();
    return;
  }
  memzero(&definition, sizeof(definition));
  continue_ethereum_sign_tx(msg);
}

void fsm_msgEthereumSignTx(EthereumSignTx* msg) {
  start_ethereum_tx(msg);
  if (!ethereum_signing_isInProgress() &&
      !erc7730_workflow_active(erc7730_workflow_state()))
    signed_metadata_tokens_clear();
}

void fsm_msgEthereumTxAck(EthereumTxAck* msg) {
  Erc7730Workflow* workflow = erc7730_workflow_state();
  if (workflow->phase != ERC7730_WORKFLOW_CALLDATA || workflow->signing_pass) {
    ethereum_signing_txack(msg);
    return;
  }
  size_t remaining = 0;
  if (!erc7730_workflow_calldata_waiting(workflow, &remaining) ||
      !msg->has_data_chunk || msg->data_chunk.size == 0 ||
      msg->data_chunk.size > remaining ||
      erc7730_workflow_calldata_feed(workflow, msg->data_chunk.bytes,
                                     msg->data_chunk.size) != ERC7730_ABI_OK) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("ERC-7730 calldata does not match definition"));
    return;
  }
  if (erc7730_workflow_calldata_waiting(workflow, &remaining)) {
    send_erc7730_calldata_request();
    return;
  }
  if (erc7730_workflow_calldata_finish(workflow) != ERC7730_ABI_OK) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("ERC-7730 calldata does not match definition"));
    return;
  }
  EthereumSignTx tx;
  if (!erc7730_workflow_restore_complete(workflow, &tx)) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Unable to resume ERC-7730 transaction"));
    return;
  }
  confirm_erc7730_intent_and_continue(&tx);
  memzero(&tx, sizeof(tx));
}

/* D-007: without AdvancedMode only a definition signed under KeepKey's
 * root is accepted. Any other outcome refuses as 7.15 did, on
 * the AdvancedMode path. */
static void refuse_erc7730_definition(const char* reason) {
  erc7730_catalog_clear_preload();
  if (storage_isPolicyEnabled("AdvancedMode")) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, reason);
  } else {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("AdvancedMode required for ERC-7730"));
  }
  layoutHome();
}

void fsm_msgEthereumClearSignDefinition(
    const EthereumClearSignDefinition* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  /* Dispatch has already ended any signing session before this runs. */
  if (msg->definition_id.size != 32 || msg->data.size == 0 ||
      msg->data.size > ERC7730_TRANSPORT_CHUNK_MAX) {
    refuse_erc7730_definition(_("Invalid ERC-7730 definition chunk"));
    return;
  }

  uint32_t next_offset = 0;
  bool complete = false;
  const Erc7730CatalogResult result = erc7730_catalog_preload_chunk(
      msg->definition_id.bytes, msg->offset, msg->total_length, msg->data.bytes,
      msg->data.size, &next_offset, &complete);
  Erc7730CatalogIdentity accepted;
  const bool certified = result == ERC7730_CATALOG_COMPLETE &&
                         erc7730_catalog_preloaded(&accepted) &&
                         accepted.root_signed;
  memzero(&accepted, sizeof(accepted));
  if ((result != ERC7730_CATALOG_MORE && result != ERC7730_CATALOG_COMPLETE) ||
      (result == ERC7730_CATALOG_COMPLETE && !certified &&
       !storage_isPolicyEnabled("AdvancedMode"))) {
    refuse_erc7730_definition(_("Invalid certified ERC-7730 definition"));
    return;
  }

  RESP_INIT(EthereumClearSignDefinitionAck);
  resp->definition_id.size = 32;
  memcpy(resp->definition_id.bytes, msg->definition_id.bytes, 32);
  resp->next_offset = next_offset;
  resp->complete = complete;
  msg_write(MessageType_MessageType_EthereumClearSignDefinitionAck, resp);
}

static bool continue_erc7730_domain_checks(Erc7730Workflow* workflow) {
  while (workflow->domain_field < 5) {
    const uint8_t field = ++workflow->domain_field;
    const uint8_t operation = workflow->loader.domain.operations[field - 1];
    if (operation == 0) continue;
    if (operation == 2) {
      if (!eip712_stream_domain_matches(field, 0, NULL, 0, true)) return false;
      continue;
    }
    if (operation != 1 ||
        !erc7730_workflow_select_literal(
            workflow, workflow->loader.domain.literals[field - 1]))
      return false;
    send_erc7730_definition_request();
    return true;
  }
  workflow->display_stage = ERC7730_DISPLAY_NONE;
  if (!erc7730_workflow_select_display(workflow, 0)) return false;
  send_erc7730_definition_request();
  return true;
}

static void fail_erc7730_domain(void) {
  erc7730_workflow_abort(erc7730_workflow_state());
  eip712_stream_abort();
  signed_metadata_tokens_clear();
  fsm_sendFailure(FailureType_Failure_SyntaxError,
                  _("ERC-7730 domain constraint does not match"));
  layoutHome();
}

void fsm_msgEthereumClearSignDefinitionChunk(
    const EthereumClearSignDefinitionChunk* msg) {
  Erc7730Workflow* workflow = erc7730_workflow_state();
  if (!storage_isPolicyEnabled("AdvancedMode") &&
      !(workflow->root_signed && (erc7730_workflow_active(workflow) ||
                                  erc7730_workflow_complete(workflow)))) {
    /* Refuse as the SignTx-time gate does: end the workflow, its typed-data
     * stream and the preload, never leave them armed behind a Failure. */
    erc7730_catalog_clear_preload();
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("AdvancedMode required for ERC-7730"));
    return;
  }
  if (!erc7730_workflow_active(workflow)) {
    fsm_sendFailure(FailureType_Failure_UnexpectedMessage,
                    _("No ERC-7730 definition requested"));
    layoutHome();
    return;
  }
  bool complete = false;
  if (workflow->phase == ERC7730_WORKFLOW_FETCH) {
    bool none = false;
    const bool descend = workflow->fetch_depth > workflow->depth;
    const Erc7730CatalogResult fetched =
        erc7730_workflow_fetch_feed(workflow, msg, &complete, &none);
    if (fetched != ERC7730_CATALOG_MORE &&
        fetched != ERC7730_CATALOG_COMPLETE) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid certified ERC-7730 definition"));
      return;
    }
    /* No inner definition, or one the device cannot run: refused. */
    if (none || workflow->inner_refused) {
      /* With "none" this level's definition is still the one loaded. */
      if (none && !workflow->inner_refused &&
          erc7730_workflow_inner_token_call(workflow))
        show_erc7730_token_call(workflow);
      else
        show_erc7730_embedded(workflow);
      return;
    }
    if (!complete) {
      send_erc7730_fetch_request();
      return;
    }
    if (descend && !storage_isPolicyEnabled("AdvancedMode")) {
      /* A certified outer call does not lift AdvancedMode for its inner one. */
      Erc7730CatalogIdentity inner;
      const bool certified =
          erc7730_catalog_preloaded(&inner) && inner.root_signed;
      memzero(&inner, sizeof(inner));
      if (!certified) {
        fail_erc7730_field(workflow, FailureType_Failure_Other,
                           _("AdvancedMode required for ERC-7730"));
        return;
      }
    }
    if (descend) {
      /* Bound before any inner screen; then the call's context, which the
       * inner program does not show. */
      char formatted[ERC7730_FORMATTED_VALUE_MAX + 1u];
      char title[TITLE_CHAR_MAX];
      erc7730_field_title(workflow, title, sizeof(title));
      const Erc7730Field* field = &workflow->field;
      Erc7730CatalogIdentity inner;
      const bool shown =
          erc7730_catalog_preloaded(&inner) &&
          erc7730_catalog_matches_calldata(&inner, workflow->identity.chain_id,
                                           field->address,
                                           field->inner_selector) &&
          erc7730_format_embedded(field->address, field->inner_selector, 4,
                                  field->inner_length,
                                  field->has_value ? field->value : NULL,
                                  workflow->identity.chain_id,
                                  field->has_spender ? field->spender : NULL,
                                  formatted, sizeof(formatted));
      const bool nft =
          shown && inner.second_word_token_id &&
          inner.tier == METADATA_TIER_KEEPKEY &&
          erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY &&
          field->inner_selector[0] == 0x09;
      memzero(&inner, sizeof(inner));
      if (!shown) {
        memzero(formatted, sizeof(formatted));
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("ERC-7730 inner definition does not match"));
        return;
      }
      const bool confirmed =
          (!ethereum_isAllowanceSelector(field->inner_selector, 4) ||
           confirm_erc7730_approval((uint32_t)workflow->identity.chain_id,
                                    field->address, field->approve_spender,
                                    field->approval_amount,
                                    field->inner_selector[0] == 0x09, nft,
                                    workflow->safe_reviewed)) &&
          confirm_erc7730_field(title, workflow->label, formatted);
      memzero(formatted, sizeof(formatted));
      if (!confirmed) {
        fail_erc7730_field(workflow, FailureType_Failure_ActionCancelled,
                           _("Signing cancelled by user"));
        return;
      }
    }
    if (!erc7730_workflow_fetch_complete(workflow)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("ERC-7730 inner definition does not match"));
      return;
    }
    send_erc7730_definition_request();
    return;
  }
  const uint8_t selection_kind = workflow->selection_kind;
  const Erc7730CatalogResult result =
      workflow->phase == ERC7730_WORKFLOW_SELECT
          ? erc7730_workflow_selection_feed(workflow, msg, &complete)
          : erc7730_workflow_replay_feed(workflow, msg, &complete);
  if (result != ERC7730_CATALOG_MORE && result != ERC7730_CATALOG_COMPLETE) {
    ethereum_signing_abort();
    eip712_stream_abort();
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid certified ERC-7730 replay"));
    return;
  }
  if (!complete) {
    send_erc7730_definition_request();
    return;
  }
  if (selection_kind == ERC7730_SELECTION_NONE) {
    if (workflow->resuming) {
      /* Back from an inner call: continue after the instruction that held
       * it. The calldata was validated and its digest fixed long ago. */
      workflow->resuming = false;
      if (workflow->batch_active && workflow->batch_depth == workflow->depth &&
          workflow->batch_index + 1u < workflow->safe_batch.count) {
        workflow->batch_index++;
        workflow->display_stage = ERC7730_DISPLAY_INSTRUCTION;
        if (!erc7730_workflow_select_display(workflow,
                                             workflow->display_index)) {
          fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                             _("Invalid Safe batch continuation"));
          return;
        }
        send_erc7730_definition_request();
        return;
      }
      if (workflow->batch_depth == workflow->depth) {
        workflow->batch_index = 0;
        workflow->batch_active = false;
      }
      if (!erc7730_workflow_advance_display(workflow)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 display continuation"));
        return;
      }
      send_erc7730_definition_request();
      return;
    }
    if (workflow->typed_data) {
      if (!continue_erc7730_domain_checks(workflow)) fail_erc7730_domain();
      return;
    }
    /* Validate the whole calldata against the ABI (at depth 1: the inner
     * call's bytes against the inner ABI) before the program's first screen:
     * a field may show a constant before any value is captured. */
    start_erc7730_calldata(workflow, NULL);
    return;
  }
  if (selection_kind == ERC7730_SELECTION_LITERAL &&
      workflow->display_stage == ERC7730_DISPLAY_ARG_LITERAL) {
    follow_erc7730_literal(workflow);
    return;
  }
  if (selection_kind == ERC7730_SELECTION_LITERAL &&
      (workflow->display_stage == ERC7730_DISPLAY_ARG_ALIAS ||
       workflow->display_stage == ERC7730_DISPLAY_ARG_ENUM_KEY)) {
    Erc7730Literal item;
    if (!erc7730_program_literal_complete(&workflow->selection.literal,
                                          &item)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 formatter argument"));
      return;
    }
    Erc7730Field* field = &workflow->field;
    if (workflow->display_stage == ERC7730_DISPLAY_ARG_ALIAS) {
      /* A member that is not an address simply does not match. */
      field->token_native = item.kind == 5 && item.length == 20 &&
                            memcmp(item.value, field->address, 20) == 0;
      memzero(&item, sizeof(item));
      next_erc7730_alias(workflow);
      return;
    }
    uint8_t word[32];
    const bool match = erc7730_enum_key_word(&item, word) &&
                       memcmp(word, field->value, 32) == 0;
    memzero(word, sizeof(word));
    memzero(&item, sizeof(item));
    if (match) {
      fetch_erc7730_text(workflow,
                         field->list.enum_entries[field->list_next - 1u][1]);
    } else {
      next_erc7730_enum_key(workflow);
    }
    return;
  }
  if (selection_kind == ERC7730_SELECTION_LITERAL) {
    Erc7730Literal literal;
    if (!erc7730_program_literal_complete(&workflow->selection.literal,
                                          &literal)) {
      fail_erc7730_domain();
      return;
    }
    if (workflow->domain_field <= 2 && literal.kind == 4 &&
        literal.length == 2) {
      const uint16_t string_index =
          (uint16_t)((literal.value[0] << 8) | literal.value[1]);
      if (!erc7730_workflow_select_string(workflow, string_index)) {
        fail_erc7730_domain();
        return;
      }
      workflow->display_stage = ERC7730_DISPLAY_DOMAIN_STRING;
      send_erc7730_definition_request();
      return;
    }
    if (!eip712_stream_domain_matches(workflow->domain_field, literal.kind,
                                      literal.value, literal.length, false) ||
        !continue_erc7730_domain_checks(workflow))
      fail_erc7730_domain();
    return;
  }
  if (selection_kind == ERC7730_SELECTION_STRING &&
      workflow->display_stage == ERC7730_DISPLAY_DOMAIN_STRING) {
    const char* value;
    size_t length;
    if (!erc7730_workflow_selected_string(workflow, &value, &length) ||
        !eip712_stream_domain_matches(workflow->domain_field, 4,
                                      (const uint8_t*)value, length, false) ||
        !continue_erc7730_domain_checks(workflow))
      fail_erc7730_domain();
    return;
  }
  if (selection_kind == ERC7730_SELECTION_DISPLAY) {
    Erc7730DisplayInstruction instruction;
    uint16_t instruction_count = 0;
    if (!erc7730_workflow_selected_display(workflow, &instruction,
                                           &instruction_count) ||
        instruction_count == 0) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 display instruction"));
      return;
    }
    if (workflow->display_stage == ERC7730_DISPLAY_NONE) {
      if (instruction.opcode != 1 || !erc7730_cap_display(&instruction, 0) ||
          !erc7730_workflow_select_string(workflow, instruction.a)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 intent instruction"));
        return;
      }
      workflow->display_stage = ERC7730_DISPLAY_INTENT_STRING;
      send_erc7730_definition_request();
      return;
    }
    const bool executable =
        erc7730_cap_display(&instruction, workflow->display_index);
    if (workflow->display_stage == ERC7730_DISPLAY_INSTRUCTION &&
        instruction.opcode == 10 && executable) {
      if (workflow->typed_data) {
        const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
        if (ui != ERC7730_UI_OK) {
          fail_erc7730_ui(workflow, ui);
          return;
        }
        const bool trusted =
            erc7730_workflow_certified(workflow) &&
            erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY;
        if (workflow->identity.settlement &&
            !confirm_erc7730_settle(workflow, trusted))
          return;
        erc7730_workflow_abort(workflow);
        if (eip712_stream_next()->kind == EIP712_REQ_DONE
                ? !(trusted ? eip712_stream_show_rest()
                            : eip712_stream_show_raw())
                : !eip712_stream_definition_accepted()) {
          eip712_stream_abort();
          signed_metadata_tokens_clear();
          fsm_sendFailure(FailureType_Failure_SyntaxError,
                          _("Unable to resume certified EIP-712"));
          layoutHome();
          return;
        }
        eip712_pump();
      } else {
        finish_erc7730_calldata(workflow);
      }
      return;
    }
    if (workflow->display_stage == ERC7730_DISPLAY_INSTRUCTION &&
        (instruction.opcode == 2 || instruction.opcode == 3) && executable) {
      const uint16_t parts = erc7730_workflow_intent_parts(workflow);
      if (workflow->display_index > parts || parts > UINT8_MAX) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 intent instruction"));
        return;
      }
      workflow->intent_part = (uint8_t)workflow->display_index;
      workflow->intent_parts = (uint8_t)parts;
      workflow->intent_value = instruction.opcode == 3;
      bool selected;
      if (instruction.opcode == 2) {
        selected = erc7730_workflow_select_string(workflow, instruction.a);
        workflow->display_stage = ERC7730_DISPLAY_ARG_STRING;
      } else {
        workflow->current_formatter = instruction.a;
        selected = erc7730_workflow_select_formatter(workflow, instruction.a);
        workflow->display_stage = ERC7730_DISPLAY_FORMATTER;
      }
      if (!selected) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 intent instruction"));
        return;
      }
      send_erc7730_definition_request();
      return;
    }
    if (workflow->display_stage == ERC7730_DISPLAY_INSTRUCTION && executable &&
        instruction.opcode >= 5 && instruction.opcode <= 8) {
      bool ok = true;
      if (instruction.opcode == 7) {
        /* Count the array first; the verifier refused nesting. */
        ok = !workflow->iterating &&
             erc7730_workflow_select_path(workflow, instruction.a);
        if (ok) {
          workflow->iteration_begin = workflow->display_index;
          workflow->iteration_end = instruction.c;
          workflow->display_stage = ERC7730_DISPLAY_ITERATION;
          send_erc7730_definition_request();
          return;
        }
      } else if (instruction.opcode == 8) {
        ok = workflow->iterating && instruction.a == workflow->iteration_begin;
        /* The element's last field was shown. */
        if (ok && workflow->identity.settlement)
          erc7730_settle_end_item(&workflow->settle,
                                  workflow->identity.chain_id);
        if (ok && ++workflow->iteration_index < workflow->iteration_count) {
          workflow->display_index = workflow->iteration_begin;
        } else {
          workflow->iterating = false;
        }
      }
      /* Groups only group: their fields show their own labels. */
      if (!ok || !erc7730_workflow_advance_display(workflow)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 display instruction"));
        return;
      }
      send_erc7730_definition_request();
      return;
    }
    if (workflow->display_stage != ERC7730_DISPLAY_INSTRUCTION ||
        instruction.opcode != 4 || !executable) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unsupported ERC-7730 field instruction"));
      return;
    }
    workflow->current_formatter = instruction.b;
    if (!erc7730_workflow_select_string(workflow, instruction.a)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 field label"));
      return;
    }
    workflow->display_stage = ERC7730_DISPLAY_LABEL;
    send_erc7730_definition_request();
    return;
  }
  if (selection_kind == ERC7730_SELECTION_STRING) {
    if (workflow->display_stage == ERC7730_DISPLAY_INTENT_STRING) {
      if (!erc7730_workflow_preserve_selected_string(workflow, true)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 intent"));
        return;
      }
      workflow->display_stage = ERC7730_DISPLAY_INSTRUCTION;
      workflow->display_index = 1;
      if (!erc7730_workflow_select_display(workflow, 1)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Missing ERC-7730 display instruction"));
        return;
      }
      send_erc7730_definition_request();
      return;
    }
    if (workflow->display_stage == ERC7730_DISPLAY_ARG_STRING ||
        workflow->display_stage == ERC7730_DISPLAY_ARG_MESSAGE) {
      const char* value = NULL;
      size_t length = 0;
      char text[ERC7730_PROGRAM_MAX_STRING_LENGTH + 1u];
      if (!erc7730_workflow_selected_string(workflow, &value, &length) ||
          length == 0 || length >= sizeof(text)) {
        fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                           _("Invalid ERC-7730 formatter argument"));
        return;
      }
      memcpy(text, value, length);
      text[length] = '\0';
      if (workflow->display_stage == ERC7730_DISPLAY_ARG_MESSAGE) {
        show_erc7730_value(workflow, text);
      } else {
        char escaped[ERC7730_FORMATTED_VALUE_MAX + 1u];
        /* A signed constant or an intent text part: signer-authored. */
        if (erc7730_format_label((const uint8_t*)text, length, escaped,
                                 sizeof(escaped))) {
          show_erc7730_field(workflow, escaped);
        } else {
          fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                             _("Unable to format ERC-7730 field"));
        }
        memzero(escaped, sizeof(escaped));
      }
      memzero(text, sizeof(text));
      return;
    }
    if (workflow->display_stage != ERC7730_DISPLAY_LABEL ||
        !erc7730_workflow_preserve_selected_string(workflow, false) ||
        !erc7730_workflow_select_formatter(workflow,
                                           workflow->current_formatter)) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 field formatter"));
      return;
    }
    workflow->display_stage = ERC7730_DISPLAY_FORMATTER;
    send_erc7730_definition_request();
    return;
  }
  if (selection_kind == ERC7730_SELECTION_FORMATTER) {
    Erc7730Formatter formatter;
    const bool begun =
        workflow->display_stage == ERC7730_DISPLAY_FORMATTER &&
        erc7730_workflow_selected_formatter(workflow, &formatter) &&
        erc7730_workflow_field_begin(workflow, &formatter);
    memzero(&formatter, sizeof(formatter));
    if (!begun) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Unsupported ERC-7730 formatter"));
      return;
    }
    resolve_erc7730_argument(workflow);
    return;
  }
  if (selection_kind != ERC7730_SELECTION_PATH) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 selection state"));
    return;
  }
  Erc7730Path path;
  if ((workflow->display_stage != ERC7730_DISPLAY_PATH &&
       workflow->display_stage != ERC7730_DISPLAY_ITERATION) ||
      !erc7730_workflow_selected_path(workflow, &path)) {
    memzero(&path, sizeof(path));
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid ERC-7730 value path"));
    return;
  }
  if (workflow->display_stage == ERC7730_DISPLAY_ITERATION &&
      workflow->typed_data) {
    /* Count the array in one more walk of the message. */
    const bool started =
        erc7730_workflow_start_eip712_length(workflow, &path) &&
        eip712_stream_resume_for_field();
    memzero(&path, sizeof(path));
    if (!started) {
      fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                         _("Invalid ERC-7730 iteration"));
      return;
    }
    eip712_pump();
    return;
  }
  if (workflow->display_stage == ERC7730_DISPLAY_ITERATION) {
    start_erc7730_calldata(workflow, &path);
  } else {
    follow_erc7730_path(workflow, &path);
  }
  memzero(&path, sizeof(path));
}

void fsm_msgEthereumTxMetadata(const EthereumTxMetadata* msg) {
  CHECK_INITIALIZED

  /* A token identity: only a KeepKey-certified entry can pass, and it names a
   * token without describing a transaction, so it needs no AdvancedMode and
   * leaves no claim. Sent before the description and the signing request. */
  if (msg->has_key_id && msg->key_id == METADATA_KEYID_TOKEN_IDENTITY) {
    CHECK_PIN
    RESP_INIT(EthereumMetadataAck);
    const MetadataClassification r =
        msg->has_signed_payload
            ? signed_metadata_add_token_identity(msg->signed_payload.bytes,
                                                 msg->signed_payload.size)
            : METADATA_MALFORMED;
    resp->classification = (uint32_t)r;
    resp->has_display_summary = true;
    strlcpy(resp->display_summary,
            r == METADATA_VERIFIED ? "Token identity" : "Invalid",
            sizeof(resp->display_summary));
    msg_write(MessageType_MessageType_EthereumMetadataAck, resp);
    return;
  }

  /* An address-book proof (KKABPRF1) is signed by this wallet's own attestor
   * key and only labels a plain recipient; it never enables blind signing, so
   * it needs no AdvancedMode. */
  const bool contact_proof =
      msg->has_signed_payload && msg->signed_payload.size >= 8 &&
      memcmp(msg->signed_payload.bytes, "KKABPRF1", 8) == 0;

  /* Runtime signers need AdvancedMode. The v3 shape check grants no trust;
   * signed_metadata_process() verifies and SignTx refuses a failed claim. */
  const bool certified =
      msg->has_signed_payload && msg->has_key_id &&
      signed_metadata_is_certified_envelope(
          msg->signed_payload.bytes, msg->signed_payload.size, msg->key_id);

  if (!contact_proof && !certified &&
      !storage_isPolicyEnabled("AdvancedMode")) {
    ethereum_signing_abort();
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("AdvancedMode required for clearsign metadata"));
    layoutHome();
    return;
  }
  CHECK_PIN

  /* Metadata during signing never reaches here: the dispatch hook refuses
   * it (see keepkey_before_message_dispatch()). */

  /* Range-check the uint32 wire value against the slot count BEFORE it is
   * narrowed to the uint8 slot index below: (uint8_t)256 would alias slot 0.
   * A slot that cannot exist is a malformed request, not an "Invalid"
   * classification. The one value at or above the slot count that is valid is
   * the reserved certified-delegate sentinel. */
  CHECK_PARAM(!msg->has_key_id || msg->key_id < METADATA_MAX_KEYS ||
                  msg->key_id == METADATA_KEYID_DELEGATE,
              _("clearsign metadata key_id out of range"));

  RESP_INIT(EthereumMetadataAck);

  /* One metadata message per transaction, the last one wins: a contact proof
   * replaces any contract description and vice versa, so a label can never
   * ride along with (or stand in for) a certified description. */
  contact_book_clear();
  if (contact_proof) {
    signed_metadata_clear();
    HDNode* node = attestor_getNode();
    if (!node) return;
    const bool ok = contact_book_process_proof(
        msg->signed_payload.bytes, msg->signed_payload.size, node->public_key);
    memzero(node, sizeof(*node));
    resp->classification = ok ? METADATA_VERIFIED : METADATA_MALFORMED;
    resp->has_display_summary = true;
    strlcpy(resp->display_summary, ok ? "Contact verified" : "Invalid contact",
            sizeof(resp->display_summary));
    msg_write(MessageType_MessageType_EthereumMetadataAck, resp);
    return;
  }

  MetadataClassification result = signed_metadata_process(
      msg->signed_payload.bytes, msg->signed_payload.size,
      msg->has_key_id ? (uint8_t)msg->key_id : 0);

  resp->classification = (uint32_t)result;
  resp->has_display_summary = true;

  switch (result) {
    case METADATA_VERIFIED:
      strlcpy(resp->display_summary, "Verified", sizeof(resp->display_summary));
      break;
    case METADATA_OPAQUE:
      strlcpy(resp->display_summary, "Unverified",
              sizeof(resp->display_summary));
      break;
    case METADATA_MALFORMED:
    default:
      strlcpy(resp->display_summary, "Invalid", sizeof(resp->display_summary));
      break;
  }

  msg_write(MessageType_MessageType_EthereumMetadataAck, resp);
}

void fsm_msgLoadClearsignSigner(const LoadClearsignSigner* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  /* A signer load during signing never reaches here: the dispatch hook
   * refuses it (see keepkey_before_message_dispatch()). */

  CHECK_PARAM(storage_isPolicyEnabled("AdvancedMode"),
              _("AdvancedMode required for clearsign signers"));

  CHECK_PARAM(msg->has_key_id && msg->has_pubkey && msg->has_alias,
              _("key_id, pubkey and alias required"));
  /* Range-check as uint32 BEFORE narrowing: (uint8_t)256 would alias slot 0 */
  CHECK_PARAM(msg->key_id < METADATA_MAX_KEYS, _("key_id out of range"));
  CHECK_PARAM(
      signed_metadata_signer_valid((uint8_t)msg->key_id, msg->pubkey.bytes,
                                   msg->pubkey.size, msg->alias),
      _("Invalid clearsign signer"));

  /* Optional identity icon (1bpp mono RLE). The proto caps icon at 384 bytes;
   * bound the dims too so the render path never scans a bogus geometry. An icon
   * with zero/oversized dims is rejected rather than silently dropped so a
   * malformed upload is visible, not a mystery text-only identity. */
  const uint8_t* icon = NULL;
  uint16_t icon_len = 0;
  uint8_t icon_w = 0, icon_h = 0;
  if (msg->has_icon && msg->icon.size > 0) {
    CHECK_PARAM(msg->icon.size <= METADATA_ICON_MAX, _("icon too large"));
    /* Width is capped at the confirm screen's icon column
     * (LEFT_MARGIN_WITH_ICON = 40), NOT at the 64px height. Title/body text
     * begins at x=40 and the icon is drawn AFTER the text, so a wider
     * host-supplied icon would paint over the alias, fingerprint and the
     * "NOT verified by KeepKey" warning — on the very screen that exists to
     * carry that warning. This is the trust boundary for icons arriving on the
     * wire; signed_metadata_signer_icon() rechecks the session copy at use. */
    CHECK_PARAM(msg->has_icon_width && msg->has_icon_height &&
                    msg->icon_width > 0 &&
                    msg->icon_width <= LEFT_MARGIN_WITH_ICON &&
                    msg->icon_height > 0 && msg->icon_height <= 64,
                _("icon dimensions out of range"));
    /* Reject a malformed RLE stream HERE rather than discovering it at draw
     * time. The render path returns a bool that layout_add_icon() discards, so
     * an undecodable icon would otherwise show no logo while still returning
     * Success — the user would consent to an identity
     * whose logo silently does not exist. Validation is exact (every packet
     * well-formed, no run straddling the image, whole input consumed) and
     * side-effect-free.
     */
    CHECK_PARAM(draw_bitmap_mono_rle_valid(
                    msg->icon.bytes, (uint32_t)msg->icon.size,
                    (uint16_t)msg->icon_width, (uint16_t)msg->icon_height),
                _("invalid icon encoding"));
    icon = msg->icon.bytes;
    icon_len = (uint16_t)msg->icon.size;
    icon_w = (uint8_t)msg->icon_width;
    icon_h = (uint8_t)msg->icon_height;
  }
  bool persist = msg->has_persist && msg->persist;
  CHECK_PARAM(!persist, _("Persistent clearsign signers are disabled"));

  /* Mandatory on-device consent — leads with the identity's logo (if any) +
   * alias + fingerprint. The whole trust model hangs on this confirm; the same
   * fingerprint reappears on every per-tx identity screen. */
  char fingerprint[METADATA_FINGERPRINT_LEN];
  signed_metadata_pubkey_fingerprint(msg->pubkey.bytes, fingerprint);
  if (!signed_metadata_confirm_load(msg->alias, fingerprint, icon, icon_w,
                                    icon_h, icon_len)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Load clearsign signer cancelled"));
    layoutHome();
    return;
  }

  if (!signed_metadata_store_signer((uint8_t)msg->key_id, msg->pubkey.bytes,
                                    msg->alias, icon, icon_w, icon_h, icon_len,
                                    persist)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Clearsign signer could not be loaded"));
    layoutHome();
    return;
  }
  fsm_sendSuccess(_("Clearsign signer loaded"));
  layoutHome();
}

/* How an account is named on screen: "Ethereum Account #0", else its path. */
static void ethereum_account_name(char* name, size_t size,
                                  const uint32_t* address_n, size_t count) {
  const CoinInfo* coin = count == 5 && address_n[0] == (0x80000000 | 44)
                             ? coinBySlip44(address_n[1])
                             : NULL;
  if (!(coin && isEthereumLike(coin->coin_name) &&
        bip32_node_to_string(name, size, coin, address_n, count,
                             /*whole_account=*/false,
                             /*show_addridx=*/false)) &&
      !bip32_path_to_string(name, size, address_n, count)) {
    memset(name, 0, size);
  }
}

/* The account a message is signed from. The key is scrubbed before returning,
 * so none is held across a confirmation: derive it again after approval. On
 * failure the host has its answer. */
static bool ethereum_signer(const uint32_t* address_n, size_t count,
                            char address[43]) {
  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, address_n, count, NULL);
  if (!node) return false;
  uint8_t pubkeyhash[20];
  const bool derived = hdnode_get_ethereum_pubkeyhash(node, pubkeyhash);
  memzero(node, sizeof(*node));
  if (!derived) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Ethereum address derivation failed"));
    layoutHome();
    return false;
  }
  strlcpy(address, "0x", 3);
  ethereum_address_checksum(pubkeyhash, address + 2, false, 0);
  return true;
}

void fsm_msgEthereumGetAddress(EthereumGetAddress* msg) {
  RESP_INIT(EthereumAddress);

  CHECK_INITIALIZED

  CHECK_PIN

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;

  /* Build the whole answer in LOCALS and commit it to `resp` only after the
   * confirmation.
   *
   * `resp` aliases fsm.c's single msg_resp buffer, and confirm_* below runs a
   * message loop: every DebugLink request the emulator harness makes while a
   * screen is up is dispatched from inside it, and those handlers RESP_INIT
   * the same buffer. Anything staged in `resp` before the screen is therefore
   * live across an arbitrary number of foreign writes to it -- which is how
   * EthereumAddress.address_str reached the host as undecodable bytes.
   *
   * fsm_msgNanoGetAddress() already builds into a local and assigns after its
   * confirm; this handler was the one that staged first. */
  uint8_t pubkeyhash[20] = {0};

  if (!hdnode_get_ethereum_pubkeyhash(node, pubkeyhash)) {
    memzero(node, sizeof(*node));
    return;
  }

  bool rskip60 = false;
  uint32_t chain_id = 0;

  if (msg->address_n_count == 5) {
    uint32_t slip44 = msg->address_n[1] & 0x7fffffff;
    // constants from trezor-common/defs/ethereum/networks.json
    switch (slip44) {
      case 137:
        rskip60 = true;
        chain_id = 30;
        break;
      case 37310:
        rskip60 = true;
        chain_id = 31;
        break;
    }
  }

  char address[43] = {'0', 'x'};
  ethereum_address_checksum(pubkeyhash, address + 2, rskip60, chain_id);

  if (msg->has_show_display && msg->show_display) {
    char node_str[NODE_STRING_LENGTH];
    ethereum_account_name(node_str, sizeof(node_str), msg->address_n,
                          msg->address_n_count);

    if (!confirm_ethereum_address(node_str, address)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Show address cancelled"));
      layoutHome();
      return;
    }
  }

  memzero(node, sizeof(*node));

  /* Only now, with no further message loop between here and the write. */
  resp->address.size = sizeof(pubkeyhash);
  memcpy(resp->address.bytes, pubkeyhash, sizeof(pubkeyhash));
  resp->has_address_str = true;
  strlcpy(resp->address_str, address, sizeof(resp->address_str));

  msg_write(MessageType_MessageType_EthereumAddress, resp);
  layoutHome();
}

// cppcheck-suppress constParameterPointer -- protobuf dispatcher ABI is mutable
void fsm_msgEthereumSignMessage(EthereumSignMessage* msg) {
  RESP_INIT(EthereumMessageSignature);

  CHECK_INITIALIZED

  CHECK_PIN

  /* A zero-length message is not a message. confirm_bytes() renders size 0 as
     the literal "(no data)" and returns whatever the owner pressed, so without
     this the device would sign a payload no screen ever showed -- the same
     hole already closed on the TON and Solana paths. (`message` is a required
     field here, so nanopb rejects an omitted one during decode; only the empty
     case reaches this far.) */
  if (msg->message.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Missing message"));
    layoutHome();
    return;
  }

  /* Merge note (#432 vs this branch): release/7.14.2 gated Ethereum message
   * signing behind AdvancedMode, which blocks every Sign-In-With-Ethereum flow
   * on a default device until the user explicitly enables blind signing.
   * AdvancedMode is session-scoped and is cleared on lock.
   * review_message() shows the whole message, which is what that gate was
   * standing in for: every character of a text, of white space only that it is
   * there, and every other byte in hex. Full disclosure is both the stronger
   * security property and the one that does not break default-configuration
   * signing, so the gate is dropped here in favour of it.
   *
   * Bytes that are not text (a Safe safeTxHash signed with eth_sign, say) are
   * shown as 0x hex under their own title, the way Ledger and Trezor show a
   * binary message and the way the dapp prints the hash, so the owner can
   * compare the two. The title tells them apart from a text message that
   * happens to read "0x...". */
  char address[43], account[NODE_STRING_LENGTH];
  if (!ethereum_signer(msg->address_n, msg->address_n_count, address)) return;
  ethereum_account_name(account, sizeof(account), msg->address_n,
                        msg->address_n_count);

  const bool text = confirm_is_text(msg->message.bytes, msg->message.size);
  const ButtonRequestType button = ButtonRequestType_ButtonRequest_ProtectCall;
  const char* title =
      text ? _("Sign Ethereum Message") : _("Sign Binary Message");
  bool read;
  if (!text && msg->message.size == 32) {
    char hex[67];
    read =
        erc7730_format_hex(msg->message.bytes, 32, hex, sizeof(hex)) &&
        review(button, title, "%s\nIt can approve a payment from a Safe.", hex);
  } else {
    read = review_message(button, title, msg->message.bytes, msg->message.size,
                          text);
  }
  if (!read ||
      !confirm(button, _("Sign Message From"), "%s %s", account, address)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;

  ethereum_message_sign(msg, node, resp);
  memzero(node, sizeof(*node));
  layoutHome();
}

void fsm_msgEthereumVerifyMessage(const EthereumVerifyMessage* msg) {
  CHECK_PARAM(msg->has_address, _("No address provided"));
  CHECK_PARAM(msg->has_message, _("No message provided"));

  if (ethereum_message_verify(msg) != 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Invalid signature"));
    return;
  }

  char address[43] = {'0', 'x'};
  ethereum_address_checksum(msg->address.bytes, address + 2, false, 0);
  if (!confirm_address(_("Confirm Signer"), address)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  if (!confirm_bytes(ButtonRequestType_ButtonRequest_Other,
                     _("Ethereum Message Verified"), msg->message.bytes,
                     msg->message.size)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }
  fsm_sendSuccess(_("Message verified"));

  layoutHome();
}

void fsm_msgEthereumSignTypedHash(const EthereumSignTypedHash* msg) {
  RESP_INIT(EthereumTypedDataSignature);

  CHECK_INITIALIZED

  CHECK_PIN

  if (!ethereum_typed_hash_policy_allows(
          storage_isPolicyEnabled("AdvancedMode"))) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Enable AdvancedMode to blind-sign typed hashes"));
    layoutHome();
    return;
  }

  if (msg->domain_separator_hash.size != 32 ||
      (msg->has_message_hash && msg->message_hash.size != 32)) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Invalid EIP-712 hash length"));
    return;
  }

  if (!confirm(ButtonRequestType_ButtonRequest_Other, "EIP-712 Blind Sign",
               "Cannot verify these hashes. Trust the host?")) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  /* Not const: every exit past this point has to scrub the node.
   *
   * `node` is the shared fsm_derived_node scratch. A Cancel answered at any of
   * the confirmations below is consumed by confirm_screen() and returned as a
   * refusal -- it never reaches fsm_msgCancel(), so nothing else runs
   * fsm_abort_workflows() on the way out. Each early return here was therefore
   * leaving a derived private key resident, and so was the success path. */
  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;

  uint8_t pubkeyhash[20] = {0};
  if (!hdnode_get_ethereum_pubkeyhash(node, pubkeyhash)) {
    memzero(node, sizeof(*node));
    layoutHome();
    return;
  }

  resp->address[0] = '0';
  resp->address[1] = 'x';
  ethereum_address_checksum(pubkeyhash, resp->address + 2, false, 0);

  // No message hash when setting primaryType="EIP712Domain"
  // https://ethereum-magicians.org/t/eip-712-standards-clarification-primarytype-as-domaintype/3286
  char str[64 + 1];
  int ctr;

  if (!confirm(ButtonRequestType_ButtonRequest_Other, "Verify Address",
               "Confirm address: %s", resp->address)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  for (ctr = 0; ctr < 64 / 2; ctr++) {
    snprintf(&str[2 * ctr], 3, "%02x", msg->domain_separator_hash.bytes[ctr]);
  }
  if (!confirm(ButtonRequestType_ButtonRequest_Other, "Typed Data domain",
               "Confirm hash digest: %s", str)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  if (msg->has_message_hash) {
    for (ctr = 0; ctr < 64 / 2; ctr++) {
      snprintf(&str[2 * ctr], 3, "%02x", msg->message_hash.bytes[ctr]);
    }
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "Typed Data message",
                 "Confirm hash digest: %s", str)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  } else {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "Typed Data message",
                 "Confirm: No message")) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  ethereum_typed_hash_sign(msg, node, resp);
  memzero(node, sizeof(*node));
  layoutHome();
}

void fsm_msgEthereum712TypesValues(Ethereum712TypesValues* msg) {
  (void)msg;

  CHECK_INITIALIZED

  CHECK_PIN

  /* The whole-JSON parser is withdrawn: it cannot guarantee that every value
   * shown is the canonical value EIP-712 hashes. The message stays on the wire
   * and fails closed; typed data is signed through the streamed path. */
  fsm_sendFailure(
      FailureType_Failure_Other,
      _("Structured EIP-712 disabled pending canonical display hardening"));
  layoutHome();
}

/* The name record sent ahead of THIS typed-data request; taken (and the
 * metadata cleared) when the request begins, so no exit path can leave it
 * to name a later one. */
static MetadataNameRecord typed_data_name;

/* ── Structured EIP-712 ──────────────────────────────────────────────
 *
 * The walk in eip712_stream.c never writes a message. It describes what it
 * wants next and these three handlers emit it, because msg_resp and the HD
 * node live here. One pump serves all three so the wire behaviour has exactly
 * one definition.
 */
static void eip712_emit_request(void) {
  const Eip712Next* next = eip712_stream_next();

  switch (next->kind) {
    case EIP712_REQ_DEFINITION: {
      Eip712DomainFacts facts;
      Erc7730CatalogIdentity identity;
      if (!eip712_stream_domain_facts(&facts) || !facts.has_chain_id ||
          !facts.has_primary_type_hash ||
          !erc7730_catalog_preloaded(&identity) ||
          !erc7730_catalog_matches_eip712(
              &identity, facts.chain_id, facts.verifying_contract,
              facts.has_verifying_contract, facts.primary_type_hash) ||
          !erc7730_workflow_begin_eip712(erc7730_workflow_state(), &identity)) {
        memzero(&facts, sizeof(facts));
        memzero(&identity, sizeof(identity));
        eip712_stream_abort();
        erc7730_workflow_abort(erc7730_workflow_state());
        erc7730_catalog_clear_preload();
        fsm_sendFailure(FailureType_Failure_SyntaxError,
                        _("ERC-7730 definition does not match typed data"));
        layoutHome();
        return;
      }
      memzero(&facts, sizeof(facts));
      memzero(&identity, sizeof(identity));
      request_first_definition();
      return;
    }
    case EIP712_REQ_STRUCT: {
      RESP_INIT(EthereumTypedDataStructRequest);
      strlcpy(resp->name, next->struct_name, sizeof(resp->name));
      note_workflow_progress();
      step_reply(MessageType_MessageType_EthereumTypedDataStructRequest, resp);
      return;
    }
    case EIP712_REQ_VALUE: {
      RESP_INIT(EthereumTypedDataValueRequest);
      resp->member_path_count = next->member_path_len;
      memcpy(resp->member_path, next->member_path,
             next->member_path_len * sizeof(uint32_t));
      resp->has_value_offset = next->has_value_offset;
      resp->value_offset = next->value_offset;
      note_workflow_progress();
      step_reply(MessageType_MessageType_EthereumTypedDataValueRequest, resp);
      return;
    }
    case EIP712_REQ_DONE: {
      Erc7730Workflow* workflow = erc7730_workflow_state();
      if (workflow->phase == ERC7730_WORKFLOW_TYPED_DATA ||
          (workflow->typed_root &&
           workflow->phase == ERC7730_WORKFLOW_CALLDATA)) {
        if (!erc7730_workflow_eip712_finish(workflow) ||
            !erc7730_workflow_eip712_commit(workflow, next->domain_separator,
                                            next->message_hash)) {
          erc7730_workflow_abort(workflow);
          eip712_stream_abort();
          fsm_sendFailure(FailureType_Failure_SyntaxError,
                          _("Certified EIP-712 value was not found"));
          layoutHome();
          return;
        }
        if (!workflow->typed_data) {
          EthereumSignTx unused = {0};
          confirm_erc7730_intent_and_continue(&unused);
          return;
        }
        const Erc7730UiResult ui = confirm_erc7730_source_and_intent(workflow);
        if (ui != ERC7730_UI_OK) {
          erc7730_workflow_abort(workflow);
          eip712_stream_abort();
          fsm_sendFailure(
              ui == ERC7730_UI_INVALID ? FailureType_Failure_SyntaxError
                                       : FailureType_Failure_ActionCancelled,
              ui == ERC7730_UI_INVALID ? _("Invalid ERC-7730 signer or intent")
                                       : _("Signing cancelled by user"));
          layoutHome();
          return;
        }
        if (workflow->display_stage == ERC7730_DISPLAY_ITERATION) {
          begin_erc7730_iteration(workflow);
        } else {
          deliver_erc7730_capture(workflow);
        }
        return;
      }
      /* The walk has finished; keep only its result. */
      const Eip712Next done = *next;
      eip712_stream_abort();
      /* Permit2 in words: who may take what, until when (SRS-7.16 §3.7).
       * A certified name record for this spender on this chain names it. */
      if (done.permit2.valid) {
        const bool named =
            typed_data_name.valid &&
            typed_data_name.chain_id == done.permit2.chain_id &&
            memcmp(typed_data_name.address, done.permit2.spender, 20) == 0;
        const bool ok = eip712_permit2_review(
            &done.permit2,
            signed_metadata_record_token(
                &typed_data_name, done.permit2.chain_id, done.permit2.token),
            named ? typed_data_name.name : NULL, typed_data_name.alias,
            typed_data_name.fp8, signed_metadata_review_emit, NULL);
        memzero(&typed_data_name, sizeof(typed_data_name));
        if (!ok) {
          fsm_sendFailure(FailureType_Failure_ActionCancelled,
                          _("Signing cancelled by user"));
          layoutHome();
          return;
        }
      }
      /* sign(keccak(0x19 || 0x01 || domainSeparator || hashStruct(message))),
       * or keccak(0x19 || 0x01 || domainSeparator) for a domain-only type. */
      uint8_t preimage[66];
      preimage[0] = 0x19;
      preimage[1] = 0x01;
      memcpy(preimage + 2, done.domain_separator, 32);
      memcpy(preimage + 34, done.message_hash, 32);
      uint8_t sighash[32];
      keccak_256(preimage, done.domain_only ? 34 : sizeof(preimage), sighash);

      /* Not const: node is the shared fsm_derived_node scratch and holds a
       * private key, so every exit below scrubs it (same rule as
       * process_ethereum_xfer(); 7.15 audit F059). Neither the node nor the
       * msg_resp arena is held across the confirmation below: a DebugLink
       * request answered during it reuses the arena, and dispatch clears the
       * derived node. The address is kept in a local and the key is derived
       * again only after approval. */
      char address[43];
      if (!ethereum_signer(done.address_n, done.address_n_count, address))
        return;

      /* The one screen that names the action being authorised and the
       * account authorising it; every leaf before it was part of the review.
       * A message or a domain with no member had no screen, so it is named
       * here as empty. */
      if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Sign Typed Data",
                   "Sign %s%s%s\nfrom %s?",
                   (done.domain_only ? done.domain_empty : done.message_empty)
                       ? "EMPTY "
                       : "",
                   done.primary_type,
                   done.domain_only    ? " (domain only)"
                   : done.domain_empty ? " (EMPTY domain)"
                                       : "",
                   address)) {
        fsm_sendFailure(FailureType_Failure_ActionCancelled,
                        _("Signing cancelled by user"));
        layoutHome();
        return;
      }

      HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, done.address_n,
                                        done.address_n_count, NULL);
      if (!node) return;
      uint8_t sig[64];
      uint8_t v = 0;
      const int signed_rc = ecdsa_sign_digest(&secp256k1, node->private_key,
                                              sighash, sig, &v, NULL);
      memzero(node, sizeof(*node));
      if (signed_rc != 0) {
        fsm_sendFailure(FailureType_Failure_Other, _("Signing failed"));
        layoutHome();
        return;
      }
      RESP_INIT(EthereumTypedDataSignature);
      memcpy(resp->address, address, sizeof(address));
      resp->signature.size = 65;
      memcpy(resp->signature.bytes, sig, 64);
      resp->signature.bytes[64] = 27 + v;
      resp->has_domain_separator_hash = true;
      resp->domain_separator_hash.size = 32;
      memcpy(resp->domain_separator_hash.bytes, done.domain_separator, 32);
      resp->has_msg_hash = !done.domain_only;
      resp->has_message_hash = !done.domain_only;
      resp->message_hash.size = done.domain_only ? 0 : 32;
      memcpy(resp->message_hash.bytes, done.message_hash, 32);
      msg_write(MessageType_MessageType_EthereumTypedDataSignature, resp);
      layoutHome();
      return;
    }
    case EIP712_REQ_CANCELLED:
      erc7730_workflow_abort(erc7730_workflow_state());
      erc7730_catalog_clear_preload();
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("EIP-712 cancelled"));
      layoutHome();
      return;
    case EIP712_REQ_FAIL:
      erc7730_workflow_abort(erc7730_workflow_state());
      erc7730_catalog_clear_preload();
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      next->error ? next->error : "EIP-712 error");
      layoutHome();
      return;
    default:
      fsm_sendFailure(FailureType_Failure_Other, _("EIP-712 internal state"));
      layoutHome();
      return;
  }
}

static void clear_idle_typed_tokens(void) {
  if (eip712_stream_waiting() == EIP712_IDLE &&
      !erc7730_workflow_active(erc7730_workflow_state()))
    signed_metadata_tokens_clear();
}

static void eip712_pump(void) {
  eip712_emit_request();
  clear_idle_typed_tokens();
}

static void start_typed_data(const EthereumSignTypedData* msg) {
  /* First, before any exit: this request owns the record sent ahead of it. */
  signed_metadata_take_name(&typed_data_name);
  CHECK_INITIALIZED
  CHECK_PIN

  /* This is the canonical device-driven stream, not the withdrawn whole-JSON
   * parser and not the blind typed-hash endpoint. Every leaf is validated,
   * rendered and hashed from the same bytes, so AdvancedMode is neither needed
   * nor consulted. */
  if (!ethereum_streamed_eip712_enabled()) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Structured EIP-712 is unavailable"));
    layoutHome();
    return;
  }

  Erc7730CatalogIdentity definition;
  const bool certified = erc7730_catalog_preloaded(&definition);
  if (certified && !definition.root_signed &&
      !storage_isPolicyEnabled("AdvancedMode")) {
    memzero(&definition, sizeof(definition));
    erc7730_catalog_clear_preload();
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("AdvancedMode required for ERC-7730"));
    layoutHome();
    return;
  }
  memzero(&definition, sizeof(definition));
  eip712_stream_begin(msg, certified);
  eip712_emit_request();
}

void fsm_msgEthereumSignTypedData(const EthereumSignTypedData* msg) {
  start_typed_data(msg);
  clear_idle_typed_tokens();
}

void fsm_msgEthereumTypedDataStructAck(const EthereumTypedDataStructAck* msg) {
  CHECK_INITIALIZED
  eip712_stream_on_struct(msg);
  eip712_pump();
}

void fsm_msgEthereumTypedDataValueAck(const EthereumTypedDataValueAck* msg) {
  CHECK_INITIALIZED
  uint32_t member_path[EIP712_MAX_DEPTH + 2];
  size_t member_path_count = 0;
  const Eip712Next* requested = eip712_stream_next();
  if (requested->kind == EIP712_REQ_VALUE) {
    member_path_count = requested->member_path_len;
    memcpy(member_path, requested->member_path,
           member_path_count * sizeof(uint32_t));
  }
  Erc7730Workflow* workflow = erc7730_workflow_state();
  if (workflow->typed_data && workflow->phase == ERC7730_WORKFLOW_TYPED_DATA &&
      erc7730_workflow_certified(workflow) &&
      erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY &&
      workflow->calldata.capture_locate && member_path_count == 2 &&
      member_path[0] == 1 && member_path[1] == 2 &&
      !eip712_stream_cover_safe_data()) {
    fail_erc7730_field(workflow, FailureType_Failure_SyntaxError,
                       _("Invalid certified Safe data path"));
    return;
  }
  if (!eip712_stream_on_value(msg)) {
    memzero(member_path, sizeof(member_path));
    eip712_pump();
    return;
  }
  const bool captured = workflow->calldata.capture_found;
  /* The stream accepted this ack, so an offset marks a later chunk of a long
   * value and a total length marks its first. */
  if ((workflow->phase == ERC7730_WORKFLOW_TYPED_DATA ||
       (workflow->typed_root &&
        workflow->phase == ERC7730_WORKFLOW_CALLDATA)) &&
      !erc7730_workflow_eip712_observe(workflow, member_path, member_path_count,
                                       msg->value.bytes, msg->value.size,
                                       msg->has_value_total_length
                                           ? msg->value_total_length
                                           : msg->value.size,
                                       msg->has_value_offset)) {
    memzero(member_path, sizeof(member_path));
    eip712_stream_abort();
    erc7730_workflow_abort(workflow);
    signed_metadata_tokens_clear();
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("EIP-712 value does not match certified definition"));
    layoutHome();
    return;
  }
  /* This value is the field's: the field shows it, the last walk does not.
   * An iteration's count is shown by its fields' "i of n" titles, so an
   * empty array, which shows no field, is left for the last walk. A Safe
   * call shows its own value and authority, not the leaves its definition
   * names for them (erc7730_workflow_safe_exec_field): those stay. */
  const bool empty_count =
      workflow->display_stage == ERC7730_DISPLAY_ITERATION &&
      msg->value.size == 2 && msg->value.bytes[0] == 0 &&
      msg->value.bytes[1] == 0;
  if (workflow->phase == ERC7730_WORKFLOW_TYPED_DATA && !captured &&
      workflow->calldata.capture_found && !empty_count &&
      (workflow->field.kind != 13 || workflow->field.pending_role < 17) &&
      erc7730_workflow_certified(workflow) &&
      erc7730_workflow_tier(workflow) == METADATA_TIER_KEEPKEY)
    eip712_stream_leaf_covered();
  memzero(member_path, sizeof(member_path));
  eip712_pump();
}
