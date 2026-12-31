/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2026 KeepKey
 *
 * This library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

// ── HiveGetPublicKey ──────────────────────────────────────────────────────

void fsm_msgHiveGetPublicKey(const HiveGetPublicKey* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  // Only a full Hive SLIP-0048 path may be derived and labelled as a Hive key.
  if (!hive_slip48_path_valid(msg->address_n, msg->address_n_count)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive SLIP-0048 path"));
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  // Debug-link reads during confirms reuse msg_resp: build it last.
  uint8_t raw_public_key[33];
  memcpy(raw_public_key, node->public_key, sizeof(raw_public_key));
  memzero(node, sizeof(*node));
  char public_key[sizeof(((HivePublicKey*)0)->public_key)];
  if (!hive_getPublicKey(raw_public_key, public_key, sizeof(public_key))) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Failed to encode Hive public key"));
    layoutHome();
    return;
  }

  if (msg->has_show_display && msg->show_display) {
    // Label from the derived path, never the host-supplied msg->role.
    const char* role_label = "Hive Public Key";
    if (msg->address_n_count >= 3) {
      switch (msg->address_n[2] & 0x7FFFFFFFu) {
        case 0:
          role_label = "Hive Owner Key";
          break;
        case 1:
          role_label = "Hive Active Key";
          break;
        case 3:
          role_label = "Hive Memo Key";
          break;
        case 4:
          role_label = "Hive Posting Key";
          break;
        default:
          break;
      }
    }
    /* An STM key outgrows the address layout's text area, which truncates
     * silently; confirm_bytes() pages it so every character is shown, and the
     * QR follows on its own screen. */
    if (!confirm_bytes(ButtonRequestType_ButtonRequest_Address, role_label,
                       (const uint8_t*)public_key, strlen(public_key)) ||
        !confirm_qr(role_label, public_key)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, _("Cancelled"));
      layoutHome();
      return;
    }
  }

  RESP_INIT(HivePublicKey);
  resp->has_raw_public_key = true;
  resp->raw_public_key.size = 33;
  memcpy(resp->raw_public_key.bytes, raw_public_key, 33);
  resp->has_public_key = true;
  strlcpy(resp->public_key, public_key, sizeof(resp->public_key));
  msg_write(MessageType_MessageType_HivePublicKey, resp);
  layoutHome();
}

// ── HiveGetPublicKeys ─────────────────────────────────────────────────────

void fsm_msgHiveGetPublicKeys(const HiveGetPublicKeys* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  uint32_t account_index = msg->has_account_index ? msg->account_index : 0;
  // Bit 31 is the hardening flag; accepting it would alias a lower account.
  if (account_index > 0x7FFFFFFFu) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive account index"));
    layoutHome();
    return;
  }

  HDNode* root = fsm_getDerivedNode(SECP256K1_NAME, NULL, 0, NULL);
  if (!root) return;

  char keys[4][sizeof(((HivePublicKeys*)0)->owner_key)];
  bool keys_ok = hive_getPublicKeys(
      root, account_index, keys[0], sizeof(keys[0]), keys[1], sizeof(keys[1]),
      keys[2], sizeof(keys[2]), keys[3], sizeof(keys[3]));
  memzero(root, sizeof(*root));
  if (!keys_ok) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Failed to derive Hive keys"));
    layoutHome();
    return;
  }

  if (msg->has_show_display && msg->show_display) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "Hive Keys",
                 "Export all Hive keys for account %u?",
                 (unsigned int)account_index)) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, _("Cancelled"));
      layoutHome();
      return;
    }
  }

  RESP_INIT(HivePublicKeys);
  resp->has_owner_key = true;
  resp->has_active_key = true;
  resp->has_memo_key = true;
  resp->has_posting_key = true;
  strlcpy(resp->owner_key, keys[0], sizeof(resp->owner_key));
  strlcpy(resp->active_key, keys[1], sizeof(resp->active_key));
  strlcpy(resp->memo_key, keys[2], sizeof(resp->memo_key));
  strlcpy(resp->posting_key, keys[3], sizeof(resp->posting_key));
  msg_write(MessageType_MessageType_HivePublicKeys, resp);
  layoutHome();
}

// ── HiveSignTx (transfer) ─────────────────────────────────────────────────

// All callers validate the length before choosing the consent flow.
static bool hive_is_mainnet(bool present, const uint8_t* chain) {
  static const uint8_t mainnet[HIVE_CHAIN_ID_LEN] = HIVE_CHAIN_ID;
  return !present || memcmp(chain, mainnet, sizeof(mainnet)) == 0;
}

static bool hive_confirm_custom_chain(const uint8_t* chain) {
  char hex[2 * HIVE_CHAIN_ID_LEN + 1];
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < HIVE_CHAIN_ID_LEN; ++i) {
    hex[2 * i] = digits[chain[i] >> 4];
    hex[2 * i + 1] = digits[chain[i] & 15];
  }
  hex[sizeof(hex) - 1] = 0;
  return confirm_bytes(ButtonRequestType_ButtonRequest_ProtectCall,
                       "Custom Hive chain", (const uint8_t*)hex,
                       sizeof(hex) - 1);
}

void fsm_msgHiveSignTx(const HiveSignTx* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  if (msg->has_memo &&
      strnlen(msg->memo, sizeof(msg->memo)) > HIVE_MAX_MEMO_LEN) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Hive memo too long (max 440 bytes)"));
    layoutHome();
    return;
  }

  if (!hive_validateTransfer(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive transaction fields"));
    layoutHome();
    return;
  }

  if (!hive_slip48_path_valid_for_role(msg->address_n, msg->address_n_count,
                                       HIVE_ROLE_ACTIVE)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive SLIP-0048 path"));
    layoutHome();
    return;
  }

  const bool is_mainnet =
      hive_is_mainnet(msg->has_chain_id, msg->chain_id.bytes);
  if (!is_mainnet && !hive_confirm_custom_chain(msg->chain_id.bytes)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  const char* wire_symbol;
  const char* display_symbol;
  uint8_t prec;
  if (!hive_transferAsset(msg, &wire_symbol, &display_symbol, &prec)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Unsupported Hive asset symbol or precision"));
    layoutHome();
    return;
  }
  (void)wire_symbol;
  char suffix[sizeof(msg->asset_symbol) + 2];  // leading space + symbol + NUL
  snprintf(suffix, sizeof(suffix), " %s", display_symbol);
  char amount_str[32];
  bn_format_uint64(msg->amount, NULL, suffix, prec, 0, false, amount_str,
                   sizeof(amount_str));

  if (is_mainnet && !contact_book_confirm_address("hive:beeab0de", msg->to)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }
  if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Send Hive",
               "Send %s to @%s?", amount_str, msg->to)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  if (msg->has_memo && strlen(msg->memo) > 0) {
    if (!confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmMemo, "Memo",
                       (const uint8_t*)msg->memo, strlen(msg->memo))) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Sign Transaction",
               "Sign Hive transaction from @%s?", msg->from)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  // Debug-link reads during the confirms reuse msg_resp; init it here.
  RESP_INIT(HiveSignedTx);
  hive_signTx(node, msg, resp);
  memzero(node, sizeof(*node));

  if (!resp->has_signature) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Hive signing failed"));
    layoutHome();
    return;
  }

  msg_write(MessageType_MessageType_HiveSignedTx, resp);
  layoutHome();
}

// ── Account create/update shared preparation ──────────────────────────────
// Owner-role path check, chain consent, the four device-derived role keys
// (owner, active, posting, memo) and the signing node. On NULL nothing secret
// remains and the host has been answered.

static HDNode* hive_prepare_account_keys(
    const uint32_t* address_n, uint32_t address_n_count, bool has_chain_id,
    const uint8_t* chain_id, uint8_t keys[4][33], char owner_stm[64]) {
  if (!hive_slip48_path_valid_for_role(address_n, address_n_count,
                                       HIVE_ROLE_OWNER)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive SLIP-0048 path"));
    layoutHome();
    return NULL;
  }
  if (!hive_is_mainnet(has_chain_id, chain_id) &&
      !hive_confirm_custom_chain(chain_id)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return NULL;
  }

  // Derive the role keys BEFORE the signing node: it overwrites the root
  // static buffer.
  HDNode* root = fsm_getDerivedNode(SECP256K1_NAME, NULL, 0, NULL);
  if (!root) return NULL;
  const uint32_t acc_hardened = address_n[3] | 0x80000000u;
  const bool keys_ok =
      hive_deriveRawKey(root, HIVE_ROLE_OWNER, acc_hardened, keys[0]) &&
      hive_deriveRawKey(root, HIVE_ROLE_ACTIVE, acc_hardened, keys[1]) &&
      hive_deriveRawKey(root, HIVE_ROLE_POSTING, acc_hardened, keys[2]) &&
      hive_deriveRawKey(root, HIVE_ROLE_MEMO, acc_hardened, keys[3]);
  memzero(root, sizeof(*root));
  if (!keys_ok) {
    memzero(keys, 4 * 33);
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Failed to derive Hive keys"));
    layoutHome();
    return NULL;
  }

  HDNode* node =
      fsm_getDerivedNode(SECP256K1_NAME, address_n, address_n_count, NULL);
  if (!node) {
    memzero(keys, 4 * 33);
    return NULL;
  }
  hdnode_fill_public_key(node);

  // The device-derived owner key is shown so the user can verify it.
  if (!hive_getPublicKey(keys[0], owner_stm, 64)) {
    memzero(node, sizeof(*node));
    memzero(keys, 4 * 33);
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Failed to encode Hive owner key"));
    layoutHome();
    return NULL;
  }
  return node;
}

static void hive_account_cancel(HDNode* node, uint8_t keys[4][33]) {
  memzero(node, sizeof(*node));
  memzero(keys, 4 * 33);
  fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
  layoutHome();
}

// ── HiveSignAccountCreate ─────────────────────────────────────────────────
// Role keys are device-derived; host-supplied key strings are never signed.

void fsm_msgHiveSignAccountCreate(const HiveSignAccountCreate* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  if (!hive_validateAccountCreate(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive transaction fields"));
    layoutHome();
    return;
  }

  uint8_t keys[4][33];
  char key_stm[64];
  HDNode* node = hive_prepare_account_keys(msg->address_n, msg->address_n_count,
                                           msg->has_chain_id,
                                           msg->chain_id.bytes, keys, key_stm);
  if (!node) return;

  // Show the host-chosen account index the new keys come from; the device
  // cannot tell whether that index is already in use on-chain.
  if (!confirm(
          ButtonRequestType_ButtonRequest_ConfirmOutput, "Create Hive Account",
          "Create @%s secured by KeepKey?\n\nAll keys from Hive account %u.",
          msg->new_account_name, (unsigned)(msg->address_n[3] & 0x7FFFFFFFu))) {
    hive_account_cancel(node, keys);
    return;
  }

  // Every authority the new account gets, in full; keys[] order is owner,
  // active, posting, memo.
  const char* const key_titles[4] = {"Owner Key", "Active Key", "Posting Key",
                                     "Memo Key"};
  for (int i = 0; i < 4; i++) {
    if (!hive_getPublicKey(keys[i], key_stm, sizeof(key_stm)) ||
        !confirm_bytes(ButtonRequestType_ButtonRequest_Other, key_titles[i],
                       (const uint8_t*)key_stm, strlen(key_stm))) {
      hive_account_cancel(node, keys);
      return;
    }
  }

  char fee_str[32];
  uint64_t fee = msg->has_fee_amount ? msg->fee_amount : 3000;
  snprintf(fee_str, sizeof(fee_str), "%" PRIu64 ".%03" PRIu64 " HIVE",
           fee / 1000, fee % 1000);
  if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Creation Fee",
               "Fee: %s paid by @%s", fee_str, msg->creator)) {
    hive_account_cancel(node, keys);
    return;
  }

  RESP_INIT(HiveSignedAccountCreate);
  hive_signAccountCreate(node, msg, keys[0], keys[1], keys[2], keys[3], resp);
  memzero(node, sizeof(*node));
  memzero(keys, sizeof(keys));

  if (!resp->has_signature) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Hive account_create signing failed"));
    layoutHome();
    return;
  }

  msg_write(MessageType_MessageType_HiveSignedAccountCreate, resp);
  layoutHome();
}

// ── HiveSignAccountUpdate ─────────────────────────────────────────────────
// New role keys are device-derived; host new_*_key strings are never signed.

void fsm_msgHiveSignAccountUpdate(const HiveSignAccountUpdate* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  if (!hive_validateAccountUpdate(msg)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive transaction fields"));
    layoutHome();
    return;
  }

  uint8_t keys[4][33];
  char owner_stm[64];
  HDNode* node = hive_prepare_account_keys(
      msg->address_n, msg->address_n_count, msg->has_chain_id,
      msg->chain_id.bytes, keys, owner_stm);
  if (!node) return;

  // The update writes single-key owner, active and posting authorities and a
  // new memo key: every app grant (account_auth), co-signer and extra key on
  // the account is dropped. Say so, and name the key set being installed.
  if (!confirm(ButtonRequestType_ButtonRequest_ProtectCall,
               "Update Hive Account",
               "Replace ALL keys of @%s with KeepKey account %u keys?",
               msg->account, (unsigned)(msg->address_n[3] & 0x7FFFFFFFu)) ||
      !confirm(ButtonRequestType_ButtonRequest_ProtectCall,
               "Update Hive Account",
               "Owner, active, posting and memo keys are replaced. All app "
               "grants and other keys are removed.")) {
    hive_account_cancel(node, keys);
    return;
  }

  // Show device-derived owner key so user can verify it's their device.
  if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Owner Key", "%s",
               owner_stm)) {
    hive_account_cancel(node, keys);
    return;
  }

  RESP_INIT(HiveSignedAccountUpdate);
  hive_signAccountUpdate(node, msg, keys[0], keys[1], keys[2], keys[3], resp);
  memzero(node, sizeof(*node));
  memzero(keys, sizeof(keys));

  if (!resp->has_signature) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Hive account_update signing failed"));
    layoutHome();
    return;
  }

  msg_write(MessageType_MessageType_HiveSignedAccountUpdate, resp);
  layoutHome();
}

// ── HiveSignMessage (Keychain signBuffer) ─────────────────────────────────
// The Hive dApp login primitive: Aioha / Keychain-SDK dApps authenticate by
// having the account sign a challenge string, then recover the pubkey and
// check it against the account's authority on-chain. Contract (hive-js
// Signature.signBuffer): sig over SHA256(raw message bytes) — no chain_id,
// no prefix. Roles: posting/active/memo, Keychain's requestSignBuffer
// surface. owner' is deliberately rejected — no consumer offers it, and the
// cold owner key must not be normalized into dApp flows. The full path
// shape is still enforced like the tx handlers.

/* Defined below with the SignOperations helpers; SignMessage needs it first. */
static bool hive_confirm_slice(ButtonRequestType type, const char* title,
                               const uint8_t* s, uint16_t len);

static bool hive_slip48_message_path_ok(const uint32_t* address_n,
                                        uint32_t count,
                                        const char** role_label) {
  if (!hive_slip48_path_valid(address_n, count)) return false;
  switch (address_n[2]) {
    case HIVE_ROLE_ACTIVE:
      *role_label = "active";
      return true;
    case HIVE_ROLE_MEMO:
      *role_label = "memo";
      return true;
    case HIVE_ROLE_POSTING:
      *role_label = "posting";
      return true;
    default:
      return false;
  }
}

void fsm_msgHiveSignMessage(const HiveSignMessage* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  if (!msg->has_message || msg->message.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Missing message"));
    layoutHome();
    return;
  }

  // Mirrors the proto max_size cap so proto and code can never disagree
  // (the memo-length lesson from the transfer handler).
  if (msg->message.size > HIVE_MAX_MESSAGE_LEN) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Hive message too long (max 1024 bytes)"));
    layoutHome();
    return;
  }

  // A Hive TRANSACTION digest is SHA256(chain_id || tx), and this message
  // digest is SHA256(message) — so a "message" that begins with the mainnet
  // chain-id bytes would hash to a broadcastable transaction's digest. No
  // legitimate challenge starts with the chain id; refuse the collision.
  const uint8_t hive_chain_id[HIVE_CHAIN_ID_LEN] = HIVE_CHAIN_ID;
  if (msg->message.size >= HIVE_CHAIN_ID_LEN &&
      memcmp(msg->message.bytes, hive_chain_id, HIVE_CHAIN_ID_LEN) == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Message must not start with the Hive chain ID"));
    layoutHome();
    return;
  }

  const char* role_label = NULL;
  if (!hive_slip48_message_path_ok(msg->address_n, msg->address_n_count,
                                   &role_label)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive SLIP-0048 path"));
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  // Domain-separate messages from transactions. A Hive TRANSACTION digest is
  // SHA256(chain_id || serialized_tx), where the 32-byte chain_id and the
  // serialized Graphene fields (ref_block_prefix, expiration, ...) are BINARY.
  // Constraining signable messages to printable ASCII puts them in a domain
  // disjoint from every transaction preimage — for ANY chain id, not just
  // mainnet — so a binary "message" equal to C || serialized_tx can no longer
  // be signed into a valid transaction signature on a fork chain C. This is the
  // real fix; the mainnet-only prefix reject above is a belt-and-suspenders
  // subset of it. hive-js signBuffer signs printable challenges, so nothing
  // legitimate is lost. (A prefix blacklist could never be complete because the
  // host chooses the chain id; a printable-only whitelist is complete by
  // construction against binary preimages.)
  if (!hive_message_is_printable(msg->message.bytes, msg->message.size)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Hive messages must be printable text"));
    layoutHome();
    return;
  }

  // Page the FULL message (72-char ASCII pages) so no trailing content is ever
  // truncated behind a benign-looking prefix, and name the signing key.
  if (!confirm(ButtonRequestType_ButtonRequest_ProtectCall, "Sign Hive Message",
               "Signing with %s key of account %u", role_label,
               (unsigned)(msg->address_n[3] & 0x7FFFFFFFu)) ||
      !hive_confirm_slice(ButtonRequestType_ButtonRequest_ProtectCall,
                          "Hive Message", msg->message.bytes,
                          (uint16_t)msg->message.size)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  // Debug-link reads during the confirms reuse msg_resp; init it here.
  RESP_INIT(HiveSignedMessage);
  hive_signMessage(node, msg, resp);
  memzero(node, sizeof(*node));

  if (!resp->has_signature) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Hive message signing failed"));
    layoutHome();
    return;
  }

  msg_write(MessageType_MessageType_HiveSignedMessage, resp);
  layoutHome();
}

// ── HiveSignOperations (parsed generic op signing) ────────────────────────
// The host serializes the transaction; firmware parses the Graphene bytes,
// clear-signs the ops it recognizes (vote, comment, custom_json), and
// refuses everything else — no blind-sign fallback. Everything shown on the
// OLED is re-derived from the bytes being signed, so a host serializer bug
// can only produce a node rejection, never a silent wrong-sign.

// Dedicated path validator: {posting', active'} ONLY, pinned to the tx tier.
// Do NOT fold into hive_slip48_message_path_ok — that one deliberately
// accepts memo' (a legitimate signBuffer target), but no Graphene operation
// uses memo authority; a memo-path vote must be refused here, not
// discovered at the chain. owner' is likewise excluded.
static bool hive_slip48_ops_path_ok(const uint32_t* address_n, uint32_t count,
                                    bool needs_active) {
  return hive_slip48_path_valid_for_role(
      address_n, count, needs_active ? HIVE_ROLE_ACTIVE : HIVE_ROLE_POSTING);
}

// User-controlled string fields are paged in full. Printable fields are shown
// as text; fields containing non-ASCII bytes are shown as complete hex rather
// than a short preview. Page boundaries are selected with the same font and
// word-wrapping calculation used by draw_string(), so no signed suffix can be
// pushed below the OLED's three visible body rows.

static bool hive_slice_is_ascii(const uint8_t* s, uint16_t len) {
  bool ascii = true;
  for (uint16_t i = 0; i < len; i++) {
    if (s[i] < 0x20 || s[i] > 0x7e) {
      ascii = false;
      break;
    }
  }
  return ascii;
}

static uint16_t hive_rendered_page_len(const uint8_t* s, uint16_t len,
                                       bool ascii) {
  if (len == 0) return 0;

  if (ascii) {
    size_t candidate = len;
    if (candidate >= BODY_CHAR_MAX) candidate = BODY_CHAR_MAX - 1;
    return (uint16_t)calc_str_page(get_body_font(), (const char*)s, candidate,
                                   BODY_WIDTH, BODY_ROWS);
  }

  uint16_t candidate = len;
  if (candidate > (BODY_CHAR_MAX - 1) / 2) candidate = (BODY_CHAR_MAX - 1) / 2;
  char rendered[BODY_CHAR_MAX];
  for (uint16_t i = 0; i < candidate; i++) {
    snprintf(rendered + 2 * i, 3, "%02x", s[i]);
  }
  size_t chars = calc_str_page(get_body_font(), rendered, 2 * candidate,
                               BODY_WIDTH, BODY_ROWS);
  return (uint16_t)(chars / 2);
}

static bool hive_confirm_slice(ButtonRequestType type, const char* title,
                               const uint8_t* s, uint16_t len) {
  if (len == 0) return confirm(type, title, "(empty)");

  bool ascii = hive_slice_is_ascii(s, len);
  if (ascii && (memchr(s, ' ', len) || memchr(s, '\\', len)))
    return confirm_bytes(type, title, s, len);
  uint16_t pages = 0;
  uint16_t offset = 0;
  while (offset < len) {
    uint16_t take = hive_rendered_page_len(s + offset, len - offset, ascii);
    if (take == 0) return false;
    offset = (uint16_t)(offset + take);
    pages++;
  }

  offset = 0;
  for (uint16_t page = 0; page < pages; page++) {
    uint16_t take = hive_rendered_page_len(s + offset, len - offset, ascii);
    if (take == 0) return false;

    char page_title[TITLE_CHAR_MAX];
    if (pages > 1 || !ascii) {
      snprintf(page_title, sizeof(page_title),
               ascii ? "%s %u/%u" : "%s Hex %u/%u", title, (unsigned)(page + 1),
               (unsigned)pages);
    } else {
      strlcpy(page_title, title, sizeof(page_title));
    }

    if (ascii) {
      char rendered[BODY_CHAR_MAX];
      memcpy(rendered, s + offset, take);
      rendered[take] = '\0';
      if (!confirm(type, page_title, "%s", rendered)) return false;
    } else {
      char rendered[BODY_CHAR_MAX];
      for (uint16_t i = 0; i < take; i++) {
        snprintf(rendered + 2 * i, 3, "%02x", s[offset + i]);
      }
      if (!confirm(type, page_title, "%s", rendered)) return false;
    }
    offset = (uint16_t)(offset + take);
  }
  return true;
}

// "1.234 HIVE" — precision comes from the asset bytes being signed, which
// the parser has already pinned to the symbol's protocol-fixed value.
static void hive_format_asset(const uint8_t* a, char* out, size_t out_len) {
  char suffix[9];  // space + longest symbol ("VESTS") + NUL
  snprintf(suffix, sizeof(suffix), " %s", hive_assetSymbol(a));
  bn_format_uint64(hive_assetAmount(a), NULL, suffix, hive_assetPrecision(a), 0,
                   false, out, out_len);
}

// Basis points (0..10000) as "12.34%".
static void hive_format_percent(int16_t bp, char* out, size_t out_len) {
  snprintf(out, out_len, "%d.%02d%%", bp / 100, bp % 100);
}

static void hive_copy_slice(char* out, size_t out_len, const uint8_t* s,
                            uint16_t len) {
  if (out_len == 0) return;
  size_t take = len;
  if (take >= out_len) take = out_len - 1;
  // An absent optional field has a null pointer and zero length.
  if (take != 0) memcpy(out, s, take);
  out[take] = '\0';
}

// Magi router swap, every field the signature covers (see
// hive_vsc_swap_decode): what is sold, the least accepted back, the full
// recipient, and any referral fee. Amounts use each asset's own decimals.
static bool hive_confirm_vsc_swap(const HiveVscSwap* sw, const char* name) {
  // The decoder guarantees a single payload terminator, then 1..9 RC digits.
  const uint8_t* rc = sw->recipient.p;
  while (*rc != '}') rc++;
  rc += sizeof("}\",\"rc_limit\":") - 1;
  const uint8_t* comma = memchr(rc, ',', 10);
  if (!comma) return false;
  char in_a[24], out_a[24], in_sym[5], out_sym[5];
  hive_copy_slice(in_sym, sizeof(in_sym), sw->asset_in.p, sw->asset_in.n);
  hive_copy_slice(out_sym, sizeof(out_sym), sw->asset_out.p, sw->asset_out.n);
  for (char* q = in_sym; *q; q++) *q &= ~0x20;
  for (char* q = out_sym; *q; q++) *q &= ~0x20;
  hive_vsc_format_units(&sw->amount_in, 3, in_a, sizeof(in_a));
  hive_vsc_format_units(&sw->min_out, out_sym[0] == 'B' ? 8 : 3, out_a,
                        sizeof(out_a));
  char dest[33];
  hive_copy_slice(dest, sizeof(dest), sw->dest_chain.p, sw->dest_chain.n);
  if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Magi Swap",
               "Sell %s %s\nfrom @%s\nRC limit %.*s", in_a, in_sym, name,
               (int)(comma - rc), (const char*)rc))
    return false;
  // The router checks the minimum on the swap itself, then takes the bridge
  // fees out of BTC it sends off Magi. MAGI or no chain keeps it there.
  const bool bridged =
      out_sym[0] == 'B' && dest[0] && strcasecmp(dest, "MAGI") != 0;
  if (!confirm(
          ButtonRequestType_ButtonRequest_ConfirmOutput, "Magi Minimum",
          "%s\n%s %s%s%s",
          bridged ? "Swap minimum, before bridge fees" : "Receive at least",
          out_a, out_sym, dest[0] ? "\non " : "", dest))
    return false;
  if (!hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Magi Recipient", sw->recipient.p, sw->recipient.n))
    return false;
  if (sw->beneficiary.n) {
    char ben[33], bps[6];
    hive_copy_slice(ben, sizeof(ben), sw->beneficiary.p, sw->beneficiary.n);
    hive_copy_slice(bps, sizeof(bps), sw->ref_bps.p, sw->ref_bps.n);
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Magi Referral",
                 "Referral fee %s bps\nto %s", bps, ben))
      return false;
  }
  return true;
}

void fsm_msgHiveSignOperations(const HiveSignOperations* msg) {
  CHECK_INITIALIZED
  CHECK_PIN

  if (!msg->has_serialized_tx || msg->serialized_tx.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Missing serialized transaction"));
    layoutHome();
    return;
  }

  /* Keep the parsed operations local to this request. Their slices borrow
   * from the decoded message. Check the linked image's SRAM budget and
   * stack-depth reports for the current memory margins. */
  HiveParsedTx parsed;
  const char* parse_err = hive_parseOperations(
      msg->serialized_tx.bytes, msg->serialized_tx.size, &parsed);
  if (parse_err) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _(parse_err));
    layoutHome();
    return;
  }

  if (!hive_slip48_ops_path_ok(msg->address_n, msg->address_n_count,
                               parsed.needs_active)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    parsed.needs_active
                        ? _("Invalid Hive SLIP-0048 path (needs active')")
                        : _("Invalid Hive SLIP-0048 path (needs posting')"));
    layoutHome();
    return;
  }

  if (msg->has_chain_id && msg->chain_id.size != HIVE_CHAIN_ID_LEN) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid Hive transaction fields"));
    layoutHome();
    return;
  }

  // Same consent as every other Hive signing flow: a custom signing domain is
  // shown before anything is derived or approved.
  const bool is_mainnet =
      hive_is_mainnet(msg->has_chain_id, msg->chain_id.bytes);
  if (!is_mainnet && !hive_confirm_custom_chain(msg->chain_id.bytes)) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  HDNode* node = fsm_getDerivedNode(SECP256K1_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  // Confirm operation summaries and payloads, then show a final sign prompt.
  for (uint8_t i = 0; i < parsed.num_ops; i++) {
    const HiveTxOp* op = &parsed.ops[i];
    char name[17];  // hive account names are <= 16 chars, length-validated
    hive_copy_slice(name, sizeof(name), op->acct, op->acct_len);

    bool approved = false;
    switch (op->op_type) {
      case HIVE_OP_VOTE: {
        char target[17];
        hive_copy_slice(target, sizeof(target), op->target, op->target_len);
        int w = op->weight < 0 ? -op->weight : op->weight;
        approved =
            confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                    op->weight < 0 ? "Downvote" : "Vote",
                    "@%s -> @%s at %d.%02d%%", name, target, w / 100, w % 100);
        if (approved) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Vote Target", op->detail, op->detail_len);
        }
        break;
      }
      case HIVE_OP_COMMENT: {
        char parent[17];
        hive_copy_slice(parent, sizeof(parent), op->parent_author,
                        op->parent_author_len);
        approved =
            op->is_top_level
                // Same op for a new post and an edit of an existing one.
                ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Post",
                          "Create or edit post by @%s?", name)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Comment", "Reply by @%s to @%s?", name, parent);
        if (approved) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput,
              op->is_top_level ? "Post Category" : "Reply Target",
              op->parent_permlink, op->parent_permlink_len);
        }
        if (approved) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Post Permlink",
              op->permlink, op->permlink_len);
        }
        if (approved && op->target_len > 0) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Post Title", op->target, op->target_len);
        }
        if (approved) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Post Body", op->detail, op->detail_len);
        }
        if (approved && op->json_metadata_len > 0) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Post Metadata",
              op->json_metadata, op->json_metadata_len);
        }
        break;
      }
      case HIVE_OP_CUSTOM_JSON: {
        approved = true;
        for (uint8_t a = 0; approved && a < op->n_auths; a++) {
          char auth_name[17];
          hive_copy_slice(auth_name, sizeof(auth_name), op->auth_acct[a],
                          op->auth_acct_len[a]);
          approved = confirm(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Custom JSON Auth",
              "%u/%u: @%s\n%s key", (unsigned)(a + 1), (unsigned)op->n_auths,
              auth_name, op->needs_active ? "Active" : "Posting");
        }
        if (approved) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Custom JSON ID", op->target, op->target_len);
        }
        HiveVscSwap swap;
        // The JSON's network and contract IDs only identify the expected
        // router within the Hive mainnet signing domain.
        if (approved && is_mainnet && op->needs_active && op->n_auths == 1 &&
            op->target_len == 8 && memcmp(op->target, "vsc.call", 8) == 0 &&
            hive_vsc_swap_decode(op->detail, op->detail_len, op->auth_acct[0],
                                 op->auth_acct_len[0], &swap)) {
          approved = hive_confirm_vsc_swap(&swap, name);
        } else if (approved) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Custom JSON", op->detail, op->detail_len);
        }
        break;
      }
      case HIVE_OP_TRANSFER_TO_VESTING: {
        char amount[40], target[17];
        hive_format_asset(op->assets[0], amount, sizeof(amount));
        hive_copy_slice(target, sizeof(target), op->target, op->target_len);
        if (is_mainnet && !contact_book_confirm_address(
                              "hive:beeab0de", op->target_len ? target : name))
          break;
        approved =
            op->target_len == 0
                ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Power Up", "Power up\n%s\nto @%s", amount, name)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Power Up", "%s\nfrom @%s\nto @%s", amount, name,
                          target);
        break;
      }
      case HIVE_OP_WITHDRAW_VESTING: {
        char amount[40];
        hive_format_asset(op->assets[0], amount, sizeof(amount));
        approved =
            hive_assetAmount(op->assets[0]) == 0
                ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Stop Power Down", "Cancel power down\nfor @%s", name)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Power Down", "Power down\n%s\nfrom @%s", amount,
                          name);
        break;
      }
      case HIVE_OP_LIMIT_ORDER_CREATE: {
        char sell[40], receive[40];
        hive_format_asset(op->assets[0], sell, sizeof(sell));
        hive_format_asset(op->assets[1], receive, sizeof(receive));
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Limit Order", "@%s sells\n%s\nfor >= %s", name,
                           sell, receive);
        if (approved) {
          // Order id and fill_or_kill decide whether an unfilled order rests
          // on the book or is discarded, so they get their own screen rather
          // than being crowded off the first one. Expiry is the signed Unix
          // time as a UTC date to the second.
          unsigned year, month, day;
          const uint32_t secs = op->expiration % 86400u;
          erc7730_civil_from_days(op->expiration / 86400u, &year, &month, &day);
          approved = confirm(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Order Terms",
              "Order #%u\n%s\nExpires %04u-%02u-%02u %02u:%02u:%02u UTC",
              (unsigned)op->req_id, op->flag ? "Fill or kill" : "Partial fills",
              year, month, day, (unsigned)(secs / 3600u),
              (unsigned)(secs / 60u % 60u), (unsigned)(secs % 60u));
        }
        break;
      }
      case HIVE_OP_LIMIT_ORDER_CANCEL:
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Cancel Order", "Cancel order #%u\nfor @%s?",
                           (unsigned)op->req_id, name);
        break;
      case HIVE_OP_CONVERT: {
        char amount[40];
        hive_format_asset(op->assets[0], amount, sizeof(amount));
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Convert", "Convert %s\nto HIVE for @%s\n(#%u)",
                           amount, name, (unsigned)op->req_id);
        break;
      }
      case HIVE_OP_COMMENT_OPTIONS: {
        char max_payout[40], percent[16];
        hive_format_asset(op->assets[0], max_payout, sizeof(max_payout));
        hive_format_percent(op->weight, percent, sizeof(percent));
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Payout Options", "@%s\nMax %s\nHBD half kept %s",
                           name, max_payout, percent);
        if (approved) {
          approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                             "Payout Options", "Upvotes: %s\nCuration: %s",
                             op->flag ? "allowed" : "disabled",
                             op->flag2 ? "allowed" : "disabled");
        }
        // Beneficiaries divert payout to other accounts — each one is
        // confirmed individually rather than summarized as a count.
        for (uint8_t b = 0; approved && b < op->n_benef; b++) {
          char benef[17], benef_pct[16];
          hive_copy_slice(benef, sizeof(benef), op->benef_acct[b],
                          op->benef_acct_len[b]);
          hive_format_percent((int16_t)op->benef_weight[b], benef_pct,
                              sizeof(benef_pct));
          approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                             "Payout Beneficiary", "%u/%u: @%s\ngets %s",
                             (unsigned)(b + 1), (unsigned)op->n_benef, benef,
                             benef_pct);
        }
        if (approved) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Payout Permlink",
              op->permlink, op->permlink_len);
        }
        break;
      }
      case HIVE_OP_TRANSFER_TO_SAVINGS:
      case HIVE_OP_TRANSFER_FROM_SAVINGS: {
        char amount[40], target[17];
        bool deposit = (op->op_type == HIVE_OP_TRANSFER_TO_SAVINGS);
        hive_format_asset(op->assets[0], amount, sizeof(amount));
        hive_copy_slice(target, sizeof(target), op->target, op->target_len);
        if (is_mainnet &&
            !contact_book_confirm_address("hive:beeab0de", target))
          break;
        // One variable per row. A 16-character account name sharing a row
        // with a label can wrap into a fourth row, which the display drops
        // silently — and here that row carries the destination account.
        // req_id is deliberately not shown: it is a cancellation handle, not
        // a fund-routing field, and crowding it in costs the destination row.
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           deposit ? "Savings Deposit" : "Savings Withdraw",
                           "%s\nfrom @%s\nto @%s", amount, name, target);
        // to != from pays another account, not the user's own savings.
        if (approved && (op->target_len != op->acct_len ||
                         memcmp(op->target, op->acct, op->acct_len) != 0)) {
          approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                             "To Another Account",
                             "Funds go to @%s,\nnot to @%s.", target, name);
        }
        if (approved && op->detail_len > 0) {
          approved =
              hive_confirm_slice(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 "Savings Memo", op->detail, op->detail_len);
        }
        break;
      }
      case HIVE_OP_CLAIM_REWARD_BALANCE: {
        char hive_amt[40], hbd_amt[40], vests_amt[40];
        hive_format_asset(op->assets[0], hive_amt, sizeof(hive_amt));
        hive_format_asset(op->assets[1], hbd_amt, sizeof(hbd_amt));
        hive_format_asset(op->assets[2], vests_amt, sizeof(vests_amt));
        // Three assets plus the account name cannot share one screen: the
        // OLED body fits exactly three rows (layout.c places rows at y =
        // 24/38/52 and draw_char_with_shift silently drops any glyph past
        // y+height > 64), so a fourth row would be signed but never shown.
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Claim Rewards", "@%s claims\n%s\n%s", name,
                           hive_amt, hbd_amt);
        if (approved) {
          approved =
              confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                      "Claim Rewards", "@%s claims\n%s", name, vests_amt);
        }
        break;
      }
      case HIVE_OP_DELEGATE_VESTING_SHARES: {
        char amount[40], target[17];
        hive_format_asset(op->assets[0], amount, sizeof(amount));
        hive_copy_slice(target, sizeof(target), op->target, op->target_len);
        if (is_mainnet && hive_assetAmount(op->assets[0]) > 0 &&
            !contact_book_confirm_address("hive:beeab0de", target))
          break;
        approved =
            hive_assetAmount(op->assets[0]) == 0
                ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Remove Delegation",
                          "@%s removes its\ndelegation to @%s?", name, target)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "Delegate", "@%s delegates\n%s\nto @%s", name, amount,
                          target);
        break;
      }
      case HIVE_OP_ACCOUNT_UPDATE2:
        approved = confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Profile Update", "Update profile\nof @%s?", name);
        if (approved && op->detail_len > 0) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Account Metadata",
              op->detail, op->detail_len);
        }
        if (approved && op->json_metadata_len > 0) {
          approved = hive_confirm_slice(
              ButtonRequestType_ButtonRequest_ConfirmOutput, "Profile Metadata",
              op->json_metadata, op->json_metadata_len);
        }
        break;
      default:
        break;  // unreachable — parser rejected unknown ops
    }
    if (!approved) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Sign Transaction",
               "Sign %u Hive operation%s with the %s key of account %u?",
               (unsigned)parsed.num_ops, parsed.num_ops == 1 ? "" : "s",
               parsed.needs_active ? "active" : "posting",
               (unsigned)(msg->address_n[3] & 0x7FFFFFFFu))) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
    layoutHome();
    return;
  }

  // Debug-link reads during the confirms reuse msg_resp; init it here.
  RESP_INIT(HiveSignedOperations);
  hive_signOperations(node, msg, resp);
  memzero(node, sizeof(*node));

  if (!resp->has_signature) {
    fsm_sendFailure(FailureType_Failure_FirmwareError,
                    _("Hive operation signing failed"));
    layoutHome();
    return;
  }

  msg_write(MessageType_MessageType_HiveSignedOperations, resp);
  layoutHome();
}
