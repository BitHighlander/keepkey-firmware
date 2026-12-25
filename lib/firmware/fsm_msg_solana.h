/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2025 KeepKey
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

/* Helper: Raw base58 encode (no checksum) for Solana pubkeys/addresses.
 * Uses b58enc() from trezor-crypto, which is the raw base58 encoder.
 * Solana addresses are raw base58-encoded 32-byte Ed25519 public keys. */
static bool solana_base58_encode(const uint8_t* data, size_t data_len,
                                 char* out, size_t* out_len) {
  return b58enc(out, out_len, data, data_len);
}

/* Set only while fsm_msgSolanaSignTx shows a message whose lookup-table keys
 * the host resolved without proof; every such key is shown marked. */
static const SolanaParsedTx* solana_review_host_lut = NULL;
#define SOL_HOST_LUT_MARK "[from lookup table, not verified by KeepKey]\n"
/* A full address (32-44 chars) plus the lookup-table mark. */
#define SOL_ADDR_STR_LEN (45 + sizeof(SOL_HOST_LUT_MARK) - 1)

/* Helper: Base58-encode a 32-byte pubkey for display (full address).
 * Solana base58 addresses are 32-44 chars; out must be SOL_ADDR_STR_LEN.
 * Never truncate — truncation is a spoofing vector. */
static void solana_pubkeyToStr(const uint8_t key[SOL_PUBKEY_SIZE], char* out,
                               size_t out_len) {
  /* A host-resolved key follows its mark: a long body pages by characters,
   * so no page can show any of the key before the mark. */
  size_t mark = 0;
  if (solana_isHostLutKey(solana_review_host_lut, key)) {
    mark = sizeof(SOL_HOST_LUT_MARK) - 1;
    if (out_len < SOL_ADDR_STR_LEN) {
      snprintf(out, out_len, "lookup table key, not verified");
      return;
    }
    memcpy(out, SOL_HOST_LUT_MARK, mark);
  }
  size_t enc_len = out_len - mark;
  /* b58enc null-terminates and sets enc_len including the NUL */
  if (!solana_base58_encode(key, SOL_PUBKEY_SIZE, out + mark, &enc_len)) {
    /* All callers reserve space for the complete base58 encoding. */
    snprintf(out + mark, out_len - mark, "Address unavailable");
  }
}

static bool solana_confirm_account(const char* title, const char* label,
                                   const uint8_t key[SOL_PUBKEY_SIZE]) {
  char s[SOL_ADDR_STR_LEN];
  solana_pubkeyToStr(key, s, sizeof(s));
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title, "%s\n%s",
                 label, s);
}

/* amount, of mint or else lamports, is the payment to key, if stated. */
static bool solana_confirm_paid(const uint8_t key[SOL_PUBKEY_SIZE],
                                const uint8_t* mint, const uint64_t* amount) {
  if (solana_isHostLutKey(solana_review_host_lut, key)) return true;
  char address[45];
  size_t len = sizeof(address);
  return !solana_base58_encode(key, SOL_PUBKEY_SIZE, address, &len) ||
         ((!amount ||
           contact_book_pay_u64(mint, mint ? SOL_PUBKEY_SIZE : 0, *amount)) &&
          contact_book_confirm_address(
              "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", address));
}

static bool solana_confirm_contact(const uint8_t key[SOL_PUBKEY_SIZE]) {
  return solana_confirm_paid(key, NULL, NULL);
}

/* Lamports moved by anything but a transfer never pay a 1Click deposit. */
static bool solana_confirm_move(const uint8_t key[SOL_PUBKEY_SIZE]) {
  return solana_isHostLutKey(solana_review_host_lut, key) ||
         (contact_book_refuse() && solana_confirm_contact(key));
}

/* Inline keys are signed bytes even if a lookup entry has the same value. */
static bool solana_confirm_inline_key(const char* title, const char* label,
                                      const uint8_t key[SOL_PUBKEY_SIZE]) {
  char address[45];
  size_t size = sizeof(address);
  return solana_base58_encode(key, SOL_PUBKEY_SIZE, address, &size) &&
         confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title, "%s\n%s",
                 label, address);
}

static __attribute__((noinline)) bool solana_confirm_v1_settings(
    const SolanaParsedTx* tx, uint64_t lamports) {
  /* Room for the fee and three settings at their maximum decimal widths. */
  char body[160];
  static const char fee_prefix[] = "Priority fee\n";
  body[0] = '\0';
  if (lamports != 0) {
    memcpy(body, fee_prefix, sizeof(fee_prefix) - 1);
    solana_formatAmount(body + sizeof(fee_prefix) - 1,
                        sizeof(body) - (sizeof(fee_prefix) - 1), lamports);
  }
  return solana_appendV1Settings(tx, body, sizeof(body)) &&
         (!body[0] || confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                              "Fee", "%s", body));
}

/* Priority fee (ceil(cu_price * cu_limit / 1e6) lamports) is charged even on
 * failure, and CU fields show no units, so disclose the MAXIMUM fee in SOL
 * (the derived default limit when none is set; never an understatement). */
static bool solana_confirm_priority_fee(const SolanaParsedTx* tx,
                                        const uint8_t* fee_payer) {
  /* Legacy/v0 with parsed accounts but no exposed instructions has no fee
   * bound. Unparsed future versions have no accounts, and v1 uses its header.
   */
  bool determined =
      tx->is_v1 || tx->num_instructions != 0 || tx->num_accounts == 0;
  for (uint8_t i = 0; !tx->is_v1 && i < tx->num_instructions; i++) {
    const SolanaParsedInstruction* pi = &tx->instructions[i];
    if (pi->type == SOL_INSTR_UNKNOWN &&
        memcmp(pi->program_id, SOL_COMPUTE_BUDGET_PROGRAM, SOL_PUBKEY_SIZE) ==
            0) {
      determined = false;
      break;
    }
  }
  uint64_t lamports;
  bool show;
  if (determined &&
      !solana_reviewPriorityFee(tx, solana_defaultComputeUnitLimit(tx),
                                &lamports, &show)) {
    (void)confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Fee",
                  "Priority fee too large to display. Refusing to sign.");
    return false;
  }
  if (determined && !show) {
    return !tx->is_v1 || solana_confirm_v1_settings(tx, 0);
  }
  if (fee_payer) {
    char payer_str[SOL_ADDR_STR_LEN];
    solana_pubkeyToStr(fee_payer, payer_str, sizeof(payer_str));
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Fee",
                 "Fee payer\n%s", payer_str)) {
      return false;
    }
  }
  if (!determined) {
    return confirm(
        ButtonRequestType_ButtonRequest_ConfirmOutput, "Fee",
        "Priority fee could not be determined from this transaction.");
  }
  if (tx->is_v1) return solana_confirm_v1_settings(tx, lamports);
  char fee_str[40];
  solana_formatAmount(fee_str, sizeof(fee_str), lamports);
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Fee",
                 "Max priority fee\n%s", fee_str);
}

static bool solana_confirm_additional_accounts(
    const SolanaParsedTx* tx, const SolanaParsedInstruction* pi, unsigned first,
    const char* title) {
  /* The schema slot count saturates at 255. Walk the signed operand slice.
   * Legacy/v0 put a compact data length between the operands and data. Each
   * preceding length byte has bit 7 set; decoded account indexes are < 64. */
  const uint8_t* end = pi->data;
  if (!tx->is_v1) {
    --end;
    while (end[-1] & SOL_COMPACT_U16_CONTINUATION) --end;
  }
  for (const uint8_t* slot = pi->acct_indices + first; slot < end; slot++) {
    if (!solana_confirm_account(title, "Additional account",
                                tx->accounts[*slot]))
      return false;
  }
  return true;
}

/* The amount and account roles come from the opcode. MintTo and Burn also
 * name the mint, and their checked variants sign the decimal scale. */
static bool solana_confirm_opaque_token(const SolanaParsedTx* tx,
                                        const SolanaParsedInstruction* pi,
                                        const char* title) {
  const char* source;
  const char* destination;
  switch (pi->type) {
    case SOL_INSTR_TOKEN_TRANSFER:
      source = "Transfer from token account";
      destination = "To token account";
      break;
    case SOL_INSTR_TOKEN_APPROVE:
      source = "Approve spending from";
      destination = "Delegate";
      break;
    case SOL_INSTR_TOKEN_MINT_TO:
      source = "Mint tokens from mint";
      destination = "To token account";
      break;
    case SOL_INSTR_TOKEN_BURN:
      source = "Burn from token account";
      destination = "Token mint";
      break;
    default: /* SetAuthority */
      source = "Change authority on";
      destination = NULL;
      break;
  }
  const uint8_t* slots = pi->acct_indices;
  if (!solana_confirm_account(title, source, tx->accounts[slots[0]]) ||
      (destination &&
       !solana_confirm_account(title, destination, tx->accounts[slots[1]])) ||
      !solana_confirm_account(title, "Current authority", pi->authority) ||
      !solana_confirm_additional_accounts(tx, pi, destination ? 3 : 2, title))
    return false;
  if (pi->type == SOL_INSTR_TOKEN_SET_AUTHORITY) {
    static const char* const roles[] = {"Mint tokens", "Freeze accounts",
                                        "Account owner", "Close account"};
    if (pi->extra_u8 < sizeof(roles) / sizeof(roles[0])) {
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "Authority role: %s", roles[pi->extra_u8]))
        return false;
    } else if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                        "Authority role: %u", pi->extra_u8))
      return false;
    if (pi->data[2])
      return solana_confirm_inline_key(title, "New authority", pi->extra);
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   pi->extra_u8 == 3 ? "Closing authority returns to owner"
                                     : "Remove authority");
  }
  if (!pi->has_mint)
    return confirm(
        ButtonRequestType_ButtonRequest_ConfirmOutput, title,
        "%llu raw units (token and decimals not stated in this instruction)",
        (unsigned long long)pi->amount);
  if (pi->data_len == 10)
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "%llu raw units (signed decimals: %u)",
                   (unsigned long long)pi->amount, pi->extra_u8);
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                 "%llu raw units (decimals not stated in this instruction)",
                 (unsigned long long)pi->amount);
}

static bool solana_confirm_seeded_account(const SolanaParsedTx* tx,
                                          const SolanaParsedInstruction* pi,
                                          const char* title) {
  const uint8_t* seed = pi->data + 44;
  const size_t length = pi->data_len - 92;
  const uint8_t* amounts = seed + length;
  const uint8_t* owner = amounts + 16;
  char sol[32];
  solana_formatAmount(sol, sizeof(sol), solana_instructionU64(amounts));
  if (!solana_confirm_account(title, "Fund from",
                              tx->accounts[pi->acct_indices[0]]) ||
      !solana_confirm_account(title, "Create account",
                              tx->accounts[pi->acct_indices[1]]) ||
      !solana_confirm_inline_key(title, "Base", pi->data + 4) ||
      !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
               "Seed: \"%.*s\"", (int)length, (const char*)seed) ||
      !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
               "Fund with %s", sol) ||
      !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
               "Space %llu bytes",
               (unsigned long long)solana_instructionU64(amounts + 8)))
    return false;
  const char* name;
  if (memcmp(owner, SOL_SYSTEM_PROGRAM, SOL_PUBKEY_SIZE) == 0)
    name = "System";
  else if (memcmp(owner, SOL_STAKE_PROGRAM, SOL_PUBKEY_SIZE) == 0)
    name = "Stake";
  else if (memcmp(owner, SOL_TOKEN_PROGRAM, SOL_PUBKEY_SIZE) == 0)
    name = "SPL Token";
  else if (memcmp(owner, SOL_TOKEN_2022_PROGRAM, SOL_PUBKEY_SIZE) == 0)
    name = "Token-2022";
  else
    return solana_confirm_inline_key(title, "Owner program", owner);
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                 "Owner program: %s", name);
}

static bool solana_confirm_stake_initialize(const SolanaParsedTx* tx,
                                            const SolanaParsedInstruction* pi,
                                            const char* title) {
  const bool checked = pi->type == SOL_INSTR_STAKE_INITIALIZE_CHECKED;
  const uint8_t* slots = pi->acct_indices;
  if (!solana_confirm_account(title, "Initialize stake account",
                              tx->accounts[slots[0]]))
    return false;
  if (checked) {
    if (!solana_confirm_account(title, "Staker", tx->accounts[slots[2]]) ||
        !solana_confirm_account(title, "Withdrawer", tx->accounts[slots[3]]))
      return false;
  } else if (!solana_confirm_inline_key(title, "Staker", pi->data + 4) ||
             !solana_confirm_inline_key(title, "Withdrawer", pi->data + 36)) {
    return false;
  }
  static const uint8_t no_lockup[48] = {0};
  if (checked || memcmp(pi->data + 68, no_lockup, sizeof(no_lockup)) == 0)
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "No lockup");
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                 "Lockup Unix timestamp: %lld",
                 (long long)(int64_t)solana_instructionU64(pi->data + 68)) &&
         confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                 "Lockup epoch: %llu",
                 (unsigned long long)solana_instructionU64(pi->data + 76)) &&
         solana_confirm_inline_key(title, "Lockup custodian", pi->data + 84);
}

static bool solana_confirmInstruction(const SolanaParsedTx* tx,
                                      const SolanaSignTx* msg, uint8_t idx,
                                      bool verified_review) {
  const SolanaParsedInstruction* pi = &tx->instructions[idx];
  char title[32];
  snprintf(title, sizeof(title), "Instr %d/%d", idx + 1, tx->num_instructions);

  switch (pi->type) {
    case SOL_INSTR_SYSTEM_TRANSFER: {
      if (!solana_confirm_paid(pi->to, NULL, &pi->lamports)) return false;
      const bool covered = contact_book_covered();
      if (!solana_confirm_account(title, "Transfer from", pi->from)) {
        return false;
      }
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return covered || confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                title, "Send %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_SYSTEM_CREATE_ACCOUNT_WITH_SEED:
      return solana_confirm_seeded_account(tx, pi, title);

    case SOL_INSTR_SYSTEM_CREATE_ACCOUNT: {
      if (!solana_confirm_account(title, "Fund from", pi->from)) return false;
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char account_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, account_str, sizeof(account_str));
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "Create %s with %s?", account_str, amount_str)) {
        return false;
      }
      char owner_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->extra, owner_str, sizeof(owner_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Owner %s\nSpace %llu bytes?", owner_str,
                     (unsigned long long)pi->extra_value);
    }

    case SOL_INSTR_SYSTEM_ADVANCE_NONCE:
      return solana_confirm_account(title, "Advance nonce account", pi->from);

    case SOL_INSTR_SYSTEM_WITHDRAW_NONCE: {
      if (!solana_confirm_move(pi->to)) return false;
      /* Withdrawing the full balance can destroy the nonce account. */
      if (!solana_confirm_account(title, "Nonce account", pi->from)) {
        return false;
      }
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Withdraw nonce %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_SYSTEM_INITIALIZE_NONCE: {
      if (!solana_confirm_account(title, "Initialize nonce account",
                                  pi->from)) {
        return false;
      }
      char auth_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->authority, auth_str, sizeof(auth_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Nonce authority %s?", auth_str);
    }

    case SOL_INSTR_SYSTEM_AUTHORIZE_NONCE: {
      if (!solana_confirm_account(title, "Nonce account", pi->from)) {
        return false;
      }
      char auth_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->extra, auth_str, sizeof(auth_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Authorize nonce to %s?", auth_str);
    }

    case SOL_INSTR_SYSTEM_ASSIGN: {
      if (!solana_confirm_account(title, "Assign account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "to owner program", pi->extra);
    }

    case SOL_INSTR_SYSTEM_ALLOCATE: {
      if (!solana_confirm_account(title, "Allocate for account", pi->from)) {
        return false;
      }
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Allocate %llu bytes?",
                     (unsigned long long)pi->extra_value);
    }

    case SOL_INSTR_TOKEN_TRANSFER:
    case SOL_INSTR_TOKEN_APPROVE:
    case SOL_INSTR_TOKEN_SET_AUTHORITY:
    case SOL_INSTR_TOKEN_MINT_TO:
    case SOL_INSTR_TOKEN_BURN:
      return solana_confirm_opaque_token(tx, pi, title);

    case SOL_INSTR_TOKEN_TRANSFER_CHECKED: {
      /* Name the program: a Token-2022 mint may withhold a transfer fee. */
      const bool is_token2022 =
          memcmp(pi->program_id, SOL_TOKEN_2022_PROGRAM, SOL_PUBKEY_SIZE) == 0;
      if (!solana_confirm_account(title,
                                  is_token2022
                                      ? "Transfer from Token-2022 account"
                                      : "Transfer from token account",
                                  pi->from)) {
        return false;
      }
      /* Decimals come from the signed bytes (pi->extra_u8), never the host. */
      const SolanaTokenInfo* ti = NULL;
      const SolanaKnownToken* known = NULL;
      /* A host-resolved mint is not the signed one: no symbol for it. */
      const bool mint_trusted =
          pi->has_mint &&
          !solana_isHostLutKey(solana_review_host_lut, pi->mint);
      if (mint_trusted && msg) {
        ti = solana_findTokenInfo(msg, pi->mint);
      }
      if (mint_trusted) {
        known = solana_findKnownToken(pi->program_id, pi->mint);
      }

      /* A known mint's decimals are firmware-owned; a mismatched signed scale
       * would misrender the amount (0.002 USDC as 20.00), so refuse. */
      if (known && known->decimals != pi->extra_u8) {
        (void)confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Blocked",
                      "%s decimals mismatch. Refusing to sign.", known->symbol);
        return false;
      }

      /* Firmware table or valid attestation only; NULL -> the amount is
       * still scaled by the signed decimals, labelled "tokens". */
      const char* symbol = solana_displaySymbol(ti, known, pi->extra_u8);
      const bool symbol_verified = symbol && !known;

      if (pi->has_mint) {
        char mint_str[SOL_ADDR_STR_LEN];
        solana_pubkeyToStr(pi->mint, mint_str, sizeof(mint_str));
        const bool mint_ok =
            known
                ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                          "Known token %s\n%s", known->symbol, mint_str)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                          "Token mint\n%s", mint_str);
        if (!mint_ok) {
          return false;
        }
      }

      /* An ATA match proves derivation only. SPL Token SetAuthority can
       * reassign ownership after creation. */
      uint8_t recipient_owner[SOL_PUBKEY_SIZE];
      const bool can_derive =
          mint_trusted && !solana_isHostLutKey(solana_review_host_lut, pi->to);
      const bool recipient_matches =
          (verified_review || tx->lut_unverified) && can_derive &&
          solana_findTokenRecipientOwner(msg, pi->program_id, pi->mint, pi->to,
                                         recipient_owner);
      bool covered = false;
      if (recipient_matches) {
        if (!solana_confirm_paid(recipient_owner, pi->mint, &pi->amount))
          return false;
        covered = contact_book_covered();
        if (!solana_confirm_account(title, "Token account derived for wallet",
                                    recipient_owner)) {
          return false;
        }
      } else if ((verified_review || tx->lut_unverified) && msg &&
                 msg->token_recipient_owner_count > 0) {
        bool checked = false;
        for (size_t i = 0; can_derive && i < msg->token_recipient_owner_count;
             i++)
          checked |= msg->token_recipient_owner[i].size == SOL_PUBKEY_SIZE;
        const char* warning =
            checked ? "Not the supplied wallet's associated token account."
                    : "Recipient owner not verified.";
        if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Warning",
                     "%s", warning)) {
          return false;
        }
      }

      if (!recipient_matches && !contact_book_is_order() &&
          !solana_confirm_contact(pi->to))
        return false;
      if (!recipient_matches && can_derive && contact_book_is_order() &&
          !solana_isHostLutKey(solana_review_host_lut, pi->program_id)) {
        if (!(contact_book_pay_u64(pi->mint, SOL_PUBKEY_SIZE, pi->amount) &&
              contact_book_confirm_ata(pi->program_id, pi->mint, pi->to)))
          return false;
        covered = contact_book_covered();
      }

      /* Aliases are host-chosen and not unique; the fingerprint identifies the
       * attesting key. symbol_verified implies the signer is loaded, and that
       * signer is runtime-tier: say so, as the Lookup Accounts screen does. */
      if (symbol_verified) {
        const char* alias = signed_metadata_signer_alias(ti->signer_key_id);
        char fp[METADATA_FINGERPRINT_LEN] = {0};
        signed_metadata_signer_fingerprint((uint8_t)ti->signer_key_id, fp);
        if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Token \"%s\"\nby %s %s\nNOT verified by KeepKey.", symbol,
                     alias ? alias : "", fp)) {
          return false;
        }
      }

      /* TransferCheckedWithFee: the signed fee leaves the amount sent. */
      if (pi->data_len == 19) {
        char fee_str[64];
        solana_formatTokenAmount(fee_str, sizeof(fee_str), pi->extra_value,
                                 symbol ? symbol : "tokens", pi->extra_u8);
        if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Transfer fee %s\ndeducted from amount sent", fee_str)) {
          return false;
        }
      }

      if (is_token2022 && pi->num_acct_indices > 4 &&
          (!solana_confirm_account(title, "Current authority", pi->authority) ||
           !solana_confirm_additional_accounts(tx, pi, 4, title)))
        return false;

      if (is_token2022 &&
          !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "Token-2022: fees may reduce receipt or token code may run. "
                   "The sending account is debited at most the amount shown."))
        return false;

      char amount_str[64];
      solana_formatTokenAmount(amount_str, sizeof(amount_str), pi->amount,
                               symbol ? symbol : "tokens", pi->extra_u8);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return covered || confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                title, "Send %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_TOKEN_REVOKE:
      return solana_confirm_account(title, "Revoke approval on account",
                                    pi->from);

    case SOL_INSTR_TOKEN_CLOSE_ACCOUNT: {
      if (!solana_confirm_move(pi->to)) return false;
      /* Closing sweeps the ENTIRE lamport balance (invisible to the device). */
      if (memcmp(pi->program_id, SOL_TOKEN_2022_PROGRAM, SOL_PUBKEY_SIZE) ==
          0) {
        return solana_confirm_account(title,
                                      "Close Token-2022 account\n"
                                      "May be a token account or a mint",
                                      pi->from) &&
               solana_confirm_account(title, "Send SOL balance to", pi->to);
      }
      if (!solana_confirm_account(title, "Close token account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "send balance to", pi->to);
    }

    case SOL_INSTR_TOKEN_FREEZE_ACCOUNT: {
      /* Freeze authority is per-mint, so show the mint too. */
      if (!solana_confirm_account(title, "Freeze token account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "of mint", pi->mint);
    }

    case SOL_INSTR_TOKEN_THAW_ACCOUNT: {
      if (!solana_confirm_account(title, "Thaw token account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "of mint", pi->mint);
    }

    case SOL_INSTR_TOKEN_SYNC_NATIVE:
      return solana_confirm_account(title, "Sync wrapped SOL account",
                                    pi->from);

    case SOL_INSTR_STAKE_INITIALIZE:
    case SOL_INSTR_STAKE_INITIALIZE_CHECKED:
      return solana_confirm_stake_initialize(tx, pi, title);

    case SOL_INSTR_STAKE_DELEGATE: {
      /* A host could substitute another stake account of the same authority. */
      if (!solana_confirm_account(title, "Delegate stake account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "to vote account", pi->to);
    }

    case SOL_INSTR_STAKE_WITHDRAW: {
      if (contact_book_is_order() && !solana_confirm_move(pi->to)) return false;
      if (!solana_confirm_account(title, "Withdraw from stake", pi->from)) {
        return false;
      }
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Withdraw %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_STAKE_AUTHORIZE: {
      /* Staker vs withdrawer: show which power is handed over. */
      if (!solana_confirm_account(title, "Stake account", pi->from)) {
        return false;
      }
      char auth_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->extra, auth_str, sizeof(auth_str));
      const char* role = pi->extra_u8 == 0 ? "staker" : "withdrawer";
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Authorize %s to %s?", role, auth_str);
    }

    case SOL_INSTR_STAKE_SPLIT: {
      if (!solana_confirm_account(title, "Split from stake", pi->from)) {
        return false;
      }
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Split %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_STAKE_DEACTIVATE:
      return solana_confirm_account(title, "Deactivate stake account",
                                    pi->from);

    case SOL_INSTR_STAKE_MERGE: {
      char from_str[SOL_ADDR_STR_LEN];
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->from, from_str, sizeof(from_str));
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                   "Merge stake from\n%s", from_str)) {
        return false;
      }
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Merge stake into\n%s?", to_str);
    }

    case SOL_INSTR_VOTE_AUTHORIZE: {
      /* The withdrawer can move the vote account's SOL. */
      if (!solana_confirm_account(title, "Vote account", pi->from)) {
        return false;
      }
      char auth_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->extra, auth_str, sizeof(auth_str));
      const char* role = pi->extra_u8 == 0 ? "voter" : "withdrawer";
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Authorize vote %s to %s?", role, auth_str);
    }

    case SOL_INSTR_VOTE_WITHDRAW: {
      if (contact_book_is_order() && !solana_confirm_move(pi->to)) return false;
      if (!solana_confirm_account(title, "Withdraw from vote", pi->from)) {
        return false;
      }
      char amount_str[32];
      solana_formatAmount(amount_str, sizeof(amount_str), pi->lamports);
      char to_str[SOL_ADDR_STR_LEN];
      solana_pubkeyToStr(pi->to, to_str, sizeof(to_str));
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Withdraw vote %s to %s?", amount_str, to_str);
    }

    case SOL_INSTR_VOTE_UPDATE_VALIDATOR: {
      if (!solana_confirm_account(title, "Vote account", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "New validator identity", pi->extra);
    }

    case SOL_INSTR_VOTE_UPDATE_COMMISSION: {
      if (!solana_confirm_account(title, "Vote account", pi->from)) {
        return false;
      }
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Set vote commission to %u%%?", pi->extra_u8);
    }

    case SOL_INSTR_ATA_CREATE: {
      if (pi->num_acct_indices < 4) break; /* incomplete account roles */
      if (!solana_confirm_account(title, "Create token account", pi->to) ||
          !solana_confirm_account(title, "For wallet owner", pi->authority) ||
          !solana_confirm_account(title, "Rent, if new, paid by", pi->from)) {
        return false;
      }
      return solana_confirm_account(title, "Token mint", pi->mint);
    }

    case SOL_INSTR_COMPUTE_BUDGET_HEAP_FRAME:
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Set heap frame to %llu bytes?",
                     (unsigned long long)pi->extra_value);

    case SOL_INSTR_COMPUTE_BUDGET_UNIT_LIMIT:
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Set compute unit limit to %llu?",
                     (unsigned long long)pi->extra_value);

    case SOL_INSTR_COMPUTE_BUDGET_UNIT_PRICE:
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Set compute unit price to %llu?",
                     (unsigned long long)pi->extra_value);

    case SOL_INSTR_COMPUTE_BUDGET_LOADED_ACCOUNTS_SIZE:
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                     "Set loaded account data to %llu bytes?",
                     (unsigned long long)pi->extra_value);

    case SOL_INSTR_MEMO:
      /* Page the FULL memo: swap intents (THORChain '=:ETH.ETH:...') ride in
       * it, so a byte-count summary would hide where funds go. */
      return confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmMemo,
                           "Solana Memo", pi->data, pi->data_len);

    case SOL_INSTR_UNKNOWN:
    default:
      break;
  }
  char prog_str[SOL_ADDR_STR_LEN];
  solana_pubkeyToStr(pi->program_id, prog_str, sizeof(prog_str));
  return confirm(ButtonRequestType_ButtonRequest_SignTx, title,
                 "Unknown instruction to program %s. "
                 "Cannot verify contents.",
                 prog_str);
}

/* Off-chain message format 0: restricted ASCII -- printable, space included. */
static bool solana_offchain_payload_is_ascii(const uint8_t* data, size_t size) {
  for (size_t i = 0; i < size; i++) {
    if (data[i] < 0x20 || data[i] > 0x7e) return false;
  }
  return true;
}

static bool solana_offchain_payload_is_utf8(const uint8_t* data, size_t size) {
  size_t i = 0;
  while (i < size) {
    const uint8_t c = data[i];
    size_t extra;
    uint32_t cp;
    if (c < 0x80) {
      i++;
      continue;
    } else if ((c & 0xe0) == 0xc0) {
      extra = 1;
      cp = c & 0x1fu;
    } else if ((c & 0xf0) == 0xe0) {
      extra = 2;
      cp = c & 0x0fu;
    } else if ((c & 0xf8) == 0xf0) {
      extra = 3;
      cp = c & 0x07u;
    } else {
      return false;
    }
    if (i + extra >= size) return false;
    for (size_t k = 1; k <= extra; k++) {
      const uint8_t cc = data[i + k];
      if ((cc & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3fu);
    }
    if ((extra == 1 && cp < 0x80u) || (extra == 2 && cp < 0x800u) ||
        (extra == 3 && cp < 0x10000u) || cp > 0x10ffffu ||
        (cp >= 0xd800u && cp <= 0xdfffu)) {
      return false;
    }
    i += extra + 1;
  }
  return true;
}

/* Validate Solana derivation path: m/44'/501'/account'[/change'] */
/* Every Solana handler signs with, or shows, the key at the path the host
 * names. Outside m/44'/501' that key belongs to another coin, and a signature
 * made here would be that coin's signature under Solana's screens: a raw
 * Ed25519 signature over a 32-byte hash is how a TON wallet authorizes a
 * transfer. So a foreign path is refused, in every mode. */
static bool solana_refuseForeignPath(const uint32_t* path, size_t count) {
  if (count >= 2 && path[0] == (0x80000000 | 44) &&
      path[1] == (0x80000000 | 501)) {
    return false;
  }
  fsm_sendFailure(FailureType_Failure_SyntaxError,
                  _("Invalid Solana path (expected m/44'/501'/...)"));
  layoutHome();
  return true;
}

static bool solana_pathIsStandard(const uint32_t* path, size_t count) {
  if (count < 3 || count > 4) return false;
  if (path[0] != (0x80000000 | 44)) return false;  /* 44' */
  if (path[1] != (0x80000000 | 501)) return false; /* 501' */
  for (size_t i = 2; i < count; i++) {
    if (!(path[i] & 0x80000000)) return false; /* must be hardened */
  }
  return true;
}

/* One review screen on the device: text, or a byte range to page. */
static bool solana_review_emit(void* ctx, const char* title, const char* body,
                               const uint8_t* bytes, uint16_t bytes_len) {
  (void)ctx;
  if (bytes) {
    return confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmOutput, title,
                         bytes, bytes_len);
  }
  /* 20 glyphs of up to 9 pixels plus a page suffix of up to 42 pixels. */
  return confirm_with_wide_title(ButtonRequestType_ButtonRequest_ConfirmOutput,
                                 title, body);
}

/* Runtime (additive) schema review: who attested the schema, then every
 * labelled arg and account with values read from the transaction being
 * signed. The certified review is solana_buildIntentReview. */
static bool solana_confirm_schema(const SolanaSignTx* msg, const char* alias,
                                  const char* fp,
                                  const SolanaInstrSchema* schema,
                                  const SolanaParsedTx* parsed,
                                  uint8_t ix_index) {
  const SolanaParsedInstruction* ix = &parsed->instructions[ix_index];
  SolanaSchemaTokenCache token_cache = {NULL, NULL};

  /* Aliases are host-chosen and not unique; the fingerprint identifies the
   * key that actually vouched for this decode. Worded as the EVM runtime
   * Identity screen: the alias is the signer's own words, not KeepKey's. */
  if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "Identity",
               "'%s' (%s) describes this tx. NOT verified by KeepKey.", alias,
               fp)) {
    return false;
  }

  if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
               schema->program_name, "%s", schema->instruction_name)) {
    return false;
  }

  /* Args sit sequentially after the discriminator, in declaration order. */
  uint16_t off = schema->disc_len;
  for (uint8_t a = 0; a < schema->num_args; a++) {
    const SolanaSchemaArg* arg = &schema->args[a];
    if (arg->type == SOL_SCHEMA_ARG_OPAQUE32) {
      if (!confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmOutput,
                         arg->label, ix->data + off, 32)) {
        return false;
      }
    } else {
      char value[96] = {0};
      if (!solana_schemaArgValue(msg, false, parsed, ix, arg, ix->data + off,
                                 &token_cache, value, sizeof(value)) ||
          !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, arg->label,
                   "%s", value)) {
        return false;
      }
    }
    off += solana_schemaArgWidth(arg->type);
  }

  for (uint8_t a = 0; a < schema->num_accounts; a++) {
    const SolanaSchemaAccount* sa = &schema->accounts[a];
    const uint8_t pubkey_index = ix->acct_indices[sa->index];
    char addr[64];
    size_t enc = sizeof(addr);
    if (pubkey_index >= parsed->num_accounts ||
        !solana_base58_encode(parsed->accounts[pubkey_index], SOL_PUBKEY_SIZE,
                              addr, &enc) ||
        !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, sa->label, "%s",
                 addr)) {
      return false;
    }
  }

  /* solana_schemaApplies admits Memo companions; swap intents and
   * destinations ride in them, so page each one in full. The compute-budget
   * companions only bound the priority fee shown next. */
  for (uint8_t i = 0; i < parsed->num_instructions; i++) {
    if (parsed->instructions[i].type == SOL_INSTR_MEMO &&
        !solana_confirmInstruction(parsed, msg, i, false)) {
      return false;
    }
  }

  return solana_confirm_priority_fee(
      parsed, parsed->num_accounts > 0 ? parsed->accounts[0] : NULL);
}

/* Shared by SignTx and SignMessage so their security screens cannot drift.
 * msg is NULL on the SignMessage path. */
static bool solana_confirm_native_tx(const SolanaParsedTx* parsed,
                                     const SolanaSignTx* msg,
                                     bool verified_review) {
  for (uint8_t i = 0; i < parsed->num_instructions; i++) {
    if (!solana_confirmInstruction(parsed, msg, i, verified_review)) {
      return false;
    }
  }
  return solana_confirm_priority_fee(
      parsed, parsed->num_accounts > 0 ? parsed->accounts[0] : NULL);
}

/* 7.17: the host resolved the lookup-table keys with no proof. Decode the
 * instructions anyway, every host-resolved key marked; the caller's blind-sign
 * warning follows, as for any opaque message. */
static bool solana_confirm_host_lut_tx(const SolanaParsedTx* parsed,
                                       const SolanaSignTx* msg) {
  if (!confirm(
          ButtonRequestType_ButtonRequest_ConfirmOutput, "Lookup Accounts",
          "Host supplied %u lookup table account(s). "
          "NOT verified by KeepKey.",
          (unsigned)(parsed->num_accounts - parsed->num_static_accounts))) {
    return false;
  }
  solana_review_host_lut = parsed;
  const bool ok = solana_confirm_native_tx(parsed, msg, false);
  solana_review_host_lut = NULL;
  return ok;
}

/* The warning, every program the message names (none when it was not parsed),
 * and its size. Program ids are always static keys, so they are signed. */
static bool solana_confirm_unverified(const SolanaParsedTx* parsed,
                                      size_t size) {
  if (!confirm_unverified_tx()) return false;
  for (uint8_t i = 0; i < parsed->num_instructions; i++) {
    const uint8_t* id = parsed->instructions[i].program_id;
    uint8_t j = 0;
    while (j < i &&
           memcmp(parsed->instructions[j].program_id, id, SOL_PUBKEY_SIZE)) {
      j++;
    }
    if (j < i) continue;
    char b58[64];
    size_t b58_len = sizeof(b58);
    if (!solana_base58_encode(id, SOL_PUBKEY_SIZE, b58, &b58_len) ||
        !confirm(ButtonRequestType_ButtonRequest_Other, "Unverified Program",
                 "%s", b58)) {
      return false;
    }
  }
  return confirm(ButtonRequestType_ButtonRequest_Other, "Unverified Data",
                 "%u bytes%s", (unsigned)size,
                 parsed->num_instructions ? "" : "\nPrograms unknown");
}

void fsm_msgSolanaGetAddress(const SolanaGetAddress* msg) {
  RESP_INIT(SolanaAddress);

  CHECK_INITIALIZED
  CHECK_PIN

  /* Path validation: warn on non-standard derivation */
  if (solana_refuseForeignPath(msg->address_n, msg->address_n_count)) return;
  if (!solana_pathIsStandard(msg->address_n, msg->address_n_count)) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "WARNING",
                 "Non-standard Solana derivation path. Continue?")) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  /* Solana address = raw Base58 of the 32-byte Ed25519 public key.
   * node->public_key is 33 bytes (0x00 prefix + 32 bytes for Ed25519).
   * Use b58enc() for raw base58 encoding (no checksum). */
  char address[45];
  size_t addr_len = sizeof(address);
  if (solana_base58_encode(node->public_key + 1, SOL_PUBKEY_SIZE, address,
                           &addr_len)) {
    resp->has_address = true;
    strncpy(resp->address, address, sizeof(resp->address) - 1);
  } else {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_Other, _("Address encoding failed"));
    layoutHome();
    return;
  }

  if (msg->has_show_display && msg->show_display) {
    if (!confirm_ethereum_address("Solana", resp->address)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Show address cancelled"));
      layoutHome();
      return;
    }
  }

  memzero(node, sizeof(*node));
  msg_write(MessageType_MessageType_SolanaAddress, resp);
  layoutHome();
}

typedef enum { SOL_SIGN_ONCE, SOL_REVIEW_START, SOL_REVIEW_FINISH } SolanaStep;

static void solana_request_refresh(const uint8_t digest[32],
                                   const uint8_t blockhash[32]) {
  RESP_INIT(SolanaRefreshRequest);
  resp->challenge.size = 32;
  if (solana_review_interrupted() ||
      !random_buffer_checked(resp->challenge.bytes, 32) ||
      !solana_review_arm(digest, resp->challenge.bytes, blockhash,
                         home_clock_ms())) {
    memzero(resp, sizeof(*resp));
    fsm_sendFailure(FailureType_Failure_Other, _("Solana challenge failed"));
    layoutHome();
    return;
  }
  layoutProgress(_("Refreshing Solana"), 0);
  if (!msg_write(MessageType_MessageType_SolanaRefreshRequest, resp)) {
    solana_review_abort();
    layoutHome();
  }
  memzero(resp, sizeof(*resp));
}

/* An instruction the device cannot read, or one with host-supplied lookup
 * table keys, may pay a 1Click order's deposit, or anyone else, any amount:
 * with an order on Solana loaded it is refused. */
static bool solana_refuse_unknown(const SolanaParsedTx* tx) {
  if (!contact_book_is_order_on(NEAR_SOL)) return false;
  bool unknown = tx->num_instructions == 0 || tx->lut_unverified;
  for (int i = 0; i < tx->num_instructions; i++)
    unknown |= tx->instructions[i].type == SOL_INSTR_UNKNOWN;
  return unknown && !contact_book_refuse_request();
}

/* All three requests take the same device parser, signer and certificate
 * checks. Only a matched, one-use Finish may skip an already shown review. */
static void solana_sign_request(const SolanaSignTx* msg, SolanaStep step,
                                const uint8_t* genesis) {
  RESP_INIT(SolanaSignedTx);

  CHECK_INITIALIZED
  CHECK_PIN

  if (!msg->has_raw_tx || msg->raw_tx.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Missing raw_tx"));
    layoutHome();
    return;
  }

  /* Classify before any consent screen so malformed bytes cannot trigger a
   * derivation-path warning before the request is rejected. */
  SolanaParsedTx parsed;
  SolanaTxReview tx_review =
      solana_inspectTx(msg->raw_tx.bytes, msg->raw_tx.size, &parsed);

  /* A failed parse may leave instructions populated; never sign it. */
  if (tx_review == SOL_TX_REVIEW_MALFORMED) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Malformed Solana transaction"));
    layoutHome();
    return;
  }

  if (parsed.is_v1 && (msg->lut_account_count || msg->has_lut_signature ||
                       msg->has_lut_signer_key_id)) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Lookup accounts do not match transaction"));
    layoutHome();
    return;
  }

  /* Any certificate material: honoured fully or refused, never downgraded
   * (SRS R-1.4). */
  const bool certified_request =
      msg->has_clearsign_certificate ||
      (msg->has_lut_signer_key_id &&
       msg->lut_signer_key_id == METADATA_KEYID_DELEGATE) ||
      (msg->has_schema_signer_key_id &&
       msg->schema_signer_key_id == METADATA_KEYID_DELEGATE);

  /* The larger wire limit is for untrusted host resolution only. Reject an
   * oversized attestation before any path prompt or key derivation. */
  if (certified_request && msg->lut_account_count > SOL_MAX_LUT_ACCOUNTS) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Invalid certified Solana LUT proof"));
    layoutHome();
    return;
  }

  if (step != SOL_SIGN_ONCE &&
      (parsed.is_v1 ||
       !solana_pathIsStandard(msg->address_n, msg->address_n_count) ||
       (!certified_request &&
        (tx_review != SOL_TX_REVIEW_VERIFIED || msg->has_schema_payload ||
         msg->has_schema_signature || msg->has_schema_signer_key_id ||
         msg->lut_account_count || msg->has_lut_signature ||
         msg->has_lut_signer_key_id)))) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Solana review requires verified transaction"));
    layoutHome();
    return;
  }

  /* 7.17: lookup accounts with no proof at all are the host's word (D-018: no
   * online signer vouches for them). They let the review decode, and the
   * message stays a blind sign. Present but not matching: refused, before any
   * consent screen, like malformed bytes. */
  const bool host_lut = !certified_request && msg->lut_account_count > 0 &&
                        !msg->has_lut_signature && !msg->has_lut_signer_key_id;
  if (host_lut) {
    bool sized = true;
    for (pb_size_t i = 0; i < msg->lut_account_count; i++) {
      sized = sized && msg->lut_account[i].size == SOL_PUBKEY_SIZE;
    }
    const char* err = NULL;
    if (msg->has_schema_payload || msg->has_schema_signature ||
        msg->has_schema_signer_key_id) {
      err = _("Unverified lookup accounts cannot back a schema");
    } else if (!sized ||
               (tx_review = solana_inspectTxWithHostLut(
                    msg->raw_tx.bytes, msg->raw_tx.size,
                    msg->lut_account[0].bytes, sizeof(msg->lut_account[0]),
                    msg->lut_account_count, &parsed)) ==
                   SOL_TX_REVIEW_MALFORMED) {
      err = _("Lookup accounts do not match transaction");
    }
    if (err) {
      fsm_sendFailure(FailureType_Failure_SyntaxError, err);
      layoutHome();
      return;
    }
  }

  /* Token definitions must come from the request's own tier. */
  for (pb_size_t t = 0; t < msg->token_info_count; t++) {
    const SolanaTokenInfo* ti = &msg->token_info[t];
    if (ti->has_signer_key_id &&
        (ti->signer_key_id == METADATA_KEYID_DELEGATE) != certified_request) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Solana token definition from another tier"));
      layoutHome();
      return;
    }
  }

  /* Path validation: warn on non-standard derivation */
  if (solana_refuseForeignPath(msg->address_n, msg->address_n_count)) return;
  if (!solana_pathIsStandard(msg->address_n, msg->address_n_count)) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "WARNING",
                 "Non-standard Solana derivation path. Continue?")) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  SolanaInstrSchema schema;
  memset(&schema, 0, sizeof(schema));
  uint8_t schema_ix = 0;
  /* KKSOLSCM (certified only): several schemas under one signature. */
  SolanaBundleMatch bundle_match;
  memset(&bundle_match, 0, sizeof(bundle_match));
  const bool bundle = certified_request && msg->has_schema_payload &&
                      solana_isSchemaBundle(msg->schema_payload.bytes,
                                            msg->schema_payload.size);
  char signer_alias[CLEARSIGN_ALIAS_LEN + 1] = {0};
  char signer_fp[METADATA_FINGERPRINT_LEN] = {0};
  uint8_t lut_keys[SOL_MAX_LUT_ACCOUNTS][SOL_PUBKEY_SIZE];
  size_t lut_n = 0;
  /* Flatten, requiring full 32-byte keys. */
  bool lut_well_formed = msg->lut_account_count <= SOL_MAX_LUT_ACCOUNTS;
  for (size_t i = 0; lut_well_formed && i < msg->lut_account_count; i++) {
    lut_well_formed = msg->lut_account[i].size == SOL_PUBKEY_SIZE;
    if (lut_well_formed) {
      memcpy(lut_keys[lut_n++], msg->lut_account[i].bytes, SOL_PUBKEY_SIZE);
    }
  }

  if (certified_request) {
    /* Requires a certified schema, and a tx-bound LUT proof only to show a
     * lookup account (without one, lookup accounts may fill only roles the
     * review never shows). Anything partial or invalid is a hard failure. */
    const bool has_lut_material = msg->lut_account_count > 0 ||
                                  msg->has_lut_signature ||
                                  msg->has_lut_signer_key_id;
    uint8_t delegate_pub[CLEARSIGN_PUBKEY_LEN];
    const char* err = NULL;
    if (!msg->has_clearsign_certificate ||
        msg->clearsign_certificate.size != CLEARSIGN_CERT_LEN ||
        !msg->has_schema_payload || !msg->has_schema_signature ||
        !msg->has_schema_signer_key_id ||
        msg->schema_signer_key_id != METADATA_KEYID_DELEGATE) {
      err = _("Incomplete certified Solana ClearSign proof");
    } else if (!clearsign_root_cert_delegate(msg->clearsign_certificate.bytes,
                                             msg->clearsign_certificate.size,
                                             CLEARSIGN_SCOPE_SOLANA,
                                             delegate_pub, signer_alias)) {
      err = _("Invalid certified Solana certificate");
    } else {
      signed_metadata_pubkey_fingerprint(delegate_pub, signer_fp);
      signer_fp[8] = '\0'; /* root-authenticated: short id suffices */
      if (has_lut_material &&
          (!lut_well_formed || lut_n == 0 || !msg->has_lut_signature ||
           !msg->has_lut_signer_key_id ||
           msg->lut_signer_key_id != METADATA_KEYID_DELEGATE ||
           !solana_lut_accounts_certified(
               msg->raw_tx.bytes, msg->raw_tx.size,
               (const uint8_t (*)[32])lut_keys, lut_n,
               msg->clearsign_certificate.bytes,
               msg->clearsign_certificate.size, msg->lut_signature.bytes,
               msg->lut_signature.size))) {
        err = _("Invalid certified Solana LUT proof");
      } else {
        tx_review = has_lut_material
                        ? solana_inspectTxWithTrustedLut(
                              msg->raw_tx.bytes, msg->raw_tx.size,
                              (const uint8_t (*)[SOL_PUBKEY_SIZE])lut_keys,
                              lut_n, &parsed)
                        : solana_inspectTx(msg->raw_tx.bytes, msg->raw_tx.size,
                                           &parsed);
        if (tx_review == SOL_TX_REVIEW_MALFORMED ||
            /* A lookup proof only for a message with a lookup section. */
            !solana_certifiedLutShapeMatches(&parsed, lut_n) ||
            (!bundle &&
             !solana_parseInstrSchema(msg->schema_payload.bytes,
                                      msg->schema_payload.size, &schema)) ||
            !clearsign_root_verify_delegate_attestation(
                msg->clearsign_certificate.bytes,
                msg->clearsign_certificate.size, CLEARSIGN_SCOPE_SOLANA,
                msg->schema_payload.bytes, msg->schema_payload.size,
                msg->schema_signature.bytes, msg->schema_signature.size) ||
            !(bundle
                  ? solana_schemaBundleAppliesCertified(
                        msg->schema_payload.bytes, msg->schema_payload.size,
                        &parsed, node->public_key + 1, &schema, &bundle_match)
                  : solana_schemaAppliesCertified(
                        &schema, &parsed, node->public_key + 1, &schema_ix))) {
          err = _("Certified Solana schema does not match transaction");
        }
      }
    }
    memzero(delegate_pub, sizeof(delegate_pub));
    if (err) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_SyntaxError, err);
      layoutHome();
      return;
    }
  }

  /* Signer verification: derived key must be a required signer. An opaque
   * later message version is not parsed (num_accounts == 0), but Solana only
   * checks signatures against keys the message carries, so the key must at
   * least appear in it. */
  if (tx_review == SOL_TX_REVIEW_VERIFIED ||
      tx_review == SOL_TX_REVIEW_OPAQUE) {
    if (parsed.num_accounts > 0
            ? !solana_signerInTx(node->public_key + 1, &parsed)
            : !solana_messageCarriesKey(msg->raw_tx.bytes, msg->raw_tx.size,
                                        node->public_key + 1)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Derived key is not a signer for this tx"));
      layoutHome();
      return;
    }
  }

  /* KKSOLSC1: a signed reusable schema names no amounts; the device reads
   * values from the signed bytes. Present-but-invalid schema fails the
   * request; it never degrades to blind signing. */
  bool schema_verified = false;
  bool has_any_schema = msg->has_schema_payload || msg->has_schema_signature ||
                        msg->has_schema_signer_key_id;
  if (!certified_request && has_any_schema) {
    if (!storage_isPolicyEnabled("AdvancedMode") || !msg->has_schema_payload ||
        !msg->has_schema_signature || !msg->has_schema_signer_key_id ||
        msg->schema_signer_key_id >= METADATA_MAX_KEYS ||
        !signed_metadata_signer_is_runtime(
            (uint8_t)msg->schema_signer_key_id) ||
        !solana_parseInstrSchema(msg->schema_payload.bytes,
                                 msg->schema_payload.size, &schema) ||
        /* Version 4 (variable-length fields) is certified-only. */
        schema.version > 3 ||
        !signed_metadata_verify_attestation(
            (uint8_t)msg->schema_signer_key_id, msg->schema_payload.bytes,
            msg->schema_payload.size, msg->schema_signature.bytes,
            msg->schema_signature.size) ||
        !solana_schemaApplies(&schema, &parsed, &schema_ix)) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Invalid Solana instruction schema"));
      layoutHome();
      return;
    }
    schema_verified = true;
  }

  /* The host has no layout switch. Recompute eligibility on every request,
   * including Finish, before matching the one-use commitment. */
  SolanaSwapReview swap;
  bool compact = false;
  if (solana_pathIsStandard(msg->address_n, msg->address_n_count)) {
    if (certified_request && !bundle && schema_ix == 0) {
      compact = solana_raydiumReview(msg, &parsed, genesis, signer_alias,
                                     signer_fp, &swap);
    } else if (step == SOL_SIGN_ONCE && tx_review == SOL_TX_REVIEW_OPAQUE &&
               !certified_request && !schema_verified) {
      /* A JupiterZ maker co-signs these exact bytes. Never refresh them. */
      compact = solana_jupiterReview(msg, &parsed, node->public_key + 1, &swap);
    }
  }

  uint8_t digest[32] = {0};
  if (step != SOL_SIGN_ONCE) {
    const bool eligible = solana_review_commitment(
        msg, &parsed, tx_review, certified_request, compact,
        node->public_key + 1, genesis, digest);
    /* The validated signer is now parsed.accounts[0]. Do not keep any
     * private key during the review, refresh or final confirmation. */
    memzero(node, sizeof(*node));
    if (!eligible || (step == SOL_REVIEW_FINISH &&
                      !solana_review_matches(digest, parsed.recent_blockhash,
                                             home_clock_ms()))) {
      fsm_sendFailure(FailureType_Failure_SyntaxError,
                      _("Ineligible or changed Solana transaction"));
      layoutHome();
      return;
    }
  }

  /* A Solana 1Click order is for the next request, its deposit: a certified
   * or compact (Raydium, Jupiter) review never checks one, so it is refused. */
  if (step == SOL_REVIEW_FINISH) {
    /* The original Start completed every applicable screen below. */
  } else if (solana_refuse_unknown(&parsed)) {
    memzero(node, sizeof(*node));
    memzero(&schema, sizeof(schema));
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Signing cancelled"));
    layoutHome();
    return;
  } else if (compact) {
    if ((contact_book_is_order_on(NEAR_SOL) &&
         !contact_book_refuse_request()) ||
        !review_immediate(ButtonRequestType_ButtonRequest_Other, swap.title,
                          "%s", swap.terms)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else if (certified_request) {
    /* Root-certified describer: its decode replaces the blind-sign warning. */
    /* Summary, limits, side effects, details, provenance (SRS-7.16 §3.7). */
    const uint8_t* reviewed_signer =
        step == SOL_REVIEW_START ? parsed.accounts[0] : node->public_key + 1;
    if ((contact_book_is_order_on(NEAR_SOL) &&
         !contact_book_refuse_request()) ||
        !(bundle
              ? solana_buildBundleReview(
                    msg, &parsed, msg->schema_payload.bytes,
                    msg->schema_payload.size, &bundle_match, &schema,
                    reviewed_signer, signer_alias, signer_fp,
                    solana_review_emit, NULL)
              : solana_buildIntentReview(
                    msg, &parsed, &schema, schema_ix, reviewed_signer,
                    signer_alias, signer_fp, true, solana_review_emit, NULL))) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else if (tx_review == SOL_TX_REVIEW_VERIFIED) {
    /* Per-instruction disclosure + priority fee, shared with SignMessage. */
    if (!solana_confirm_native_tx(&parsed, msg, true)) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else if (schema_verified) {
    /* Runtime signers are annotation-only: blind-sign warning follows. */
    const char* alias =
        signed_metadata_signer_alias((uint8_t)msg->schema_signer_key_id);
    if (!signed_metadata_signer_fingerprint((uint8_t)msg->schema_signer_key_id,
                                            signer_fp) ||
        /* A runtime template is a heading only (SRS-7.15 R-1.5). */
        (schema.intent[0] != '\0' &&
         !solana_buildIntentReview(msg, &parsed, &schema, schema_ix,
                                   node->public_key + 1, alias, signer_fp,
                                   false, solana_review_emit, NULL)) ||
        !solana_confirm_schema(msg, alias ? alias : "", signer_fp, &schema,
                               &parsed, schema_ix)) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
    if (signed_metadata_signer_is_runtime((uint8_t)msg->schema_signer_key_id) &&
        !confirm(ButtonRequestType_ButtonRequest_SignTx, "Blind Sign",
                 "Sign unverified Solana transaction? "
                 "The device cannot fully verify the contents.")) {
      memzero(node, sizeof(*node));
      memzero(&schema, sizeof(schema));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else if (tx_review == SOL_TX_REVIEW_OPAQUE) {
    /* Unsupported or opaque message: allow explicit blind-sign only. */
    if (!storage_isPolicyEnabled("AdvancedMode") &&
        !solana_confirm_unverified(&parsed, msg->raw_tx.size)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }

    const bool reviewed = host_lut
                              ? solana_confirm_host_lut_tx(&parsed, msg)
                              : solana_confirm_native_tx(&parsed, msg, false);
    if (!reviewed) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }

    /* KKSOLSW1 runtime LUT description: annotation only (SRS R-1.3); the
     * blind-sign warning still follows. It is shown only when it lists every
     * account the lookup tables load; a partial list would mislead. */
    if (lut_well_formed && solana_lut_attestation_complete(&parsed, lut_n) &&
        msg->has_lut_signature && msg->has_lut_signer_key_id &&
        solana_lut_accounts_trusted(
            msg->raw_tx.bytes, msg->raw_tx.size,
            (const uint8_t (*)[32])lut_keys, lut_n, msg->lut_signer_key_id,
            msg->lut_signature.bytes, msg->lut_signature.size)) {
      const char* alias =
          signed_metadata_signer_alias((uint8_t)msg->lut_signer_key_id);
      if (!signed_metadata_signer_fingerprint((uint8_t)msg->lut_signer_key_id,
                                              signer_fp)) {
        signer_fp[0] = '\0';
      }
      bool ok = confirm(
          ButtonRequestType_ButtonRequest_ConfirmOutput, "Lookup Accounts",
          "%s (%s) describes %u account(s).\nNOT verified by KeepKey.",
          alias ? alias : "Unknown signer", signer_fp, (unsigned)lut_n);
      for (size_t li = 0; ok && li < lut_n; li++) {
        char b58[64];
        size_t b58_len = sizeof(b58);
        ok = solana_base58_encode(lut_keys[li], SOL_PUBKEY_SIZE, b58,
                                  &b58_len) &&
             confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                     "Lookup Account", "%u/%u\n%s", (unsigned)(li + 1),
                     (unsigned)lut_n, b58);
      }
      if (!ok) {
        memzero(node, sizeof(*node));
        fsm_sendFailure(FailureType_Failure_ActionCancelled,
                        _("Signing cancelled"));
        layoutHome();
        return;
      }
    }

    if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Blind Sign",
                 "Sign unverified Solana transaction? "
                 "The device cannot fully verify the contents.")) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Malformed Solana transaction"));
    layoutHome();
    return;
  }

  if (step == SOL_REVIEW_START) {
    solana_request_refresh(digest, parsed.recent_blockhash);
    memzero(digest, sizeof(digest));
    return;
  }

  /* Final physical confirmation, including after a verified refresh. */
  const char* question = step == SOL_REVIEW_FINISH
                             ? "Sign reviewed Solana transaction?"
                             : "Sign this Solana transaction?";
  if (!confirm(ButtonRequestType_ButtonRequest_SignTx,
               compact ? swap.confirmation : "Solana", "%s",
               compact ? swap.consent : question)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Signing cancelled"));
    layoutHome();
    return;
  }

  if (step == SOL_REVIEW_FINISH) {
    if (!solana_review_matches(digest, parsed.recent_blockhash,
                               home_clock_ms())) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, _("Review expired"));
      layoutHome();
      return;
    }
    node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                              msg->address_n_count, NULL);
    if (!node) return;
    hdnode_fill_public_key(node);
    /* Check the actual signing key and bytes once more AFTER the blocking
     * wait. A session change, lock or abort can never revive this review. */
    if (!solana_review_commitment(msg, &parsed, tx_review, certified_request,
                                  compact, node->public_key + 1, genesis,
                                  digest) ||
        !solana_review_matches(digest, parsed.recent_blockhash,
                               home_clock_ms())) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Solana review changed or expired"));
      layoutHome();
      return;
    }
    solana_review_abort();
  }

  if (!solana_signTx(node, msg, resp)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_Other, _("Signing failed"));
    layoutHome();
    return;
  }

  memzero(node, sizeof(*node));
  msg_write(MessageType_MessageType_SolanaSignedTx, resp);
  layoutHome();
}

void fsm_msgSolanaSignTx(const SolanaSignTx* msg) {
  solana_sign_request(msg, SOL_SIGN_ONCE, NULL);
}

void fsm_msgSolanaReviewStart(const SolanaReviewStart* msg) {
  solana_review_abort();
  if (msg->genesis_hash.size != 32) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Invalid genesis hash"));
    layoutHome();
    return;
  }
  solana_review_begin_handler();
  solana_sign_request(&msg->transaction, SOL_REVIEW_START,
                      msg->genesis_hash.bytes);
  solana_review_end_handler();
}

void fsm_msgSolanaReviewFinish(const SolanaReviewFinish* msg) {
  /* Consume before any possible early return, including a failed validation
   * or PIN check. Never reopen an expired session to satisfy a Finish. */
  if (!solana_review_take(msg->challenge.bytes, msg->challenge.size,
                          home_clock_ms()) ||
      msg->genesis_hash.size != 32 ||
      (storage_hasPin() && !session_isPinCached())) {
    solana_review_abort();
    fsm_sendFailure(FailureType_Failure_UnexpectedMessage,
                    _("Invalid or expired Solana review"));
    layoutHome();
    return;
  }
  solana_review_begin_handler();
  solana_sign_request(&msg->transaction, SOL_REVIEW_FINISH,
                      msg->genesis_hash.bytes);
  solana_review_end_handler();
  solana_review_abort();
}

void fsm_msgSolanaSignMessage(const SolanaSignMessage* msg) {
  RESP_INIT(SolanaMessageSignature);

  CHECK_INITIALIZED
  CHECK_PIN

  if (!msg->has_message || msg->message.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Missing message"));
    layoutHome();
    return;
  }

  /* No domain separation: a payload that parses as a verified tx from byte 0
   * is clear-signed as one (wallets sign v0 swaps this way). */
  SolanaParsedTx parsed;
  bool is_verified_tx = msg->message.bytes[0] != 0 &&
                        solana_inspectTx(msg->message.bytes, msg->message.size,
                                         &parsed) == SOL_TX_REVIEW_VERIFIED;

  /* Path validation: warn on non-standard derivation */
  if (solana_refuseForeignPath(msg->address_n, msg->address_n_count)) return;
  if (!solana_pathIsStandard(msg->address_n, msg->address_n_count)) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "WARNING",
                 "Non-standard Solana derivation path. Continue?")) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  if (is_verified_tx) {
    if (!solana_signerInTx(node->public_key + 1, &parsed)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_Other,
                      _("Derived key is not a signer for this tx"));
      layoutHome();
      return;
    }
    if (!solana_confirm_native_tx(&parsed, NULL, true)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
    if (!confirm(ButtonRequestType_ButtonRequest_SignTx, "Solana",
                 "Sign this Solana transaction?")) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  } else {
    /* Printable text without this key cannot be a tx (Solana verifies only
     * static-account keys); all else keeps the AdvancedMode gate. */
    const bool plain_text = solana_rawMessageIsPlainText(
        msg->message.bytes, msg->message.size, node->public_key + 1);
    if (!plain_text && !storage_isPolicyEnabled("AdvancedMode")) {
      memzero(node, sizeof(*node));
      (void)review(ButtonRequestType_ButtonRequest_Other, "Blocked",
                   "This Solana message is not plain text. "
                   "Enable AdvancedMode in device settings to sign it.");
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Message signing disabled by policy"));
      layoutHome();
      return;
    }

    /* Raw too: a seed-scoped derivation message need not be plain text. */
    const char* known =
        solana_knownMessageWarning(msg->message.bytes, msg->message.size);
    if (!confirm(ButtonRequestType_ButtonRequest_ProtectCall,
                 known ? "Private Key Request" : "Solana Message", "%s",
                 known ? known
                       : (plain_text ? "Plain text. It cannot authorize a "
                                       "transaction."
                                     : "Format: raw Ed25519. Version: none. "
                                       "Domain: none.")) ||
        !confirm_bytes(ButtonRequestType_ButtonRequest_ProtectCall,
                       plain_text ? "Message" : "Raw Message",
                       msg->message.bytes, msg->message.size)) {
      memzero(node, sizeof(*node));
      fsm_sendFailure(FailureType_Failure_ActionCancelled,
                      _("Signing cancelled"));
      layoutHome();
      return;
    }
  }

  /* Ed25519 sign */
  uint8_t sig[SOL_SIG_SIZE];
  ed25519_sign(msg->message.bytes, msg->message.size, node->private_key, sig);

  resp->has_signature = true;
  resp->signature.size = SOL_SIG_SIZE;
  memcpy(resp->signature.bytes, sig, SOL_SIG_SIZE);

  resp->has_public_key = true;
  resp->public_key.size = SOL_PUBKEY_SIZE;
  memcpy(resp->public_key.bytes, node->public_key + 1, SOL_PUBKEY_SIZE);

  memzero(node, sizeof(*node));
  msg_write(MessageType_MessageType_SolanaMessageSignature, resp);
  layoutHome();
}

void fsm_msgSolanaSignOffchainMessage(const SolanaSignOffchainMessage* msg) {
  RESP_INIT(SolanaOffchainMessageSignature);

  CHECK_INITIALIZED
  CHECK_PIN

  if (!msg->has_message || msg->message.size == 0) {
    fsm_sendFailure(FailureType_Failure_SyntaxError, _("Missing message"));
    layoutHome();
    return;
  }

  /* Validate format upfront so the user sees a meaningful error rather
   * than a generic signing failure. The envelope's 0xFF prefix provides
   * the domain separation that bare SolanaSignMessage lacks, so NO
   * AdvancedMode gate is required here — that fence was a band-aid for
   * the missing envelope. */
  uint32_t format = msg->has_message_format ? msg->message_format : 0;
  if (format != 0 && format != 1) {
    fsm_sendFailure(
        FailureType_Failure_Other,
        _("Off-chain format 2 (extended UTF-8) not supported on device"));
    layoutHome();
    return;
  }

  uint32_t version = msg->has_version ? msg->version : 0;
  if (version != 0) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Unsupported off-chain message version"));
    layoutHome();
    return;
  }

  if (msg->message.size > 1212) {
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Off-chain message exceeds 1212-byte limit"));
    layoutHome();
    return;
  }

  const bool payload_matches_format =
      format == 0 ? solana_offchain_payload_is_ascii(msg->message.bytes,
                                                     msg->message.size)
                  : solana_offchain_payload_is_utf8(msg->message.bytes,
                                                    msg->message.size);
  if (!payload_matches_format) {
    fsm_sendFailure(FailureType_Failure_SyntaxError,
                    _("Message does not match declared off-chain format"));
    layoutHome();
    return;
  }

  /* Path validation: warn on non-standard derivation, mirroring the
   * existing SolanaSignMessage handler. */
  if (solana_refuseForeignPath(msg->address_n, msg->address_n_count)) return;
  if (!solana_pathIsStandard(msg->address_n, msg->address_n_count)) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "WARNING",
                 "Non-standard Solana derivation path. Continue?")) {
      fsm_sendFailure(FailureType_Failure_ActionCancelled, NULL);
      layoutHome();
      return;
    }
  }

  HDNode* node = fsm_getDerivedNode(ED25519_NAME, msg->address_n,
                                    msg->address_n_count, NULL);
  if (!node) return;
  hdnode_fill_public_key(node);

  /* The envelope signs both fields below and every message byte. Show the
   * fields explicitly, then page the complete payload; never substitute a
   * prefix-plus-length preview for signed content. */
  const char* format_label = format == 0 ? "ASCII" : "UTF-8 limited";
  if (!confirm(ButtonRequestType_ButtonRequest_ProtectCall, "Solana Off-chain",
               "Version: 0. Format: %s.", format_label) ||
      !confirm_bytes(ButtonRequestType_ButtonRequest_ProtectCall,
                     "Off-chain Message", msg->message.bytes,
                     msg->message.size)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    _("Signing cancelled"));
    layoutHome();
    return;
  }

  if (!solana_offchain_message_sign(node, msg, resp)) {
    memzero(node, sizeof(*node));
    fsm_sendFailure(FailureType_Failure_Other,
                    _("Off-chain message signing failed"));
    layoutHome();
    return;
  }

  memzero(node, sizeof(*node));
  msg_write(MessageType_MessageType_SolanaOffchainMessageSignature, resp);
  layoutHome();
}
