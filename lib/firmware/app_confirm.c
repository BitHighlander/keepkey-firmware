/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2015 KeepKey LLC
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

#if !defined(EMULATOR)
// FIXME: cortex.h should really have these includes inside it.
#include <inttypes.h>
#include <stdbool.h>
#include <libopencm3/cm3/cortex.h>
#endif

#include "keepkey/board/keepkey_display.h"
#include "keepkey/board/keepkey_button.h"
#include "keepkey/board/timer.h"
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/messages.h"
#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/usb.h"
#include "keepkey/board/util.h"

#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/app_layout.h"
#include "keepkey/firmware/coins.h"

#include "trezor/crypto/bignum.h"
#include "trezor/crypto/memzero.h"

#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BITCOIN_DIVISIBILITY (8)
#define _(X) (X)

/*
 * confirm_cipher() - Show cipher confirmation
 *
 * INPUT
 *     - encrypt: true/false whether we are encrypting
 *     - key: string of key value
 * OUTPUT
 *     true/false of confirmation
 */
bool confirm_cipher(bool encrypt, const char* key) {
  bool ret_stat;

  if (encrypt) {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_Other,
                       "Encrypt Key Value", "%s", key);
  } else {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_Other,
                       "Decrypt Key Value", "%s", key);
  }

  return (ret_stat);
}

/*
 * confirm_encrypt_msg() - Show encrypt message confirmation
 *
 * INPUT
 *     - msg: message to encrypt
 *     - signing: true/false whether we are signing along with encryption
 * OUTPUT
 *     true/false of confirmation
 */
bool confirm_encrypt_msg(const char* msg, bool signing) {
  bool ret_stat;

  if (signing) {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_EncryptAndSignMessage,
                       "Encrypt and Sign Message", "%s", msg);
  } else {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_EncryptMessage,
                       "Encrypt Message", "%s", msg);
  }

  return (ret_stat);
}

/*
 * confirm_decrypt_msg() - Show decrypt message confirmation
 *
 * INPUT
 *      - msg: decrypted message
 *      - address: address used to sign message
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_decrypt_msg(const char* msg, const char* address) {
  bool ret_stat;

  if (address) {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_Other,
                       "Decrypted Signed Message", "%s", msg);
  } else {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_Other,
                       "Decrypted Message", "%s", msg);
  }

  return (ret_stat);
}

/*
 * confirm_transfer_output() - Show transfer output confirmation
 *
 * INPUT -
 *      - button_request: button request type
 *      - amount: amount to send
 *      - to: who to send to
 * OUTPUT -
 *     true/false of confirmation
 *
 */
bool confirm_transfer_output(ButtonRequestType button_request,
                             const char* amount, const char* to) {
  return confirm_with_custom_layout(&layout_notification_no_title_bold,
                                    button_request, "", "Transfer %s\nto %s",
                                    amount, to);
}

/*
 * confirm_transaction_output() - Show transaction output confirmation
 *
 * INPUT -
 *      - button_request: button request type
 *      - amount: amount to send
 *      - to: who to send to
 * OUTPUT -
 *     true/false of confirmation
 *
 */
bool confirm_transaction_output(ButtonRequestType button_request,
                                const char* amount, const char* to) {
  return confirm_with_custom_layout(&layout_notification_no_title_bold,
                                    button_request, "", "Send %s to\n%s",
                                    amount, to);
}

/*
 * confirm_erc_token_transfer() - Show transaction output confirmation without
 * bold
 *
 * INPUT -
 *      - button_request: button request type
 *      - amount: amount to send
 *      - to: who to send to
 * OUTPUT -
 *     true/false of confirmation
 *
 */
bool confirm_erc_token_transfer(ButtonRequestType button_request,
                                const char* msg_body) {
  return confirm_with_custom_layout(&layout_notification_no_title_no_bold,
                                    button_request, "", "Send %s", msg_body);
}

/*
 * confirm_transaction_output_no_bold() - Show transaction output confirmation
 * without bold
 *
 * INPUT -
 *      - button_request: button request type
 *      - amount: amount to send
 *      - to: who to send to
 * OUTPUT -
 *     true/false of confirmation
 *
 */
bool confirm_transaction_output_no_bold(ButtonRequestType button_request,
                                        const char* amount, const char* to) {
  return confirm_with_custom_layout(&layout_notification_no_title_no_bold,
                                    button_request, "", "Send %s to\n%s",
                                    amount, to);
}

/*
 * confirm_transaction() - Show transaction summary confirmation
 *
 * INPUT -
 *      - total_amount: total transaction amount
 *      - fee: fee amount
 * OUTPUT -
 *     true/false of confirmation
 *
 */
bool confirm_transaction(const char* total_amount, const char* fee) {
  if (!fee || strcmp(fee, "0.0 BTC") == 0) {
    return confirm(ButtonRequestType_ButtonRequest_SignTx, "Transaction",
                   "Do you want to send %s from your wallet?", total_amount);
  } else {
    return confirm(ButtonRequestType_ButtonRequest_SignTx, "Transaction",
                   "Do you want to send %s from your wallet? This includes a "
                   "transaction fee of %s.",
                   total_amount, fee);
  }
}

/*
 * confirm_load_device() - Show load device confirmation
 *
 * INPUT
 *     - is_node: true/false whether this is an hdnode
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_load_device(bool is_node) {
  bool ret_stat;

  if (is_node) {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_ImportPrivateKey,
                       "Import Private Key",
                       "Importing is not recommended unless you understand the "
                       "risks. Do you want to import private key?");
  } else {
    ret_stat = confirm(ButtonRequestType_ButtonRequest_ImportRecoverySentence,
                       "Import Recovery Sentence",
                       "Importing is not recommended unless you understand the "
                       "risks. Do you want to import recovery sentence?");
  }

  return (ret_stat);
}

/*
 * The QR-beside-text address layouts hold one title row ending before the
 * confirm icon and a few address rows below it. When either would not fit,
 * these show the same information on screens of its own instead, where
 * nothing shares a row with the QR code or the confirm icon. Not
 * confirm_address(): its compact layout measures against the display edge,
 * not the confirm icon.
 */

/* desc names an account (or is a raw BIP-32 path): it gets its own screen,
 * titled "Derivation" for a path and "Account" otherwise, then the value
 * under title, then (for an address) its QR. With no desc, skip the label
 * screen rather than ask the user to approve an empty one. */
static bool confirm_account_paged(const char* desc, const char* title,
                                  const char* value, bool qr) {
  if (desc && desc[0] != '\0' &&
      !confirm(ButtonRequestType_ButtonRequest_Address,
               strncmp(desc, "m/", 2) == 0 ? "Derivation" : "Account", "%s",
               desc)) {
    return false;
  }
  return confirm(ButtonRequestType_ButtonRequest_Address, title, "%s", value) &&
         (!qr || confirm_qr("Address QR", value));
}

/*
 * confirm_xpub() - Show extended public key confirmation. A key the xpub
 * layout cannot hold whole, or an account label that would wrap or reach the
 * confirm icon, is paged like an address that does not fit.
 *
 * INPUT
 *      - xpub: xpub to display as string
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_xpub(const char* node_str, const char* xpub) {
  if (layout_xpub_fits(node_str, xpub)) {
    return confirm_address_with_custom_layout(
        &layout_xpub_notification, ButtonRequestType_ButtonRequest_Address,
        node_str, "%s", xpub);
  }
  return confirm_account_paged(node_str, "Extended Public Key", xpub, false);
}

/* desc names the address's role in a transaction ("Validator address"): it
 * titles the full-width address screen. The QR screen draws its title beside
 * the confirm icon, so it keeps desc only when desc fits there. */
static bool confirm_role_address_paged(const char* desc, const char* address) {
  const char* title = desc && desc[0] != '\0' ? desc : "Address";
  return confirm(ButtonRequestType_ButtonRequest_Address, title, "%s",
                 address) &&
         confirm_qr(layout_address_title_fits(title) ? title : "Address QR",
                    address);
}

/*
 * confirm_cosmos_address() - Show cosmos address confirmation
 *
 * INPUT
 *      - desc: role of the address, shown as its title
 *      - address: address to display both as string and in QR
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_cosmos_address(const char* desc, const char* address) {
  if (layout_address_title_fits(desc) &&
      layout_cosmos_address_body_fits(address)) {
    return confirm_address_with_custom_layout(
        &layout_cosmos_address_notification,
        ButtonRequestType_ButtonRequest_Address, desc, "%s", address);
  }
  return confirm_role_address_paged(desc, address);
}

/*
 * confirm_osmosis_address() - Show osmosis address confirmation
 *
 * INPUT
 *      - desc: role of the address, shown as its title
 *      - address: address to display both as string and in QR
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_osmosis_address(const char* desc, const char* address) {
  if (layout_address_title_fits(desc) &&
      layout_osmosis_address_body_fits(address)) {
    return confirm_address_with_custom_layout(
        &layout_osmosis_address_notification,
        ButtonRequestType_ButtonRequest_Address, desc, "%s", address);
  }
  return confirm_role_address_paged(desc, address);
}

/*
 * confirm_ethereum_address() - Show ethereum address confirmation
 *
 * The single-screen layout (QR, desc on one title row, address on two rows
 * beside it) is used only when desc fits its row without reaching the
 * confirm icon and the whole address fits its rows. Otherwise desc, the
 * address and the QR each get their own screen, where nothing shares a row
 * with the QR or the confirm icon. desc is titled "Derivation" when it is a
 * raw BIP-32 path and "Account" when it names the network and account.
 *
 * INPUT
 *      - desc: description to show with address
 *      - address: address to display both as string and in QR
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_ethereum_address(const char* desc, const char* address) {
  if (layout_address_title_fits(desc) &&
      layout_ethereum_address_body_fits(address)) {
    return confirm_address_with_custom_layout(
        &layout_ethereum_address_notification,
        ButtonRequestType_ButtonRequest_Address, desc, "%s", address);
  }
  return confirm_account_paged(desc, "Address", address, true);
}

/*
 * confirm_nano_address() - Show nano address confirmation; pages like
 * confirm_ethereum_address() when the label or address would not fit.
 *
 * INPUT
 *      - desc: account label or BIP-32 path to show with address
 *      - address: address to display both as string and in QR
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_nano_address(const char* desc, const char* address) {
  if (layout_address_title_fits(desc) &&
      layout_nano_address_body_fits(address)) {
    return confirm_address_with_custom_layout(
        &layout_nano_address_notification,
        ButtonRequestType_ButtonRequest_Address, desc, "%s", address);
  }
  return confirm_account_paged(desc, "Address", address, true);
}

/* confirm_qr() - Show desc and a QR code of data, without text. */
bool confirm_qr(const char* desc, const char* data) {
  return confirm_address_with_custom_layout(
      &layout_qr_notification, ButtonRequestType_ButtonRequest_Address, desc,
      "%s", data);
}

/*
 * confirm_zcash_address() - Full address text, then its QR.
 */
#if ZCASH_PRIVACY
bool confirm_zcash_address(const char* desc, const char* address) {
  if (!confirm(ButtonRequestType_ButtonRequest_Address, desc, "%s", address)) {
    return false;
  }

  return confirm_address_with_custom_layout(
      &layout_zcash_address_notification,
      ButtonRequestType_ButtonRequest_Address, desc, "%s", address);
}
#endif

/*
 * confirm_address() - Show address confirmation
 *
 * INPUT
 *      - desc: description to show with address
 *      - address: address to display both as string and in QR
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool confirm_address(const char* desc, const char* address) {
  /* Long addresses and descriptions cannot safely share a screen with a QR.
   * Standard-layout titles have only one row: put the complete description
   * in its own paginated body and keep the screen titles short. Start the
   * address on a fresh screen so a preceding path cannot split it. Preserve
   * the compact layout when its complete description actually fits. */
  if (!layout_address_fits_one_line(address) ||
      !layout_address_description_fits(desc, address)) {
    return confirm(ButtonRequestType_ButtonRequest_Address, "Derivation", "%s",
                   desc) &&
           confirm(ButtonRequestType_ButtonRequest_Address, "Address", "%s",
                   address) &&
           confirm_qr("Address QR", address);
  }
  return confirm_address_with_custom_layout(
      &layout_address_notification, ButtonRequestType_ButtonRequest_Address,
      desc, "%s", address);
}

/*
 * confirm_sign_identity() - Show identity confirmation
 *
 * INPUT
 *      - identity: identity information from protocol buffer
 *      - challenge: challenge string
 * OUTPUT
 *     true/false of confirmation
 *
 */
bool format_sign_identity_key_selection(const IdentityType* identity,
                                        const char* curve, char* out,
                                        size_t out_len) {
  if (!identity || !curve || !out || out_len == 0) return false;
  const int needed = snprintf(
      out, out_len, "Index: %" PRIu32 "\nCurve: %s\nPath: %s", identity->index,
      curve, (identity->has_path && identity->path[0]) ? "shown next" : "none");
  return needed >= 0 && (size_t)needed < out_len;
}

/* Every field cryptoIdentityFingerprint() hashes has to be renderable without
   ambiguity, because the screen that shows it is the only thing standing
   between two identities that derive DIFFERENT keys.

   proto goes into a title and host/port/user are concatenated into an ordinary
   body, both drawn as layout text: a byte below 0x20 is invisible, a leading
   space is dropped at a line start, and a newline re-wraps everything after
   it. So "ssh"/"ssh\n", or a user with a trailing space, can present the same
   approval while selecting different keys.

   path and the visual challenge already avoid this by going through
   confirm_bytes(). Putting the other four on their own escaped pages would add
   four screens to every identity signature; instead require them to be what
   they always are in practice -- URI components with no space and no control
   byte -- and refuse anything else before a screen is drawn. 0x21..0x7E is the
   same range confirm_bytes() renders literally. */
static bool identity_field_is_unambiguous(bool has_value, const char* value) {
  if (!has_value || !value) return true; /* absent is unambiguous */
  for (const unsigned char* p = (const unsigned char*)value; *p; ++p) {
    if (*p < 0x21 || *p > 0x7e) return false;
  }
  return true;
}

bool confirm_sign_identity(const IdentityType* identity, const char* challenge,
                           const char* curve) {
  char title[CONFIRM_SIGN_IDENTITY_TITLE], body[CONFIRM_SIGN_IDENTITY_BODY];

  if (!identity || !curve) return false;

  /* Refuse before anything is shown -- see identity_field_is_unambiguous(). */
  if (!identity_field_is_unambiguous(identity->has_proto, identity->proto) ||
      !identity_field_is_unambiguous(identity->has_host, identity->host) ||
      !identity_field_is_unambiguous(identity->has_port, identity->port) ||
      !identity_field_is_unambiguous(identity->has_user, identity->user)) {
    return false;
  }

  /* These values select the key and signing algorithm. Keep them out of the
   * free-form identity body so the maximum-size path can be reviewed by the
   * exact-byte pager instead of being shortened by a printf buffer. */
  char key_selection[CONFIRM_SIGN_IDENTITY_KEY];
  if (!format_sign_identity_key_selection(identity, curve, key_selection,
                                          sizeof(key_selection)) ||
      !confirm(ButtonRequestType_ButtonRequest_SignIdentity, "Identity Key",
               "%s", key_selection)) {
    memzero(key_selection, sizeof(key_selection));
    return false;
  }
  memzero(key_selection, sizeof(key_selection));

  if (identity->has_path && identity->path[0] &&
      !confirm_bytes(ButtonRequestType_ButtonRequest_SignIdentity,
                     "Identity Path", (const uint8_t*)identity->path,
                     strlen(identity->path))) {
    return false;
  }

  /* Format protocol -- verbatim, NOT uppercased.
   *
   * cryptoIdentityFingerprint() hashes identity->proto exactly as the host
   * sent it, so "ssh" and "SSH" select DIFFERENT keys. kk_strupr() made both
   * render as "SSH login to: ", so the one screen that names the protocol
   * could not distinguish two identities that sign with different keys.
   * Canonicalizing the other way is not open to us: the fingerprint is what
   * derives every existing identity key, and changing its input would strand
   * them. So show the bytes that are actually hashed. */
  if (identity->has_proto && identity->proto[0]) {
    strlcpy(title, identity->proto, sizeof(title));
    strlcat(title, " login to: ", sizeof(title));
  } else {
    strlcpy(title, "Login to: ", sizeof(title));
  }

  /* Format host and port */
  if (identity->has_host && identity->host[0]) {
    strlcpy(body, "host: ", sizeof(body));
    strlcat(body, identity->host, sizeof(body));

    if (identity->has_port && identity->port[0]) {
      strlcat(body, ":", sizeof(body));
      strlcat(body, identity->port, sizeof(body));
    }

    strlcat(body, "\n", sizeof(body));
  } else {
    body[0] = 0;
  }

  /* Format user */
  if (identity->has_user && identity->user[0]) {
    strlcat(body, "user: ", sizeof(body));
    strlcat(body, identity->user, sizeof(body));
    strlcat(body, "\n", sizeof(body));
  }

  /* EVERY visual challenge goes through the exact-byte pager.
   *
   * The challenge is hashed into the signature on the non-SSH/GPG identity
   * path, so the screen has to be able to tell two different challenges apart.
   * Short ones used to be strlcat'd into `body` and drawn with "%s", which
   * makes them layout text rather than bytes: a control byte is invisible, a
   * run of spaces collapses at a line start, and a newline re-wraps everything
   * around it. Two distinct signed challenges could therefore produce an
   * identical approval, and only challenges too long for the shared buffer got
   * the treatment that would have shown the difference.
   *
   * Confirm the identity metadata on its own screen -- always, so the title
   * still names the protocol even when there is no host or user -- then page
   * the challenge with confirm_bytes(), which escapes every byte outside
   * 0x21..0x7E. */
  if (challenge && challenge[0]) {
    if (!confirm(ButtonRequestType_ButtonRequest_SignIdentity, title, "%s",
                 body)) {
      return false;
    }
    return confirm_bytes(ButtonRequestType_ButtonRequest_SignIdentity,
                         "Visual Challenge", (const uint8_t*)challenge,
                         strlen(challenge));
  }

  return confirm(ButtonRequestType_ButtonRequest_SignIdentity, title, "%s",
                 body);
}

static size_t confirm_byte_token(uint8_t byte, bool hex, char token[5]) {
  if (hex) {
    snprintf(token, 5, "%02x", byte);
    return 2;
  }
  if (byte >= 0x21 && byte < 0x7e && byte != '\\') {
    token[0] = (char)byte;
    token[1] = '\0';
    return 1;
  }

  snprintf(token, 5, "\\x%02X", byte);
  return 4;
}

bool confirm_bytes_escape(const uint8_t* data, size_t size, char* out,
                          size_t out_len) {
  if ((!data && size != 0) || !out || out_len == 0) return false;

  out[0] = '\0';
  size_t used = 0;
  for (size_t i = 0; i < size; i++) {
    char token[5];
    const size_t token_len = confirm_byte_token(data[i], false, token);
    if (token_len > (out_len - 1) - used) {
      out[0] = '\0';
      return false;
    }
    memcpy(out + used, token, token_len + 1);
    used += token_len;
  }
  return true;
}

/* `prefix` is drawn ahead of the first byte and counts against the page. */
static size_t format_page(const uint8_t* data, size_t size, bool hex,
                          const char* prefix, char* out, size_t out_len) {
  if ((!data && size != 0) || !out || out_len <= strlen(prefix)) return 0;

  strcpy(out, prefix);
  size_t used = strlen(prefix);
  size_t consumed = 0;
  while (consumed < size) {
    char token[5];
    const size_t token_len = confirm_byte_token(data[consumed], hex, token);
    if (used >= out_len - 1 || token_len > (out_len - 1) - used) break;

    memcpy(out + used, token, token_len + 1);
    if (calc_str_line(get_body_font(), out, BODY_WIDTH) > BODY_ROWS) {
      out[used] = '\0';
      break;
    }

    used += token_len;
    consumed++;
  }

  return consumed;
}

size_t confirm_bytes_format_page(const uint8_t* data, size_t size, char* out,
                                 size_t out_len) {
  return format_page(data, size, false, "", out, out_len);
}

bool confirm_utf8_feed(ConfirmUtf8* st, const uint8_t* s, size_t len) {
  static const uint32_t min_cp[4] = {0, 0x80, 0x800, 0x10000};
  for (size_t i = 0; i < len; i++) {
    const uint8_t c = s[i];
    if (st->need == 0) {
      if (c < 0x80) {
        if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f)
          st->control = true;
        continue;
      }
      if ((c & 0xE0) == 0xC0) {
        st->extra = 1;
        st->cp = c & 0x1F;
      } else if ((c & 0xF0) == 0xE0) {
        st->extra = 2;
        st->cp = c & 0x0F;
      } else if ((c & 0xF8) == 0xF0) {
        st->extra = 3;
        st->cp = c & 0x07;
      } else {
        return false;
      }
      st->need = st->extra;
      continue;
    }
    if ((c & 0xC0) != 0x80) return false;
    st->cp = (st->cp << 6) | (c & 0x3F);
    if (--st->need) continue;
    if (st->cp < 0xa0) st->control = true;
    /* Overlongs and surrogates also break injectivity. */
    if (st->cp < min_cp[st->extra] || st->cp > 0x10FFFF ||
        (st->cp >= 0xD800 && st->cp <= 0xDFFF))
      return false;
  }
  return true;
}

bool confirm_is_text(const uint8_t* data, size_t size) {
  ConfirmUtf8 st = {0};
  return (data || !size) && confirm_utf8_feed(&st, data, size) && !st.need &&
         !st.control;
}

/* Reads one character of a text. Returns its length, or 0 when it is not text:
 * invalid UTF-8, or a control character other than tab, CR and LF. */
static size_t text_char(const uint8_t* data, size_t size, uint32_t* out) {
  ConfirmUtf8 st = {0};
  for (size_t i = 0; i < size; i++) {
    if (!confirm_utf8_feed(&st, data + i, 1) || st.control) return 0;
    if (st.need) continue;
    *out = i ? st.cp : data[0];
    return i + 1;
  }
  return 0;
}

/* How the next character of a text is drawn. Returns its length, 0 when it is
 * not text. ASCII is drawn as itself, and what this font lacks is named, as
 * \u{1F389}. A backslash is doubled, so no message can fake such a name, nor
 * the single one that ends a page inside a word. */
static size_t text_token(const uint8_t* data, size_t size, char token[13]) {
  static const struct {
    uint16_t cp;
    char drawn[4];
  } others[] = {
      {'\\', "\\\\"},
      {'~', {TILDE}}, /* the glyph at 0x7E is the device's check mark */
      {'\t', " "},
      {'\r', " "},
      {0xa0, " "}, /* the two spaces that do not break a line */
      {0x202f, " "},
      {0x2018, "'"},
      {0x2019, "'"},
      {0x2022, "*"},
      {0x2026, "..."},
      /* Never the straight quote or the hyphen: drawn as those, they would add
       * a field to a JSON text, or name a host, that is not in the message. */
      {0x201c, "''"},
      {0x201d, "''"},
      {0x2013, "--"},
      {0x2014, "--"},
  };
  uint32_t cp;
  const size_t n = text_char(data, size, &cp);
  if (!n) return 0;
  if (cp > 0x7e) {
    snprintf(token, 13, "\\u{%X}", (unsigned)cp);
  } else {
    token[0] = (char)cp;
    token[1] = '\0';
  }
  for (size_t k = 0; k < sizeof(others) / sizeof(*others); k++) {
    if (others[k].cp == cp) strlcpy(token, others[k].drawn, 13);
  }
  return n;
}

size_t confirm_text_format_page(const uint8_t* data, size_t size, char* out,
                                size_t out_len) {
  /* White space only separates: a word, a line or a paragraph. Its amount is
   * not shown, so it can neither push text out of sight nor fill a page. */
  enum { NONE, WORD, LINE, PARAGRAPH } gap = NONE, cut = NONE;
  size_t used = 0, i = 0;            /* drawn so far, read so far */
  size_t cut_used = 0, cut_read = 0; /* the best place to end this page */

  if ((!data && size != 0) || !out || out_len < 16) return 0;
  out[0] = '\0';
  for (;;) {
    char token[13];
    size_t n = 0;
    if (i < size) {
      n = text_token(data + i, size - i, token);
      if (!n) return 0;
      if (token[0] == '\n') {
        gap = gap < LINE ? LINE : PARAGRAPH;
      } else if (token[0] == ' ') {
        if (!gap) gap = WORD;
      }
      if (token[0] == '\n' || token[0] == ' ') {
        i += n;
        continue;
      }
    }

    bool full = false;
    if (gap || !n) { /* a word ended, or the text did */
      full = cut && !confirm_body_fits(out, BODY_WIDTH);
      if (!full && !n) return size;
      if (!full && used) {
        /* Not between a label and its value while there is another place. */
        if (gap > cut || (gap == cut && out[used - 1] != ':')) {
          cut = gap;
          cut_used = used;
          cut_read = i;
        }
        out[used++] = gap == WORD ? ' ' : '\n';
        if (gap == PARAGRAPH) out[used++] = '\n';
        out[used] = '\0';
      }
      gap = NONE;
    }

    /* Room for this, for a gap after it and for the terminator. */
    const size_t len = full ? 0 : strlen(token);
    if (used + len + 3 > out_len) full = true;
    if (!full) memcpy(out + used, token, len + 1);
    if (!cut) {
      /* A word that is too long for a page is the only one to be split. The
       * page then ends with a single backslash. calc_str_line() is the faster
       * measure, and exact while there is no white space. */
      if (!full) memcpy(out + used + len, "\\", 2);
      if (full || calc_str_line(get_body_font(), out, BODY_WIDTH) > BODY_ROWS ||
          (cut_used && !confirm_body_fits(out, BODY_WIDTH))) {
        if (i == cut_read) break; /* not one character of it fits here */
        memcpy(out + used, "\\", 2);
        return i;
      }
      out[used + len] = '\0';
    }
    if (!full) {
      used += len;
      i += n;
      continue;
    }

    /* This page is full. What follows the cut goes on the next one, unless it
     * is too long for a page as well: then it starts here. */
    if (cut == PARAGRAPH || confirm_body_fits(out + cut_used + 1, BODY_WIDTH))
      break;
    i = cut_read;
    used = cut_used + 1;
    cut = NONE;
  }
  out[cut_used] = '\0';
  return cut_read;
}

typedef enum { VIEW_ESCAPED, VIEW_HEX, VIEW_TEXT } View;

static size_t view_page(View view, const uint8_t* data, size_t size, bool first,
                        char* out, size_t out_len) {
  return view == VIEW_TEXT
             ? confirm_text_format_page(data, size, out, out_len)
             : format_page(data, size, view == VIEW_HEX,
                           view == VIEW_HEX && first ? "0x" : "", out, out_len);
}

static bool confirm_pages(ButtonRequestType button_request, const char* title,
                          const uint8_t* data, size_t size, View view,
                          bool approves) {
  if (!title || (!data && size != 0)) return false;
  /* Holds a space, which no byte is drawn as (confirm_byte_token), so no
   * value can draw the screen that means "no value". */
  if (size == 0) return confirm(button_request, title, "(no data)");

  static char page_body[BODY_CHAR_MAX];
  static char page_title[TITLE_CHAR_MAX];
  bool approved = false;

  size_t pages = 0;
  size_t offset = 0;
  while (offset < size) {
    const size_t take = view_page(view, data + offset, size - offset,
                                  offset == 0, page_body, sizeof(page_body));
    if (take == 0) goto cleanup;
    offset += take;
    pages++;
    /* Spell out a text that is nothing but white space, or so many empty lines
     * that one between them is easy to miss: 1,024 bytes never need more than
     * 41 pages spelled out. */
    if (view == VIEW_TEXT && (!page_body[0] || pages > 41)) {
      view = VIEW_ESCAPED;
      offset = pages = 0;
    }
  }

  offset = 0;
  for (size_t page = 0; page < pages; page++) {
    const size_t take = view_page(view, data + offset, size - offset,
                                  offset == 0, page_body, sizeof(page_body));
    if (take == 0) goto cleanup;

    int title_len;
    if (pages == 1) {
      title_len = snprintf(page_title, sizeof(page_title), "%s", title);
    } else {
      title_len = snprintf(page_title, sizeof(page_title), "%s %u/%u", title,
                           (unsigned)(page + 1), (unsigned)pages);
    }
    if (title_len < 0 || (size_t)title_len >= sizeof(page_title)) goto cleanup;

    if (approves && page + 1 == pages) {
      /* Only the final page approves the signature, so it keeps the full hold.
       */
      if (!confirm(button_request, page_title, "%s", page_body)) goto cleanup;
    } else {
      /* Reading an intermediate page advances on a short click. Cancel and
       * Initialize still return false from the underlying confirmation screen.
       * A page of fewer rows would move the title, so it is filled up. */
      const uint32_t rows =
          calc_str_line(get_body_font(), page_body, BODY_WIDTH);
      if (!review_immediate(button_request, page_title, "%s%s", page_body,
                            rows < BODY_ROWS ? &"\n\n"[rows - 1] : ""))
        goto cleanup;
    }
    offset += take;
  }

  approved = true;

cleanup:
  memzero(page_body, sizeof(page_body));
  memzero(page_title, sizeof(page_title));
  return approved;
}

bool confirm_bytes(ButtonRequestType button_request, const char* title,
                   const uint8_t* data, size_t size) {
  return confirm_pages(button_request, title, data, size, VIEW_ESCAPED, true);
}

bool review_message(ButtonRequestType button_request, const char* title,
                    const uint8_t* data, size_t size, bool text) {
  return confirm_pages(button_request, title, data, size,
                       text ? VIEW_TEXT : VIEW_HEX, false);
}

bool confirm_omni(ButtonRequestType button_request, const char* title,
                  const uint8_t* data, uint32_t size) {
  uint32_t tx_type_be = 0;
  uint32_t tx_type = UINT32_MAX;
  if (data && size == 20) {
    /* Protobuf byte arrays are size-delimited, not necessarily aligned. */
    memcpy(&tx_type_be, data + 4, sizeof(tx_type_be));
    REVERSE32(tx_type_be, tx_type);
  }
  if (tx_type == 0x00000000) {  // OMNI simple send
    char str_out[32];
    uint32_t currency_be;
    uint32_t currency;
    memcpy(&currency_be, data + 8, sizeof(currency_be));
    REVERSE32(currency_be, currency);
    const char* suffix = "UNKN";
    switch (currency) {
      case 1:
        suffix = " OMNI";
        break;
      case 2:
        suffix = " tOMNI";
        break;
      case 3:
        suffix = " MAID";
        break;
      case 31:
        suffix = " USDT";
        break;
      default:
        /* Asset identity is signed semantics. A generic UNKN ticker makes
         * every unsupported property ID look identical, so disclose the
         * complete payload instead of pretending it was decoded. */
        return confirm_bytes(button_request, title, data, size);
    }
    uint64_t amount_be, amount;
    memcpy(&amount_be, data + 12, sizeof(uint64_t));
    REVERSE64(amount_be, amount);
    if (!bn_format_uint64(amount, NULL, suffix, BITCOIN_DIVISIBILITY, 0, false,
                          str_out, sizeof(str_out))) {
      strlcpy(str_out, "AMOUNT TOO LARGE TO DISPLAY", sizeof(str_out));
    }
    return confirm(button_request, title, _("Do you want to send %s?"),
                   str_out);
  }

  /* Unknown/malformed Omni messages must still bind approval to every signed
   * OP_RETURN byte. */
  return confirm_bytes(button_request, title, data, size);
}

bool confirm_data(ButtonRequestType button_request, const char* title,
                  const uint8_t* data, uint32_t size) {
  /* OP_RETURN bytes are committed to in full. Review them
   * through the length-delimited pager so embedded NULs, non-ASCII data, and
   * tails beyond the first screen cannot disappear from the approval flow. */
  return confirm_bytes(button_request, title, data, size);
}

bool confirm_unverified_tx(void) {
  return confirm(ButtonRequestType_ButtonRequest_Other, "NOT VERIFIED",
                 "Nobody has checked what this transaction does. "
                 "It can take your funds.");
}
