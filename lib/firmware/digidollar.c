/* DigiDollar (DigiByte): receive addresses and transfer signing. Mainnet
 * only. Citations are DigiByte Core v9.26.5 source files. */
#include "keepkey/firmware/digidollar.h"
#include "keepkey/board/confirm_sm.h"
#include "keepkey/firmware/contact_book.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/transaction.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/bignum.h"
#include "trezor/crypto/bip340.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/secp256k1.h"

#include <string.h>

bool dd_encode_address(const uint8_t key[32], char* out, size_t out_size) {
  uint8_t raw[34] = {0x52, 0x85};
  memcpy(raw + 2, key, 32);
  return base58_encode_check(raw, sizeof(raw), HASHER_SHA2D, out,
                             (int)out_size) > 0;
}

bool dd_address_from_node(const HDNode* node, char out[MAX_ADDR_SIZE]) {
  uint8_t key[32];
  return bip340_tweak_pubkey(&secp256k1, node->public_key + 1,
                             /*merkle_root=*/NULL, key) == 0 &&
         dd_encode_address(key, out, MAX_ADDR_SIZE);
}

#define DD_TRANSFER_VERSION 0x02000770U
#define DD_INVALID "Invalid DigiDollar transfer"
#define DD_NOT_PROVEN "DigiDollar input not proven"
#define DD_BAD_ADDRESS "Invalid DigiDollar address"

static struct {
  bool active;
  /* The previous transaction of the carrier being proven: carriers before
   * the spent one, whether it and the record were seen, its cents. */
  bool prev_on, prev_target, prev_record;
  uint32_t prev_k;
  uint64_t prev_cents;
  uint64_t in_cents;
  /* This transaction: the payee's key and its place among the carriers
   * (payee and DD change), their cents from the record, the DGB change. */
  uint8_t payee_key[32];
  bool payee, dd_change;
  uint8_t carriers, payee_pos;
  uint64_t cents[2];
  uint64_t dgb_change;
} dd;

static bool dd_refuse(const char* message) {
  fsm_sendFailure(FailureType_Failure_Other, message);
  return false;
}

bool dd_path_ok(const uint32_t* n, size_t count) {
  return count == 5 && n[0] == (0x80000000 | 86) && n[1] == (0x80000000 | 20) &&
         (n[2] & 0x80000000) && n[3] <= 1 && !(n[4] & 0x80000000);
}

bool dd_is_transfer(const CoinInfo* coin, uint32_t version) {
  return version == DD_TRANSFER_VERSION &&
         strcmp(coin->coin_name, "DigiByte") == 0;
}

void dd_sign_init(const CoinInfo* coin, uint32_t version) {
  memzero(&dd, sizeof(dd));
  dd.active = dd_is_transfer(coin, version);
}

bool dd_sign_active(void) { return dd.active; }

void dd_sign_abort(void) { memzero(&dd, sizeof(dd)); }

/* Direct pushes of 1 to 8 bytes after 6a 02 "DD" 01 02, each a minimal
 * positive CScriptNum, to the end of the script. Stricter than Core, which
 * skips empty pushes, other opcodes and malformed numbers
 * (src/digidollar/validation.cpp:373-383), so a record this accepts never
 * gives a carrier another amount than Core does. */
uint32_t dd_record(const uint8_t* s, uint32_t n, uint32_t want,
                   uint64_t* value) {
  static const uint8_t prefix[] = {0x6a, 0x02, 'D', 'D', 0x01, 0x02};
  if (n < sizeof(prefix) || memcmp(s, prefix, sizeof(prefix)) != 0) return 0;
  uint32_t count = 0;
  for (uint32_t i = sizeof(prefix); i < n; count++) {
    const uint32_t len = s[i++];
    if (len < 1 || len > 8 || len > n - i) return 0;
    const uint8_t* b = s + i;
    const uint8_t top = b[len - 1];
    if ((top & 0x80) || (top == 0 && (len == 1 || !(b[len - 2] & 0x80))))
      return 0;
    uint64_t v = 0;
    for (uint32_t j = len; j-- > 0;) v = (v << 8) | b[j];
    if (count == want) *value = v;
    i += len;
  }
  return count;
}

/* A carrier comes only from a transfer, whatever its flags byte, which
 * consensus ignores: KeepKey keys receive DigiDollar only that way, since
 * Core mints and redeems to its own wallet's keys. */
bool dd_prev_meta(const TxInputType* in, uint32_t version) {
  dd.prev_on = dd.active && in->has_amount && in->amount == 0;
  dd.prev_target = dd.prev_record = false;
  dd.prev_k = 0;
  dd.prev_cents = 0;
  if (dd.prev_on && ((version & 0xFFFF) != 0x0770 || version >> 24 != 2))
    return dd_refuse(DD_NOT_PROVEN);
  return true;
}

/* The spent carrier gets amount k of the record, k counting the zero-value
 * 51 20 <32> outputs before it (src/digidollar/validation.cpp:396-412). The
 * record must be the only OP_RETURN and come after the spent carrier. */
bool dd_prev_output(uint32_t index, uint32_t spent,
                    const TxOutputBinType* out) {
  if (!dd.prev_on) return true;
  const uint8_t* s = out->script_pubkey.bytes;
  const uint32_t n = out->script_pubkey.size;
  if (n > 0 && s[0] == 0x6a) {
    if (dd.prev_record || !dd.prev_target ||
        dd_record(s, n, dd.prev_k, &dd.prev_cents) <= dd.prev_k)
      return dd_refuse(DD_NOT_PROVEN);
    dd.prev_record = true;
  } else if (out->amount == 0 && n == 34 && s[0] == 0x51 && s[1] == 0x20) {
    if (index == spent)
      dd.prev_target = true;
    else if (!dd.prev_target)
      dd.prev_k++;
  } else if (index == spent) {
    return dd_refuse(DD_NOT_PROVEN);
  }
  return true;
}

/* Called once the previous transaction's txid matched. */
bool dd_prev_done(void) {
  if (!dd.prev_on) return true;
  dd.prev_on = false;
  if (!dd.prev_record || dd.in_cents + dd.prev_cents < dd.in_cents)
    return dd_refuse(DD_NOT_PROVEN);
  dd.in_cents += dd.prev_cents;
  return true;
}

int dd_sign_compile(const CoinInfo* coin, const HDNode* root, TxOutputType* out,
                    TxOutputBinType* bin) {
  if (out->address_n_count > 0)
    return compile_output(coin, root, out, bin, false);
  memset(bin, 0, sizeof(*bin));
  uint8_t* s = bin->script_pubkey.bytes;
  if (out->script_type == OutputScriptType_PAYTOOPRETURN) {
    /* op_return_data is the script after its OP_RETURN. */
    s[0] = 0x6a;
    memcpy(s + 1, out->op_return_data.bytes, out->op_return_data.size);
    bin->script_pubkey.size = out->op_return_data.size + 1;
    return bin->script_pubkey.size;
  }
  /* The payee: its address holds the output key itself, paid untweaked
   * (src/digidollar/txbuilder.cpp:705-722). */
  uint8_t raw[34];
  if (base58_decode_check(out->address, HASHER_SHA2D, raw, sizeof(raw)) != 34 ||
      raw[0] != 0x52 || raw[1] != 0x85)
    return 0;
  s[0] = 0x51;
  s[1] = 0x20;
  memcpy(s + 2, raw + 2, 32);
  bin->script_pubkey.size = 34;
  return 34;
}

/* Outputs: one payee (zero DigiByte to a DD address), at most one DD change
 * and one DGB change, both own change, and the record last, one amount of
 * 100 to 10,000,000 cents per carrier (src/digidollar/validation.cpp:
 * 1747-1758). Nothing else. */
bool dd_sign_output(const CoinInfo* coin, const HDNode* root, TxOutputType* out,
                    TxOutputBinType* bin, bool is_change, bool last) {
  if ((out->script_type == OutputScriptType_PAYTOOPRETURN) != last)
    return dd_refuse(DD_INVALID);
  if (last) {
    dd_sign_compile(coin, root, out, bin);
    if (!dd.payee) return dd_refuse(DD_INVALID);
    for (uint32_t i = 0; i < dd.carriers; i++) {
      if (dd_record(bin->script_pubkey.bytes, bin->script_pubkey.size, i,
                    &dd.cents[i]) != dd.carriers ||
          dd.cents[i] < 100 || dd.cents[i] > 10000000)
        return dd_refuse(DD_INVALID);
    }
    return true;
  }
  if (out->address_n_count == 0) {
    if (dd.payee || out->amount != 0 ||
        out->script_type != OutputScriptType_PAYTOADDRESS ||
        (out->has_address_type && out->address_type != OutputAddressType_SPEND))
      return dd_refuse(DD_INVALID);
    // cppcheck-suppress knownConditionTrueFalse -- not built on bitcoin-only
    if (dd_sign_compile(coin, root, out, bin) != 34)
      return dd_refuse(DD_BAD_ADDRESS);
    /* Stricter than Core: the key must be a point on the curve. */
    uint8_t point[33] = {0x02};
    memcpy(point + 1, bin->script_pubkey.bytes + 2, 32);
    curve_point unused;
    if (!ecdsa_read_pubkey(&secp256k1, point, &unused))
      return dd_refuse(DD_BAD_ADDRESS);
    memcpy(dd.payee_key, point + 1, 32);
    dd.payee = true;
    dd.payee_pos = dd.carriers++;
    return true;
  }
  if (!is_change) return dd_refuse(DD_INVALID);
  if (out->amount == 0) {
    if (dd.dd_change || out->script_type != OutputScriptType_PAYTOTAPROOT)
      return dd_refuse(DD_INVALID);
    dd.dd_change = true;
    dd.carriers++;
  } else {
    if (dd.dgb_change) return dd_refuse(DD_INVALID);
    dd.dgb_change = out->amount;
  }
  // cppcheck-suppress knownConditionTrueFalse -- not built on bitcoin-only
  return dd_sign_compile(coin, root, out, bin) > 0 || dd_refuse(DD_INVALID);
}

static void dd_cents_str(uint64_t cents, char* out, size_t len) {
  bn_format_uint64(cents, "$", NULL, 2, 0, true, out, len);
}

static bool dd_cancelled(void) {
  fsm_sendFailure(FailureType_Failure_ActionCancelled,
                  "Signing cancelled by user.");
  return false;
}

bool dd_sign_review(const CoinInfo* coin, TxOutputBinType* bin) {
  /* Conservation (src/digidollar/validation.cpp:1869-1874). A request with
   * one input streams no previous transaction, so it proves no cents. */
  if (dd.cents[0] + dd.cents[1] != dd.in_cents)
    return dd_refuse("DigiDollar amounts do not balance");
  char amount[16];
  char address[64];
  dd_cents_str(dd.cents[dd.payee_pos], amount, sizeof(amount));
  /* The address shown is re-encoded from the key the script pays. A
   * certified contact's name comes first, as for a DigiByte payment. */
  if (!dd_encode_address(dd.payee_key, address, sizeof(address)) ||
      !contact_book_confirm_coin(coin->coin_name, address) ||
      !confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, "DigiDollar",
               "Send %s to\n%s", amount, address))
    return dd_cancelled();
  /* The duplicate-payment check, keyed on the cents and the payee script,
   * apart from DigiByte payments (NULL coin). */
  memset(bin, 0, sizeof(*bin));
  bin->amount = dd.cents[dd.payee_pos];
  bin->script_pubkey.bytes[0] = 0x51;
  bin->script_pubkey.bytes[1] = 0x20;
  memcpy(bin->script_pubkey.bytes + 2, dd.payee_key, 32);
  bin->script_pubkey.size = 34;
  if (reviewed_payment(NULL, bin, false) == TXOUT_CANCEL) {
    fsm_sendFailure(FailureType_Failure_ActionCancelled,
                    "Transaction cancelled");
    return false;
  }
  if (dd.dd_change) {
    dd_cents_str(dd.cents[1 - dd.payee_pos], amount, sizeof(amount));
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "DigiDollar change", "%s stays in this wallet", amount))
      return dd_cancelled();
  }
  if (dd.dgb_change) {
    char dgb[32];
    coin_amnt_to_str(coin, dd.dgb_change, dgb, sizeof(dgb));
    if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "DigiByte change", "%s stays in this wallet", dgb))
      return dd_cancelled();
  }
  return true;
}

bool dd_sign_confirm(const char* fee) {
  char amount[16];
  dd_cents_str(dd.cents[dd.payee_pos], amount, sizeof(amount));
  return confirm(ButtonRequestType_ButtonRequest_SignTx, "DigiDollar",
                 "Send %s? DigiByte network fee %s", amount, fee);
}

/* Core's builder pays 0.35 DGB per kB of an estimate that is well above the
 * real size, at least 0.1 DGB in all (src/digidollar/txbuilder.cpp:768-769,
 * 1469-1491; src/wallet/digidollarwallet.cpp:41-42). That is never more than
 * 0.6 DGB per kB of the size estimated here, so only a higher fee warns. */
uint64_t dd_sign_maxfee_kb(const CoinInfo* coin) {
  return dd.active ? 60000000 : coin->network->maxfee_kb;
}

#if DEBUG_LINK
void dd_test_seed_state(void) { memset(&dd, 0xA5, sizeof(dd)); }

bool dd_test_state_is_cleared(void) {
  const uint8_t* p = (const uint8_t*)&dd;
  uint8_t any = 0;
  for (size_t i = 0; i < sizeof(dd); i++) any |= p[i];
  return any == 0;
}
#endif
