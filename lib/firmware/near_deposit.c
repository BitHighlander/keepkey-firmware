/* NEAR Intents 1Click, Ethereum mainnet exact-input profile.
 * The firmware verifies the SDK projection itself. No host-supplied root,
 * display string, resolved token or clock is an input to authorization. */
#include "keepkey/firmware/near_deposit.h"

#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/messages.h"
#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/home_sm.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/ed25519-donna/ed25519.h"
#include "trezor/crypto/sha2.h"

#include <stdio.h>
#include <string.h>

/* one-click-sdk-typescript 0.1.26, src/quote-signature.ts at 414467b879.
 * A key rotation requires a firmware change. No fixture/staging key. */
static const uint8_t manager[32] = {
    0x0c, 0xb7, 0xe9, 0x49, 0xe3, 0x87, 0x1e, 0xcf, 0x28, 0x4a, 0x50,
    0xb8, 0xe7, 0x74, 0xab, 0x29, 0xb3, 0xf7, 0xb2, 0x36, 0x3e, 0x39,
    0x8c, 0xef, 0x1d, 0xf2, 0xe9, 0x44, 0x57, 0xb7, 0xe9, 0x43};

static const uint8_t eth_usdt[20] = {0xda, 0xc1, 0x7f, 0x95, 0x8d, 0x2e, 0xe5,
                                     0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45,
                                     0x97, 0xc1, 0x3d, 0x83, 0x1e, 0xc7};

typedef struct {
  const uint8_t* p;
  size_t n;
} bytes;

static bool authenticate(bytes proof, const uint8_t sig[64]) {
  uint8_t digest[32];
  char encoded[45];
  size_t n = sizeof(encoded);
  sha256_Raw(proof.p, proof.n, digest);
  return b58enc(encoded, &n, digest, sizeof(digest)) && n >= 33 &&
         n <= sizeof(encoded) && !encoded[n - 1] &&
         ed25519_sign_open((const uint8_t*)encoded, n - 1, manager, sig) == 0;
}

/* Consume the entire sorted, flat SDK projection in one pass. Each field is
 * accepted at most once. Unauthenticated app fees, routing instructions,
 * tagged deposits, escaped strings and unknown schemas have no encoding here.
 */
static bool take(bytes* s, const char* text) {
  size_t n = strlen(text);
  if (s->n < n || memcmp(s->p, text, n)) return false;
  s->p += n;
  s->n -= n;
  return true;
}
static bool digit(uint8_t c) { return c >= '0' && c <= '9'; }
static bool amount(bytes* s, uint64_t* out) {
  if (!s->n || !digit(*s->p) || *s->p == '0') return false;
  uint64_t total = 0;
  while (s->n && digit(*s->p)) {
    uint8_t d = *s->p - '0';
    if (total > (UINT64_MAX - d) / 10) return false;
    total = total * 10 + d;
    s->p++;
    s->n--;
  }
  *out = total;
  return true;
}
/* Auxiliary provider formatting is never copied to the display. */
static bool decimal(bytes* s) {
  size_t i = 0;
  bool dot = false;
  if (s->n > 1 && s->p[0] == '0' && digit(s->p[1])) return false;
  while (i < s->n && i < 64 && s->p[i] != '"') {
    if (s->p[i] == '.' && !dot && i)
      dot = true;
    else if (!digit(s->p[i]))
      return false;
    i++;
  }
  if (!i || i >= s->n || s->p[i] != '"' || s->p[i - 1] == '.') return false;
  s->p += i;
  s->n -= i;
  return true;
}
static unsigned two(const uint8_t* p) {
  return 10u * (p[0] - '0') + (p[1] - '0');
}
static bool utc(bytes* s, char out[25]) {
  static const char format[] = "20dd-dd-ddTdd:dd:dd.dddZ";
  static const uint8_t days[] = {31, 28, 31, 30, 31, 30,
                                 31, 31, 30, 31, 30, 31};
  const uint8_t* p = s->p;
  if (s->n < 24) return false;
  for (unsigned i = 0; i < 24; i++)
    if (format[i] == 'd' ? !digit(p[i]) : p[i] != (uint8_t)format[i])
      return false;
  unsigned m = two(p + 5), d = two(p + 8), y = two(p + 2);
  if (m < 1 || m > 12 || d < 1 ||
      d > (unsigned)days[m - 1] + (m == 2 && y % 4 == 0) || two(p + 11) > 23 ||
      two(p + 14) > 59 || two(p + 17) > 59)
    return false;
  memcpy(out, p, 24);
  out[24] = 0;
  s->p += 24;
  s->n -= 24;
  return true;
}
static bool addr(bytes* s, uint8_t out[20]) {
  if (!take(s, "0x") || s->n < 40) return false;
  uint8_t any = 0;
  memset(out, 0, 20);
  for (unsigned i = 0; i < 40; i++) {
    uint8_t c = s->p[i];
    if (digit(c))
      c -= '0';
    else if (c >= 'a' && c <= 'f')
      c -= 'a' - 10;
    else if (c >= 'A' && c <= 'F')
      c -= 'A' - 10;
    else
      return false;
    out[i / 2] = (uint8_t)((out[i / 2] << 4) | c);
    any |= c;
  }
  s->p += 40;
  s->n -= 40;
  return any != 0;
}

static bool optional_fee(bytes* s, const char* prefix, bool* present,
                         uint64_t* value) {
  *present = take(s, prefix);
  return !*present || ((take(s, "0") || amount(s, value)) && take(s, "\""));
}

static bool decode_terms(bytes s, const uint8_t account[20],
                         NearDepositReview* v) {
  static const char eth[] = "nep141:eth.omft.near";
  static const char usdt[] =
      "nep141:eth-0xdac17f958d2ee523a2206206994597c13d831ec7.omft.near";
  uint8_t payout[20], refund[20];
  uint64_t requested, min_in, expected, estimate, bps = 0;
  if (!take(&s, "{\"amount\":\"") || !amount(&s, &requested) ||
      !take(&s, "\",\"amountIn\":\"") || !amount(&s, &v->amount_in) ||
      !take(&s, "\",\"amountInFormatted\":\"") || !decimal(&s) ||
      !take(&s, "\",\"amountInUsd\":\"") || !decimal(&s) ||
      !take(&s, "\",\"amountOut\":\"") || !amount(&s, &expected) ||
      !take(&s, "\",\"amountOutFormatted\":\"") || !decimal(&s) ||
      !take(&s, "\",\"amountOutUsd\":\"") || !decimal(&s) ||
      !take(&s, "\",\"deadline\":\"") || !utc(&s, v->deadline) ||
      !take(&s, "\",\"depositAddress\":\"") || !addr(&s, v->deposit) ||
      !take(&s, "\",\"depositType\":\"ORIGIN_CHAIN\",\"destinationAsset\":\""))
    return false;
  v->token_in = take(&s, eth);
  if ((!v->token_in && !take(&s, usdt)) ||
      !take(&s, "\",\"dry\":false,\"minAmountIn\":\"") ||
      !amount(&s, &min_in) || !take(&s, "\",\"minAmountOut\":\"") ||
      !amount(&s, &v->minimum) || !take(&s, "\",\"originAsset\":\"") ||
      !take(&s, v->token_in ? usdt : eth) || !take(&s, "\",\"recipient\":\"") ||
      !addr(&s, payout) ||
      !take(&s, "\",\"recipientType\":\"DESTINATION_CHAIN\"") ||
      !optional_fee(&s, ",\"refundFee\":\"", &v->has_refund_fee,
                    &v->refund_fee) ||
      !take(&s, ",\"refundTo\":\"") || !addr(&s, refund) ||
      !take(&s, "\",\"refundType\":\"ORIGIN_CHAIN\",\"slippageTolerance\":") ||
      (!take(&s, "0") && !amount(&s, &bps)) || bps > 500 ||
      !take(&s, ",\"swapType\":\"EXACT_INPUT\",\"timeEstimate\":") ||
      !amount(&s, &estimate) || estimate > 86400 ||
      !take(&s, ",\"timeWhenInactive\":\"") || !utc(&s, v->inactive) ||
      !take(&s, "\",\"timestamp\":\"") || !utc(&s, v->issued) ||
      !take(&s, "\"") ||
      !optional_fee(&s, ",\"withdrawFee\":\"", &v->has_withdraw_fee,
                    &v->withdraw_fee) ||
      !take(&s, "}") || s.n)
    return false;
  /* Divide first to avoid overflowing on legal 64-bit quote amounts. */
  const uint64_t factor = 10000 - bps;
  const uint64_t floor =
      (expected / 10000) * factor + ((expected % 10000) * factor) / 10000;
  return requested == v->amount_in && min_in == requested &&
         v->minimum <= expected && v->minimum >= floor &&
         v->refund_fee < requested && !memcmp(account, payout, 20) &&
         !memcmp(account, refund, 20) && memcmp(v->deposit, account, 20) &&
         memcmp(v->deposit, eth_usdt, 20) &&
         memcmp(v->issued, v->inactive, 24) < 0 &&
         memcmp(v->inactive, v->deadline, 24) <= 0;
}

static bool integer(const uint8_t* data, size_t size, uint64_t* value) {
  if (size > 8 || (size && data[0] == 0)) return false;
  *value = 0;
  for (size_t i = 0; i < size; i++) *value = (*value << 8) | data[i];
  return true;
}

/* Exactly one complete payment. There can be no continuation, alternate
 * path, token shortcut, account transfer or non-Ethereum transaction type. */
static bool match_payment(const EthereumSignTx* tx, NearDepositReview* v) {
  uint64_t gas, value, price, tip;
  if (tx->address_n_count || tx->to_address_n_count || tx->has_address_type ||
      tx->has_token_value || tx->has_token_to || tx->has_token_shortcut ||
      tx->has_tx_type || !tx->has_chain_id || tx->chain_id != 1 ||
      !tx->has_to || tx->to.size != 20 || !tx->has_type || !tx->has_nonce ||
      !integer(tx->nonce.bytes, tx->nonce.size, &v->nonce) ||
      v->nonce > UINT64_C(9007199254740991) || !tx->has_gas_limit ||
      !integer(tx->gas_limit.bytes, tx->gas_limit.size, &gas) || !gas ||
      !tx->has_value || !integer(tx->value.bytes, tx->value.size, &value))
    return false;
  if (tx->type == 2) {
    if (tx->has_gas_price || !tx->has_max_fee_per_gas ||
        !tx->has_max_priority_fee_per_gas ||
        !integer(tx->max_fee_per_gas.bytes, tx->max_fee_per_gas.size, &price) ||
        !integer(tx->max_priority_fee_per_gas.bytes,
                 tx->max_priority_fee_per_gas.size, &tip) ||
        tip > price)
      return false;
  } else if (tx->type != 0 || !tx->has_gas_price || tx->has_max_fee_per_gas ||
             tx->has_max_priority_fee_per_gas ||
             !integer(tx->gas_price.bytes, tx->gas_price.size, &price)) {
    return false;
  }
  if (!price || price > UINT64_C(10000000000000000) / gas) return false;
  v->max_fee = price * gas;
  if (!v->token_in)
    return !tx->has_data_length && !tx->has_data_initial_chunk &&
           gas == 21000 && value == v->amount_in &&
           value <= UINT64_MAX - v->max_fee &&
           !memcmp(tx->to.bytes, v->deposit, 20);

  /* ERC-20 transfer(address,uint256). Require all 32 amount bytes, even
   * though this profile deliberately limits the amount to a uint64. */
  static const uint8_t high[24] = {0};
  const uint8_t* data = tx->data_initial_chunk.bytes;
  if (gas < 45000 || gas > 200000 || value ||
      memcmp(tx->to.bytes, eth_usdt, 20) || !tx->has_data_initial_chunk ||
      !tx->has_data_length || tx->data_length != 68 ||
      !ethereum_isStandardERC20Transfer(tx) ||
      memcmp(data + 16, v->deposit, 20) ||
      memcmp(data + 36, high, sizeof(high)))
    return false;
  uint64_t token_value = 0;
  for (unsigned i = 60; i < 68; i++) token_value = (token_value << 8) | data[i];
  return token_value == v->amount_in;
}

/* v1 prints the exact account path and derives the same account for payment,
 * payout and refund. Reject other paths before asking for a PIN. */
bool near_deposit_supported(const EthereumSignNearDeposit* request) {
  static const uint32_t path[] = {0x8000002cu, 0x8000003cu, 0x80000000u, 0, 0};
  return request && request->version == 1 &&
         request->address_n_count == sizeof(path) / sizeof(path[0]) &&
         !memcmp(request->address_n, path, sizeof(path)) &&
         request->manager_signature.size == 64 &&
         request->quote_projection.size &&
         request->quote_projection.size <=
             sizeof(request->quote_projection.bytes);
}

bool near_deposit_verify(const EthereumSignNearDeposit* request,
                         const uint8_t account[20], NearDepositReview* out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (!account || !near_deposit_supported(request)) return false;
  const bytes proof = {request->quote_projection.bytes,
                       request->quote_projection.size};
  NearDepositReview checked = {0};
  if (!authenticate(proof, request->manager_signature.bytes) ||
      !decode_terms(proof, account, &checked) ||
      !match_payment(&request->payment, &checked))
    return false;
  /* This fingerprint stays local. The ordinary Ethereum signer will hash the
   * canonical RLP of this same pinned nanopb object after the final hold. */
  sha256_Raw((const uint8_t*)&request->payment, sizeof(request->payment),
             checked.payment_hash);
  *out = checked;
  return true;
}

/* uint64 has at most 20 digits. Up to 18 places, one decimal point and a
 * terminator fit with no rounding, including a single wei. */
static void format_units(uint64_t value, unsigned places, char dst[24]) {
  char reversed[24];
  unsigned n = 0;
  do {
    if (places && n == places) reversed[n++] = '.';
    reversed[n++] = (char)('0' + value % 10);
    value /= 10;
  } while (value || n <= places);
  unsigned pos = 0;
  while (n) dst[pos++] = reversed[--n];
  if (places) {
    while (pos && dst[pos - 1] == '0') pos--;
    if (pos && dst[pos - 1] == '.') pos--;
  }
  dst[pos] = 0;
}

static void format_time(const char src[25], char out[25]) {
  memcpy(out, src, 25);
  out[10] = ' ';
  if (!memcmp(out + 19, ".000Z", 5)) {
    out[19] = 'Z';
    out[20] = 0;
  }
}

enum { PAGE_SIZE_1CLICK = 128, REVIEW_MS_1CLICK = 60000 };

/* The same monotonic deadline covers all pages, including the final hold.
 * Unsigned elapsed time stays valid across a 32-bit tick rollover. */
static bool review_active(uint32_t started) {
  return !msg_handler_rejected() &&
         home_clock_ms() - started < REVIEW_MS_1CLICK;
}

static bool show_page(const char* title, const char* body, int n, bool final,
                      uint32_t started) {
  if (n <= 0 || n >= PAGE_SIZE_1CLICK ||
      calc_str_line(get_title_font(), title, TITLE_WIDTH) != 1 ||
      !confirm_body_fits(body, BODY_WIDTH) || !review_active(started))
    return false;
  const bool accepted =
      final ? confirm(ButtonRequestType_ButtonRequest_SignTx, title, "%s", body)
            : review_immediate(ButtonRequestType_ButtonRequest_ConfirmOutput,
                               title, "%s", body);
  return accepted && review_active(started);
}

static bool same_payment(const NearDepositReview* v, const EthereumSignTx* tx) {
  uint8_t digest[32];
  sha256_Raw((const uint8_t*)tx, sizeof(*tx), digest);
  return !memcmp(digest, v->payment_hash, sizeof(digest));
}

bool near_deposit_confirm(const NearDepositReview* v,
                          const EthereumSignTx* tx) {
  if (!v || !tx || !same_payment(v, tx)) return false;
  const uint32_t started = home_clock_ms();
  const char* in = v->token_in ? " USDT" : " ETH";
  const char* out = v->token_in ? " ETH" : " USDT";
  const unsigned in_places = v->token_in ? 6 : 18;
  const unsigned out_places = v->token_in ? 18 : 6;
  char pay[24], number[24], fee[24], time[25], title[40],
      body[PAGE_SIZE_1CLICK];
  format_units(v->amount_in, in_places, pay);
  format_units(v->minimum, out_places, number);
  int n = snprintf(body, sizeof(body),
                   "Pay %s%s\nMin %s%s\nPayout + refund 44'/60'/0'/0/0", pay,
                   in, number, out);
  if (!show_page("NEAR 1CLICK / ETHEREUM", body, n, false, started))
    return false;

  /* The provider's withdrawal fee is already reflected in the output.
   * The refund fee applies only on a refund. Never infer zero from absence. */
  format_units(v->withdraw_fee, out_places, number);
  format_units(v->refund_fee, in_places, fee);
  format_time(v->issued, time);
  n = snprintf(body, sizeof(body), "Withdraw %s%s\nRefund %s%s\nQuoted %s",
               v->has_withdraw_fee ? number : "not quoted",
               v->has_withdraw_fee ? out : "",
               v->has_refund_fee ? fee : "not quoted",
               v->has_refund_fee ? in : "", time);
  if (!show_page("1CLICK QUOTE FEES", body, n, false, started)) return false;

  char deposit[44] = "0x";
  ethereum_address_checksum(v->deposit, deposit + 2, false, 1);
  memmove(deposit + 23, deposit + 22, 21);
  deposit[22] = '\n';
  format_units(v->nonce, 0, number);
  format_time(v->deadline, time);
  n = snprintf(title, sizeof(title), "DEPOSIT NONCE %s", number);
  if (n <= 0 || (size_t)n >= sizeof(title)) return false;
  n = snprintf(body, sizeof(body), "%s\nDeadline %s", deposit, time);
  if (!show_page(title, body, n, false, started)) return false;

  /* There is no trusted UTC clock on this device. Display both signed limits.
   * Bound the review separately with the monotonic clock. */
  format_time(v->inactive, time);
  format_units(v->max_fee, 18, fee);
  n = snprintf(body, sizeof(body), "Pay %s%s\nMax gas %s ETH\nInactive %s", pay,
               in, fee, time);
  return show_page("HOLD TO SIGN 1CLICK", body, n, true, started) &&
         same_payment(v, tx);
}
