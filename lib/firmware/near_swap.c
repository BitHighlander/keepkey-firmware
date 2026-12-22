/* NEAR Intents 1Click. Only authenticated fields may reach the review. */
#include "messages.pb.h"
#include "keepkey/firmware/near_swap.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/ton.h"
#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/layout.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/ed25519-donna/ed25519.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/sha2.h"

#include <stdio.h>
#include <string.h>

/* one-click-sdk-typescript 0.1.26, src/quote-signature.ts at 414467b879.
 * A key rotation requires a firmware change. No fixture/staging key. */
static const uint8_t manager[32] = {
    0x0c, 0xb7, 0xe9, 0x49, 0xe3, 0x87, 0x1e, 0xcf, 0x28, 0x4a, 0x50,
    0xb8, 0xe7, 0x74, 0xab, 0x29, 0xb3, 0xf7, 0xb2, 0x36, 0x3e, 0x39,
    0x8c, 0xef, 0x1d, 0xf2, 0xe9, 0x44, 0x57, 0xb7, 0xe9, 0x43};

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

bool near_swap_evm_address(const char* text, uint8_t out[20]) {
  if (!text || !out) return false;
  bytes s = {(const uint8_t*)text, strlen(text)};
  return addr(&s, out) && !s.n;
}

#define EVM(prefix, id, name, symbol) \
  {prefix, "eip155:" #id, name, symbol, 18, NEAR_EVM}
static const NearChain chains[] = {
    EVM("eth", 1, "Ethereum", "ETH"),
    EVM("base", 8453, "Base", "ETH"),
    EVM("arb", 42161, "Arbitrum", "ETH"),
    EVM("op", 10, "Optimism", "ETH"),
    EVM("gnosis", 100, "Gnosis", "xDAI"),
    EVM("bnb", 56, "BNB Chain", "BNB"),
    EVM("bsc", 56, "BNB Chain", "BNB"),
    EVM("pol", 137, "Polygon", "POL"),
    EVM("avax", 43114, "Avalanche", "AVAX"),
    EVM("abs", 2741, "Abstract", "ETH"),
    EVM("bera", 80094, "Berachain", "BERA"),
    EVM("monad", 143, "Monad", "MON"),
    EVM("xlayer", 196, "X Layer", "OKB"),
    EVM("plasma", 9745, "Plasma", "XPL"),
    EVM("adi", 36900, "ADI", "ADI"),
    EVM("scroll", 534352, "Scroll", "ETH"),
    {"btc", "bip122:000000000019d6689c085ae165831e93", "Bitcoin", "BTC", 8,
     NEAR_UTXO},
    {"bch", "bip122:000000000000000000651ef99cb9fcbe", "BitcoinCash", "BCH", 8,
     NEAR_UTXO},
    {"ltc", "bip122:12a765e31ffd4059bada1e25190f6e98", "Litecoin", "LTC", 8,
     NEAR_UTXO},
    {"doge", "bip122:00000000001a91e3dace36e2be3bf030", "Dogecoin", "DOGE", 8,
     NEAR_UTXO},
    {"dash", "bip122:000007d91d1254d60e2dd1ae58038307", "Dash", "DASH", 8,
     NEAR_UTXO},
    {"zec", "bip122:00040fe8ec8471911baa1db1266ea15d", "Zcash", "ZEC", 8,
     NEAR_UTXO},
    {"sol", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "Solana", "SOL", 9,
     NEAR_SOL},
    {"xrp", "ripple:4109c6f2045fc7eff4cde8f9905d19c2", "Ripple", "XRP", 6,
     NEAR_XRP},
    {"tron", "tron:0x2b6653dc", "TRON", "TRX", 6, NEAR_TRX},
    {"ton", "ton:-239", "TON", "GRAM", 9, NEAR_TON},
};
#undef EVM

/* Solana mints EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v and
 * Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB, TRON contract
 * TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t. A payment names its token this way. */
static const uint8_t usdc_sol[32] = {
    0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a, 0x3d, 0x65, 0xf3,
    0x6a, 0xab, 0xc9, 0x74, 0x31, 0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6,
    0xe0, 0xe4, 0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61};
static const uint8_t usdt_sol[32] = {
    0xce, 0x01, 0x0e, 0x60, 0xaf, 0xed, 0xb2, 0x27, 0x17, 0xbd, 0x63,
    0x19, 0x2f, 0x54, 0x14, 0x5a, 0x3f, 0x96, 0x5a, 0x33, 0xbb, 0x82,
    0xd2, 0xc7, 0x02, 0x9e, 0xb2, 0xce, 0x1e, 0x20, 0x82, 0x64};
static const uint8_t usdt_trx[21] = {0x41, 0xa6, 0x14, 0xf8, 0x03, 0xb6, 0xfd,
                                     0x78, 0x09, 0x86, 0xa4, 0x2c, 0x78, 0xec,
                                     0x9c, 0x7f, 0x77, 0xe6, 0xde, 0xd1, 0x3c};

static const struct {
  const char* id;
  const char* symbol;
  const uint8_t* key;
  uint8_t len;
} tokens_other[] = {
    {"nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near", "USDC",
     usdc_sol, 32},
    {"nep141:sol-c800a4bd850783ccb82c2b2c7e84175443606352.omft.near", "USDT",
     usdt_sol, 32},
    {"nep141:tron-d28a265909efecdcee7c5028585214ea0b96f015.omft.near", "USDT",
     usdt_trx, 21},
    {"nep245:v2_1.omni.hot.tg:1117_"
     "3tsdfyziyc7EJbP2aULWSKU4toBaAcN4FdTgfm5W1mC4ouR",
     "USDT", NULL, 0},
};

static bool number(bytes* s, bytes* out, bool fraction) {
  size_t i = 0, digits = 0;
  bool dot = false;
  if (s->n > 1 && *s->p == '0' && digit(s->p[1])) return false;
  while (i < s->n) {
    if (digit(s->p[i]))
      digits++;
    else if (fraction && i && !dot && s->p[i] == '.')
      dot = true;
    else
      break;
    i++;
  }
  if (!i || digits > 78 || s->p[i - 1] == '.') return false;
  if (out) *out = (bytes){s->p, i};
  s->p += i;
  s->n -= i;
  return true;
}

static bool bounded(bytes* s, uint32_t limit) {
  bytes n;
  if (!number(s, &n, false) || n.n > 10) return false;
  uint64_t value = 0;
  for (size_t i = 0; i < n.n; i++) value = value * 10 + n.p[i] - '0';
  return value <= limit;
}

static bool field(bytes* s, char* out, size_t size) {
  size_t i = 0;
  while (i < s->n && s->p[i] != '"') {
    uint8_t c = s->p[i];
    if (++i >= size ||
        !(digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          c == '.' || c == '_' || c == ':' || c == '-'))
      return false;
  }
  if (!i || i == s->n) return false;
  if (out) {
    memcpy(out, s->p, i);
    out[i] = 0;
  }
  s->p += i;
  s->n -= i;
  return true;
}

static int compare(bytes a, bytes b) {
  if (a.n != b.n) return (int)a.n - (int)b.n;
  return memcmp(a.p, b.p, a.n);
}

/* Align the first significant digits. Their distance from the decimal
 * point fixes the only possible exponent. Zero has no unique exponent. */
static int scale(bytes raw, bytes formatted) {
  if (!raw.n || raw.p[0] == '0') return -1;
  int places = 0;
  const uint8_t* dot = memchr(formatted.p, '.', formatted.n);
  if (dot) places = formatted.n - 1 - (dot - formatted.p);
  size_t n = 0;
  for (size_t i = 0; i < formatted.n; i++) {
    uint8_t c = formatted.p[i];
    if (c == '.' || (!n && c == '0')) continue;
    if (c != (n < raw.n ? raw.p[n] : '0')) return -1;
    n++;
  }
  if (!n) return -1;
  places += (int)raw.n - (int)n;
  while (n < raw.n)
    if (raw.p[n++] != '0') return -1;
  return places >= 0 && places <= 36 ? places : -1;
}

static bool format_units(bytes value, int places, const char* symbol,
                         char out[209]) {
  int whole = (int)value.n - places;
  size_t pos = 0;
  if (whole <= 0) out[pos++] = '0';
  for (int i = whole < 0 ? whole : 0; i < (int)value.n; i++) {
    if (places && i == whole) out[pos++] = '.';
    out[pos++] = i < 0 ? '0' : value.p[i];
  }
  if (places) {
    while (pos && out[pos - 1] == '0') pos--;
    if (pos && out[pos - 1] == '.') pos--;
  }
  out[pos++] = ' ';
  return strlcpy(out + pos, symbol, 209 - pos) < 209 - pos;
}

/* A source keeps its amount, as an integer, only with a known asset. */
static bool asset(const char* id, int places, bytes value, NearDeposit* source,
                  const NearChain** chain, char out[209]) {
  if (places < 0 || *value.p == '0') return false;
  const char* symbol = id;
  const uint8_t* key = NULL;
  size_t len = 0;
  uint8_t contract[32];
  *chain = NULL;
  for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
    const NearChain* c = &chains[i];
    bytes s = {(const uint8_t*)id, strlen(id)};
    bool native = false, evm = false;
    if (take(&s, "nep141:")) {
      if (!take(&s, c->prefix)) continue;
      native = !take(&s, "-");
      if (!native) {
        const uint8_t* end = memchr(s.p, '.', s.n);
        if (!end || end == s.p) continue;
        size_t n = end - s.p;
        bytes token = {s.p, n};
        evm = c->kind == NEAR_EVM && addr(&token, contract) && !token.n;
        if (c->kind == NEAR_EVM && !evm) continue;
        s.p += n;
        s.n -= n;
      }
      if (!(take(&s, ".omft.near") || take(&s, ".omdep.near")) || s.n) continue;
    } else if (take(&s, "1cs_v1:")) {
      if (!take(&s, c->prefix) || !take(&s, ":")) continue;
      native = take(&s, "native:coin");
      if (!native) {
        if (c->kind == NEAR_EVM && (take(&s, "erc20:") || take(&s, "bep20:"))) {
          if (!addr(&s, contract)) return false;
          evm = true;
        } else if (c->kind == NEAR_SOL && take(&s, "spl:")) {
          len = sizeof(contract);
          if (!b58tobin(contract, &len, (const char*)s.p) ||
              len != sizeof(contract))
            return false;
          key = contract;
          s.n = 0;
        } else
          continue;
      }
      if (s.n) return false;
    } else if ((c->kind == NEAR_EVM || c->kind == NEAR_TON) &&
               take(&s, "nep245:v2_1.omni.hot.tg:") &&
               take(&s, c->kind == NEAR_TON ? "1117" : c->network + 7) &&
               take(&s, "_")) {
      const char* text = (const char*)s.p;
      /* TON uses an empty suffix. EVM native ids encode 20 zero bytes. */
      native = strspn(text, "1") == s.n;
      if (native) {
        if (s.n != (c->kind == NEAR_TON ? 0u : 20u)) return false;
      } else {
        size_t n = 20;
        if (strspn(
                text,
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz") !=
            s.n)
          continue;
        if (c->kind == NEAR_EVM) {
          if (!b58tobin(contract, &n, text) || n != 20) continue;
          evm = true;
        }
      }
    } else
      continue;
    *chain = c;
    if (native) {
      if (places != c->decimals) return false;
      symbol = c->symbol;
      key = contract;
      len = 0;
    } else if (evm) {
      key = contract;
      len = 20;
      uint32_t network = 0;
      for (const char* p = c->network + 7; *p; p++)
        network = network * 10 + *p - '0';
      const TokenType* token = tokenByChainAddress(network, contract);
      if (token != UnknownToken && token != EthTestToken) {
        if (places != token->decimals) return false;
        symbol = token->ticker + 1;
      }
    } else {
      for (size_t j = 0; j < sizeof(tokens_other) / sizeof(tokens_other[0]);
           j++)
        if (!strcmp(id, tokens_other[j].id)) {
          if (places != 6) return false;
          symbol = tokens_other[j].symbol;
          key = tokens_other[j].key;
          len = tokens_other[j].len;
        }
    }
    break;
  }
  if (source && !key) source->token_len = 1; /* a token, not the coin */
  if (source && key) {
    memcpy(source->token, key, len);
    source->token_len = len;
    for (size_t i = 0; i < value.n; i++) {
      unsigned carry = value.p[i] - '0';
      for (size_t j = 32; j--;) {
        carry += source->amount[j] * 10u;
        source->amount[j] = (uint8_t)carry;
        carry >>= 8;
      }
      if (carry) return false;
    }
  }
  return (!source || *chain) && format_units(value, places, symbol, out);
}

static bool fee(bytes* s, const char* key) {
  return !take(s, key) || (number(s, NULL, false) && take(s, "\""));
}

static bool decode_terms(bytes s, NearOrder* v) {
  bytes requested, in, fin, out, fout, min_in, minimum;
  char deadline[25], inactive[25], issued[25], origin[129], destination[129];
  if (!take(&s, "{\"amount\":\"") || !number(&s, &requested, false) ||
      !take(&s, "\",\"amountIn\":\"") || !number(&s, &in, false) ||
      !take(&s, "\",\"amountInFormatted\":\"") || !number(&s, &fin, true) ||
      !take(&s, "\",\"amountInUsd\":\"") || !number(&s, NULL, true) ||
      !take(&s, "\",\"amountOut\":\"") || !number(&s, &out, false) ||
      !take(&s, "\",\"amountOutFormatted\":\"") || !number(&s, &fout, true) ||
      !take(&s, "\",\"amountOutUsd\":\"") || !number(&s, NULL, true) ||
      !take(&s, "\",\"deadline\":\"") || !utc(&s, deadline) ||
      !take(&s, "\",\"depositAddress\":\"") ||
      !field(&s, v->deposit.address, sizeof(v->deposit.address)) ||
      !take(&s,
            "\",\"depositType\":\"ORIGIN_CHAIN\",\"destinationAsset\":\"") ||
      !field(&s, destination, sizeof(destination)) ||
      !take(&s, "\",\"dry\":false,\"minAmountIn\":\"") ||
      !number(&s, &min_in, false) || !take(&s, "\",\"minAmountOut\":\"") ||
      !number(&s, &minimum, false) || !take(&s, "\",\"originAsset\":\"") ||
      !field(&s, origin, sizeof(origin)) || !take(&s, "\"") ||
      (take(&s, ",\"quoteWaitingTimeMs\":") && !bounded(&s, UINT32_MAX)) ||
      !take(&s, ",\"recipient\":\"") ||
      !field(&s, v->recipient, sizeof(v->recipient)) ||
      !take(&s, "\",\"recipientType\":\"DESTINATION_CHAIN\"") ||
      (take(&s, ",\"referral\":\"") &&
       (!field(&s, NULL, 129) || !take(&s, "\""))) ||
      !fee(&s, ",\"refundFee\":\"") || !take(&s, ",\"refundTo\":\"") ||
      !field(&s, v->refund, sizeof(v->refund)) ||
      !take(&s, "\",\"refundType\":\"ORIGIN_CHAIN\",\"slippageTolerance\":") ||
      !bounded(&s, 10000) ||
      !take(&s, ",\"swapType\":\"EXACT_INPUT\",\"timeEstimate\":") ||
      !bounded(&s, 86400) || !take(&s, ",\"timeWhenInactive\":\"") ||
      !utc(&s, inactive) || !take(&s, "\",\"timestamp\":\"") ||
      !utc(&s, issued) || !take(&s, "\"") || !fee(&s, ",\"withdrawFee\":\"") ||
      !take(&s, "}") || s.n)
    return false;
  if (compare(requested, in) || compare(in, min_in) ||
      compare(minimum, out) > 0 || strcmp(issued, inactive) >= 0 ||
      strcmp(inactive, deadline) > 0 ||
      !asset(origin, scale(in, fin), in, &v->deposit, &v->deposit.source,
             v->deposit.send) ||
      !asset(destination, scale(out, fout), minimum, NULL, &v->destination,
             v->minimum))
    return false;
  uint8_t address[20];
  char ton[70];
  if (v->destination && v->destination->kind == NEAR_TON &&
      !ton_contact_address(v->recipient, ton))
    return false;
  switch (v->deposit.source->kind) {
    case NEAR_EVM:
      return near_swap_evm_address(v->deposit.address, address);
    case NEAR_TON:
      return ton_contact_address(v->deposit.address, ton) &&
             ton_contact_address(v->refund, ton);
    default:
      return true;
  }
}

bool near_swap_verify(const NearSwapOrder* msg, NearOrder* v) {
  if (!msg || !v) return false;
  /* The decoder accumulates the amount and copies only the token's length. */
  memzero(v, sizeof(*v));
  bytes proof = {msg->quote_projection.bytes, msg->quote_projection.size};
  return msg->version == 1 && msg->manager_signature.size == 64 && proof.n &&
         proof.n <= sizeof(msg->quote_projection.bytes) &&
         authenticate(proof, msg->manager_signature.bytes) &&
         decode_terms(proof, v);
}

/* Keep an address together when it fits on its own page. Otherwise the
 * standard renderer paginates it, including long unified addresses. A USB
 * reset clears the stored deposit while a page waits, so look again before
 * drawing its address. */
static bool review_address(const char* title, char body[BODY_CHAR_MAX],
                           const char* address) {
  const ButtonRequestType type = ButtonRequestType_ButtonRequest_ConfirmOutput;
  const size_t n = strlen(body);
  int more = snprintf(body + n, BODY_CHAR_MAX - n, "\n%s", address);
  if (more <= 0) return false;
  const bool complete = (size_t)more < BODY_CHAR_MAX - n;
  if (complete && confirm_body_fits(body, BODY_WIDTH))
    return confirm(type, title, "%s", body);
  body[n + 1] = 0;
  if (confirm_body_fits(body, BODY_WIDTH) &&
      confirm_body_fits(address, BODY_WIDTH)) {
    char page[32];
    snprintf(page, sizeof(page), "%s 1/2", title);
    if (!review_immediate(type, page, "%s", body) || !*address) return false;
    snprintf(page, sizeof(page), "%s 2/2", title);
    return confirm(type, page, "%s", address);
  }
  if (complete && !confirm_body_fits(address, BODY_WIDTH)) {
    body[n + 1] = address[0];
    return confirm(type, title, "%s", body);
  }
  body[n] = 0;
  return confirm(type, title, "%s", body) && *address &&
         confirm(type, title, "%s", address);
}

bool near_swap_review(const NearOrder* v, const char* payout,
                      const char* refund) {
  if (!v || !near_swap_confirm(&v->deposit)) return false;
  const char* title = payout ? "NEAR SWAP PAYOUT" : "PAYOUT NOT THIS KEEPKEY";
  char body[BODY_CHAR_MAX];
  /* Addresses and symbols repeat across EVM networks. Name every network but
   * Ethereum, as the Ethereum signer does. */
  const NearChain* chain = v->destination;
  const bool named = chain && chain->kind == NEAR_EVM && chain != chains;
  int n = snprintf(body, sizeof(body), "Receive min %s%s%s%s%s", v->minimum,
                   named ? " on " : "", named ? chain->coin : "",
                   payout ? "\n~ " : "", payout ? payout : "");
  if (n < 0 || (size_t)n >= sizeof(body)) return false;
  if (refund) {
    int more = snprintf(body + n, sizeof(body) - n, "\n%s\nRefund ~ %s",
                        v->recipient, refund);
    if (more > 0 && (size_t)more < sizeof(body) - n &&
        confirm_body_fits(body, BODY_WIDTH))
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput, title, "%s",
                     body);
    body[n] = 0;
  }
  if (!review_address(title, body, v->recipient)) return false;
  return refund ? confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "NEAR SWAP REFUND", "Refund ~ %s", refund)
                : confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                          "REFUND NOT THIS KEEPKEY", "%s", v->refund);
}

bool near_swap_confirm(const NearDeposit* deposit) {
  if (!deposit || !deposit->source) return false;
  const NearChain* chain = deposit->source;
  const bool named = chain->kind == NEAR_EVM && chain != chains;
  char body[BODY_CHAR_MAX];
  int n =
      snprintf(body, sizeof(body), "~ Verified deposit\nSend %s%s%s",
               deposit->send, named ? " on " : "", named ? chain->coin : "");
  return n > 0 && (size_t)n < sizeof(body) &&
         review_address("NEAR 1CLICK", body, deposit->address);
}
