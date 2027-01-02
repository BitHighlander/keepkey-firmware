/*
 * This file is part of the KeepKey project.
 *
 * Uniswap Universal Router execute() decoder, fed the calldata as it arrives.
 * Offsets are followed as Solidity's abi.decode (and the router's
 * CalldataDecoder) follows them, so the device reads the same values the
 * contract executes; they must point forward (uniswap_ur.h). Anything outside
 * the supported command set, a set allow-revert flag, or a value wider than
 * its declared type rejects the whole call.
 */

#include "keepkey/firmware/uniswap_ur.h"

#include <string.h>

/* Commands.sol */
#define CMD_V3_SWAP_EXACT_IN 0x00
#define CMD_V3_SWAP_EXACT_OUT 0x01
#define CMD_PERMIT2_TRANSFER_FROM 0x02
#define CMD_SWEEP 0x04
#define CMD_TRANSFER 0x05
#define CMD_PAY_PORTION 0x06
#define CMD_V2_SWAP_EXACT_IN 0x08
#define CMD_V2_SWAP_EXACT_OUT 0x09
#define CMD_PERMIT2_PERMIT 0x0a
#define CMD_WRAP_ETH 0x0b
#define CMD_UNWRAP_WETH 0x0c
#define CMD_V4_SWAP 0x10
/* Bit 7 is FLAG_ALLOW_REVERT; bit 6 is unused. Either set: not decoded. */
#define CMD_FLAGS 0xc0

#define V3_HOP 23 /* fee(3) + token(20) */

/* v4-periphery Actions.sol (unchanged across UR 2.0, 2.1.1 and 2.1.2) */
#define ACT_SWAP_EXACT_IN_SINGLE 0x06
#define ACT_SWAP_EXACT_IN 0x07
#define ACT_SWAP_EXACT_OUT_SINGLE 0x08
#define ACT_SWAP_EXACT_OUT 0x09
#define ACT_SETTLE 0x0b
#define ACT_SETTLE_ALL 0x0c
#define ACT_TAKE 0x0e
#define ACT_TAKE_ALL 0x0f
#define ACT_TAKE_PORTION 0x10

enum {
  S_SELECTOR,
  S_HEAD, /* execute()'s head words */
  S_CMDS_LEN,
  S_CMDS, /* the command bytes, one at a time */
  S_INPUTS_LEN,
  S_INPUT_HEAD, /* bytes[] element offsets */
  S_ELEM_LEN,
  S_FIELD,   /* an input's head words */
  S_DYN_LEN, /* an input's dynamic tail: its length word */
  S_V3_PATH, /* path bytes, one at a time */
  S_V2_PATH, /* path addresses */
  /* V4_SWAP: (bytes actions, bytes[] params) inside the input. */
  S4_HEAD,
  S4_ACTS_LEN,
  S4_ACTS, /* action bytes, one at a time */
  S4_PARAMS_LEN,
  S4_PARAM_HEAD,
  S4_PARAM_LEN,
  S4_ARGS,     /* SETTLE / TAKE / TAKE_PORTION: three words */
  S4_SW_OFF,   /* swap params: the struct's offset */
  S4_SW_HEAD,  /* Exact{In,Out}putParams head words */
  S4_PATH_LEN, /* PathKey[] */
  S4_PATH_HEAD,
  S4_PK,          /* PathKey head words */
  S4_PK_HOOKDATA, /* its hookData length: must be 0 */
  S_DONE,
};

/* An input head word: what it holds (high nibble) and where it goes. */
enum {
  F_ADDR = 0x10,
  F_U256 = 0x20,
  F_U160 = 0x30,
  F_U48 = 0x40,
  F_BOOL = 0x50,
  F_OFF = 0x60
};
enum {
  D_NONE,
  D_TOKEN_IN,
  D_TOKEN_OUT,
  D_RECIPIENT,
  D_AMOUNT,
  D_LIMIT,
  D_EXPIRATION,
  D_SIGNATURE_DEADLINE,
  D_PAYER,
  D_ISUNI
};

/* (recipient, amount, limit, path, payerIsUser): a V3 path is bytes, a V2
 * path address[]. Later routers append a further dynamic argument, which is
 * not read, as abi.decode does not read it for the older shape. */
static const uint8_t SWAP_FIELDS[] = {F_ADDR | D_RECIPIENT, F_U256 | D_AMOUNT,
                                      F_U256 | D_LIMIT, F_OFF,
                                      F_BOOL | D_PAYER};
/* PermitSingle{details{token, amount, expiration, nonce}, spender,
 * sigDeadline} then bytes signature. */
static const uint8_t PERMIT_FIELDS[] = {F_ADDR | D_TOKEN_IN,
                                        F_U160 | D_AMOUNT,
                                        F_U48 | D_EXPIRATION,
                                        F_U48,
                                        F_ADDR | D_TOKEN_OUT,
                                        F_U256 | D_SIGNATURE_DEADLINE,
                                        F_OFF};
/* Velodrome / Aerodrome Universal Router: the same swaps with one more word,
 * isUni (which factory the path is read for). The path is bytes in all four. */
static const uint8_t VELO_SWAP_FIELDS[] = {
    F_ADDR | D_RECIPIENT, F_U256 | D_AMOUNT, F_U256 | D_LIMIT, F_OFF,
    F_BOOL | D_PAYER,     F_BOOL | D_ISUNI};
/* PERMIT2_TRANSFER_FROM(token, recipient, uint160 amount) */
static const uint8_t XFER_FIELDS[] = {F_ADDR | D_TOKEN_IN, F_ADDR | D_RECIPIENT,
                                      F_U160 | D_AMOUNT};
static const uint8_t WRAP_FIELDS[] = {F_ADDR | D_RECIPIENT, F_U256 | D_AMOUNT};
static const uint8_t SWEEP_FIELDS[] = {F_ADDR | D_TOKEN_IN,
                                       F_ADDR | D_RECIPIENT, F_U256 | D_AMOUNT};
/* SWEEP(token, recipient, uint160 amountMin): the routers read the minimum
 * as uint160, so a wider word would show a floor they never enforce. */
static const uint8_t SWEEP_MIN_FIELDS[] = {
    F_ADDR | D_TOKEN_IN, F_ADDR | D_RECIPIENT, F_U160 | D_AMOUNT};

typedef struct {
  uint8_t cmd;
  uint8_t kind;
  uint8_t nfields;
  const uint8_t* fields;
} Command;

static const Command VELO_COMMANDS[] = {
    {CMD_V3_SWAP_EXACT_IN, UR_V3_SWAP_EXACT_IN, 6, VELO_SWAP_FIELDS},
    {CMD_V3_SWAP_EXACT_OUT, UR_V3_SWAP_EXACT_OUT, 6, VELO_SWAP_FIELDS},
    {CMD_V2_SWAP_EXACT_IN, UR_V2_SWAP_EXACT_IN, 6, VELO_SWAP_FIELDS},
    {CMD_V2_SWAP_EXACT_OUT, UR_V2_SWAP_EXACT_OUT, 6, VELO_SWAP_FIELDS},
};

static const Command COMMANDS[] = {
    {CMD_V3_SWAP_EXACT_IN, UR_V3_SWAP_EXACT_IN, 5, SWAP_FIELDS},
    {CMD_V3_SWAP_EXACT_OUT, UR_V3_SWAP_EXACT_OUT, 5, SWAP_FIELDS},
    {CMD_V2_SWAP_EXACT_IN, UR_V2_SWAP_EXACT_IN, 5, SWAP_FIELDS},
    {CMD_V2_SWAP_EXACT_OUT, UR_V2_SWAP_EXACT_OUT, 5, SWAP_FIELDS},
    {CMD_PERMIT2_TRANSFER_FROM, UR_PERMIT2_TRANSFER_FROM, 3, XFER_FIELDS},
    {CMD_PERMIT2_PERMIT, UR_PERMIT2_PERMIT, 7, PERMIT_FIELDS},
    {CMD_WRAP_ETH, UR_WRAP_ETH, 2, WRAP_FIELDS},
    {CMD_UNWRAP_WETH, UR_UNWRAP_WETH, 2, WRAP_FIELDS},
    {CMD_SWEEP, UR_SWEEP, 3, SWEEP_MIN_FIELDS},
    {CMD_PAY_PORTION, UR_PAY_PORTION, 3, SWEEP_FIELDS},
    {CMD_TRANSFER, UR_TRANSFER, 3, SWEEP_FIELDS},
    /* Parsed by the S4_ states; the kind is set from its actions. */
    {CMD_V4_SWAP, UR_V4_SWAP_EXACT_IN, 0, NULL},
};

/* Universal Routers whose V4_SWAP is decoded. Each was checked against
 * Uniswap's source at the tag deployed there (universal-router
 * deploy-addresses, and the lib/v4-periphery that tag pins) and against real
 * calls to it; each address is the same router version on every chain
 * Uniswap lists it on. The V4 actions, SETTLE/TAKE semantics and the V4_SWAP
 * dispatch are the same in all three versions. Only these differ: */
#define V4_DECODED 0x01 /* UR 2.0 (v4-periphery 444c526) */
/* UR 2.1.x (v4-periphery 3231810, 545a5d2): Exact{In,Out}putParams carry a
 * uint256[] minHopPriceX36 after the path. UR 2.0's do not, so the same
 * bytes would read as other amounts there. */
#define V4_MIN_HOP 0x02
/* UR 2.1.2 (v4-periphery 545a5d2): an exact output reverts unless every hop
 * delivers its full amount (V4ExactOutputUnfilled). Earlier routers take
 * what the pool delivered: "you receive exactly" would not hold. */
#define V4_EXACT_OUT 0x04
/* The Velodrome / Aerodrome Universal Router (a fork of UR 2.x that adds an
 * isUni word to every V2/V3 swap and reads their paths as bytes). Its
 * V4_SWAP layout is not known here, so V4_DECODED is not set. */
#define UR_VELO 0x08

/* Only chain/address pairs checked against deployed code can supply a
 * spender name. Bits correspond to the chains in ur_spender_name(). */
enum {
  UR_ETH = 1,
  UR_BASE = 2,
  UR_ARB = 4,
  UR_POLY = 8,
  UR_BSC = 16,
  UR_AVAX = 32,
  UR_SONEIUM = 64,
  UR_OP = 128
};
typedef struct {
  uint8_t addr[20];
  uint8_t flags;
  uint8_t networks;
} UrRouter;
static const UrRouter V4_ROUTERS[] = {
    /* UR 2.0: Ethereum, Base, Arbitrum */
    {{0x66, 0xa9, 0x89, 0x3c, 0xc0, 0x7d, 0x91, 0xd9, 0x56, 0x44,
      0xae, 0xdd, 0x05, 0xd0, 0x3f, 0x95, 0xe1, 0xdb, 0xa8, 0xaf},
     V4_DECODED,
     UR_ETH},
    {{0x6f, 0xf5, 0x69, 0x3b, 0x99, 0x21, 0x2d, 0xa7, 0x6a, 0xd3,
      0x16, 0x17, 0x8a, 0x18, 0x4a, 0xb5, 0x6d, 0x29, 0x9b, 0x43},
     V4_DECODED,
     UR_BASE},
    {{0xa5, 0x1a, 0xfa, 0xfe, 0x02, 0x63, 0xb4, 0x0e, 0xda, 0xef,
      0x0d, 0xf8, 0x78, 0x1e, 0xa9, 0xaa, 0x03, 0xe3, 0x81, 0xa3},
     V4_DECODED,
     UR_ARB},
    /* UR 2.1.1: Ethereum */
    {{0x4c, 0x82, 0xd1, 0xfb, 0xfe, 0x28, 0xc9, 0x77, 0xcb, 0xb5,
      0x8d, 0x8c, 0x7f, 0xf8, 0xfc, 0xf9, 0xf7, 0x0a, 0x2c, 0xca},
     V4_DECODED | V4_MIN_HOP,
     UR_ETH},
    /* UR 2.1.2: Ethereum, Base, Arbitrum */
    {{0x23, 0x61, 0x7e, 0x59, 0xa5, 0x92, 0x5b, 0x2a, 0x4b, 0xf7,
      0x5d, 0x73, 0xff, 0x67, 0x11, 0xcd, 0x0b, 0x29, 0xde, 0x85},
     V4_DECODED | V4_MIN_HOP | V4_EXACT_OUT,
     UR_ETH},
    {{0xd6, 0x14, 0x5b, 0x2d, 0x3f, 0x37, 0x99, 0x19, 0xe8, 0xcd,
      0xed, 0xa7, 0xb9, 0x7e, 0x37, 0xc4, 0xb2, 0xca, 0x9c, 0x40},
     V4_DECODED | V4_MIN_HOP | V4_EXACT_OUT,
     UR_BASE},
    {{0x2d, 0x01, 0x41, 0x17, 0x73, 0xc8, 0xc2, 0x48, 0x05, 0x30,
      0x6e, 0x89, 0xa4, 0x1f, 0x78, 0x55, 0xc3, 0xc4, 0xfe, 0x65},
     V4_DECODED | V4_MIN_HOP | V4_EXACT_OUT,
     UR_ARB},
    /* 2.0 Polygon, BNB Chain: v4-periphery sources identical to the Base
       deployment of the same version (sourcify, every file under
       v4-periphery/src) */
    {{0x10, 0x95, 0x69, 0x2a, 0x62, 0x37, 0xd8, 0x3c, 0x6a, 0x72,
      0xf3, 0xf5, 0xef, 0xed, 0xb9, 0xa6, 0x70, 0xc4, 0x92, 0x23},
     V4_DECODED,
     UR_POLY},
    {{0x19, 0x06, 0xc1, 0xd6, 0x72, 0xb8, 0x8c, 0xd1, 0xb9, 0xac,
      0x75, 0x93, 0x30, 0x1c, 0xa9, 0x90, 0xf9, 0x4e, 0xae, 0x07},
     V4_DECODED,
     UR_BSC},
    /* 2.1.1 Polygon, BNB Chain, Avalanche: v4-periphery sources identical to
       the Base deployment of the same version (sourcify, every file under
       v4-periphery/src) */
    {{0x8b, 0x84, 0x4f, 0x88, 0x56, 0x72, 0xf3, 0x33, 0xbc, 0x00,
      0x42, 0xcb, 0x66, 0x92, 0x55, 0xf9, 0x3a, 0x4c, 0x1e, 0x6b},
     V4_DECODED | V4_MIN_HOP,
     UR_POLY | UR_BSC | UR_AVAX | UR_ARB | UR_SONEIUM | UR_OP},
    /* 2.1.2 Polygon, BNB Chain: v4-periphery sources identical to the Base
       deployment of the same version (sourcify, every file under
       v4-periphery/src) */
    {{0xdc, 0x26, 0x47, 0x14, 0xf6, 0x8d, 0x84, 0xcf, 0x29, 0xbc,
      0x60, 0x55, 0x89, 0x40, 0x5e, 0x78, 0xbd, 0xbe, 0x7c, 0x9f},
     V4_DECODED | V4_MIN_HOP | V4_EXACT_OUT,
     UR_POLY | UR_BSC},
    /* 2.1.2 Avalanche and Soneium: v4-periphery sources identical
       to the Base deployment of the same version (sourcify, every file under
       v4-periphery/src) */
    {{0x66, 0x1e, 0x93, 0xcc, 0xa4, 0x2a, 0xfa, 0xcb, 0x17, 0x21,
      0x21, 0xef, 0x89, 0x28, 0x30, 0xca, 0x3b, 0x70, 0xf0, 0x8d},
     V4_DECODED | V4_MIN_HOP | V4_EXACT_OUT,
     UR_AVAX | UR_SONEIUM},
    /* Aerodrome / Velodrome Universal Router (Base 8453; source verified at
     * sourcify.dev, UniversalRouter.sol Dispatcher, solc 0.8.29). */
    {{0xca, 0xf2, 0x2c, 0xe3, 0x12, 0x98, 0xcf, 0x2b, 0xf1, 0xd1,
      0x52, 0x86, 0x2f, 0x80, 0x21, 0x64, 0x78, 0xad, 0x7c, 0x67},
     UR_VELO,
     UR_BASE},
};

static const UrRouter* find_router(const uint8_t router[20]) {
  for (size_t i = 0; i < sizeof(V4_ROUTERS) / sizeof(V4_ROUTERS[0]); i++) {
    if (memcmp(V4_ROUTERS[i].addr, router, 20) == 0) {
      return &V4_ROUTERS[i];
    }
  }
  return NULL;
}

static uint8_t v4_flags(const uint8_t router[20]) {
  const UrRouter* r = find_router(router);
  return r ? r->flags : 0;
}

const char* ur_spender_name(uint32_t chain, const uint8_t address[20]) {
  static const uint16_t chains[] = {1, 8453, 42161, 137, 56, 43114, 1868, 10};
  const UrRouter* r = find_router(address);
  if (r) {
    for (unsigned i = 0; i < sizeof(chains) / sizeof(chains[0]); i++)
      if (chain == chains[i] && (r->networks & (1u << i)))
        return r->flags & UR_VELO ? "Aerodrome Router" : "Uniswap Router";
  }
  return NULL;
}

static const Command* command(uint8_t cmd) {
  for (size_t i = 0; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); i++) {
    if (COMMANDS[i].cmd == cmd) return &COMMANDS[i];
  }
  return NULL;
}

static bool fail(UrStream* s) {
  s->failed = true;
  return false;
}

static bool is_zero(const uint8_t* p, size_t n) {
  while (n--)
    if (*p++) return false;
  return true;
}

/* The word's top 32 - `bytes` bytes are zero. Offsets and lengths use 4:
 * size_t is 32-bit on the device, so a wider value would wrap there while a
 * 64-bit host (and the router) read it in full. */
static bool narrow(const uint8_t w[32], size_t bytes, uint64_t* out) {
  if (!is_zero(w, 32 - bytes)) return false;
  uint64_t v = 0;
  for (size_t i = 32 - bytes; i < 32; i++) v = (v << 8) | w[i];
  *out = v;
  return true;
}

static bool word_u32(UrStream* s, uint32_t* out) {
  uint64_t v;
  if (!narrow(s->word, 4, &v)) return fail(s);
  *out = (uint32_t)v;
  return true;
}

/* The next field starts at `at`: never behind what was already read, never
 * past the end of the call. */
static bool next_at(UrStream* s, uint64_t at) {
  if (at < s->pos || at > s->total) return fail(s);
  s->at = (uint32_t)at;
  return true;
}

/* The next word of the current input, at `rel` into its payload: it must lie
 * inside the payload. */
static bool next_in_input(UrStream* s, uint64_t rel) {
  if (rel > s->len || s->len - rel < 32) return fail(s);
  return next_at(s, (uint64_t)s->base + rel);
}

static const Command* current(const UrStream* s) {
  const uint8_t cmd = s->cmds[s->step];
  if (s->v4_layout & UR_VELO) {
    for (size_t i = 0; i < sizeof(VELO_COMMANDS) / sizeof(VELO_COMMANDS[0]);
         i++) {
      if (VELO_COMMANDS[i].cmd == cmd) return &VELO_COMMANDS[i];
    }
  }
  return command(cmd);
}

static UrStep* current_step(const UrStream* s) {
  return &s->plan->steps[s->pstep];
}

/* A fresh plan step for the current input (a V4 fee takes the next one). */
static UrStep* add_step(UrStream* s) {
  if (s->nsteps >= UR_MAX_STEPS) {
    fail(s);
    return NULL;
  }
  UrStep* st = &s->plan->steps[s->nsteps++];
  memset(st, 0, sizeof(*st));
  return st;
}

static bool next_input(UrStream* s) {
  if (s->step == s->ncmds) {
    s->state = S_DONE;
    return true;
  }
  s->state = S_ELEM_LEN;
  return next_at(s, (uint64_t)s->heads + s->elem[s->step]);
}

/* The input in hand is complete; the next one starts at or past its end. */
static bool input_done(UrStream* s) {
  const uint32_t end = s->base + s->len; /* <= total, checked at its length */
  s->step++;
  if (s->step < s->ncmds && (uint64_t)s->heads + s->elem[s->step] < end) {
    return fail(s);
  }
  return next_input(s);
}

static bool head_field(UrStream* s) {
  const Command* c = current(s);
  UrStep* st = current_step(s);
  const uint8_t f = c->fields[s->field];
  uint8_t* dst = NULL;
  if (s->field == 0) s->short_head = false;
  switch (f & 0x0f) {
    case D_TOKEN_IN:
      dst = st->token_in;
      break;
    case D_TOKEN_OUT:
      dst = st->token_out;
      break;
    case D_RECIPIENT:
      dst = st->recipient;
      break;
    case D_AMOUNT:
      dst = st->amount;
      break;
    case D_SIGNATURE_DEADLINE:
      dst = s->plan->signature_deadline;
      break;
    case D_LIMIT:
      dst = st->limit;
      break;
    default:
      break;
  }
  uint64_t v = 0;
  switch (f & 0xf0) {
    case F_ADDR:
      if (!is_zero(s->word, 12)) return fail(s);
      if (dst) memcpy(dst, s->word + 12, 20);
      break;
    case F_U160:
      if (!is_zero(s->word, 12)) return fail(s);
      /* fall through */
    case F_U256:
      if (dst) memcpy(dst, s->word, 32);
      break;
    case F_U48:
      if (!narrow(s->word, 6, &v)) return fail(s);
      if ((f & 0x0f) == D_EXPIRATION)
        st->expiration = v;
      else
        s->plan->permit_nonce = v;
      break;
    case F_BOOL:
      if (!is_zero(s->word, 31) || s->word[31] > 1) return fail(s);
      if ((f & 0x0f) == D_ISUNI) {
        s->is_uni = s->word[31];
      } else {
        st->payer_is_user = s->word[31];
      }
      break;
    default: /* F_OFF: the dynamic tail, relative to the payload */
      if (!narrow(s->word, 4, &v)) return fail(s);
      s->n = (uint32_t)v;
      if (c->nfields == 6 && c->fields[5] == (F_BOOL | D_ISUNI)) {
        /* Velodrome swap: the head has six words, or five as the usual
         * encoders write it (the path then starts where isUni would be and
         * the router reads its length word, non-zero, as isUni = true). */
        if (v == 160) {
          s->short_head = true;
          s->is_uni = true;
        } else if (v == 192) {
          s->short_head = false;
        } else {
          return fail(s);
        }
      }
      break;
  }
  s->field++;
  if (s->field < c->nfields - (s->short_head ? 1u : 0u)) {
    return next_in_input(s, 32u * s->field);
  }
  bool tail = false;
  for (uint8_t i = 0; i < c->nfields; i++) tail = tail || c->fields[i] == F_OFF;
  if (!tail) return input_done(s); /* static input */
  s->state = S_DYN_LEN;
  return next_in_input(s, s->n);
}

/* The dynamic tail's length word: a V3 path, a V2 path, or the permit's
 * signature (whose bytes are not read). */
static bool dyn_len(UrStream* s) {
  const uint8_t kind = current(s)->kind;
  uint32_t n;
  if (!word_u32(s, &n)) return false;
  /* The payload starts right after this word. */
  const uint32_t start = s->pos - s->base;
  const bool velo = (s->v4_layout & UR_VELO) != 0;
  const bool v2 = kind == UR_V2_SWAP_EXACT_IN || kind == UR_V2_SWAP_EXACT_OUT;
  if (v2 && !velo) {
    if (n < 2 || n > 8) return fail(s);
    s->n = n;
    s->k = 0;
    s->state = S_V2_PATH;
    return next_in_input(s, start);
  }
  if (n > s->len - start) return fail(s);
  if (kind == UR_PERMIT2_PERMIT) return input_done(s);
  if (v2) {
    /* Velodrome router, V2 path as bytes: isUni packs token(20) per hop
     * (2..8 tokens); otherwise token(20) (stable(1) token(20))+ with at most
     * 7 hops. Each stable byte is checked as it arrives. */
    if (s->is_uni ? (n < 40 || n > 160 || n % 20 != 0)
                  : (n < 41 || n > 20 + 21 * 7 || (n - 20) % 21 != 0)) {
      return fail(s);
    }
  } else if (n < 20 + V3_HOP || (n - 20) % V3_HOP != 0) {
    /* V3 path: token(20) (fee(3) token(20))+ — at least one hop. */
    return fail(s);
  }
  s->n = n;
  s->k = 0;
  s->state = S_V3_PATH;
  return next_at(s, s->pos);
}

static bool v3_path_byte(UrStream* s, uint8_t b) {
  UrStep* st = current_step(s);
  /* Exact-output V3 paths are encoded output-first; V2 paths always run
   * input to output. */
  const bool v2 =
      st->kind == UR_V2_SWAP_EXACT_IN || st->kind == UR_V2_SWAP_EXACT_OUT;
  const bool exact_in = st->kind == UR_V3_SWAP_EXACT_IN || v2;
  /* Velodrome stable flag between two tokens: a bool. */
  if (v2 && !s->is_uni && s->k >= 20 && (s->k - 20) % 21 == 0 && b > 1) {
    return fail(s);
  }
  if (s->k < 20) (exact_in ? st->token_in : st->token_out)[s->k] = b;
  if (s->k >= s->n - 20) {
    (exact_in ? st->token_out : st->token_in)[s->k - (s->n - 20)] = b;
  }
  if (++s->k == s->n) return input_done(s);
  return next_at(s, s->pos);
}

static bool v2_path_word(UrStream* s) {
  UrStep* st = current_step(s);
  if (!is_zero(s->word, 12)) return fail(s);
  if (s->k == 0) memcpy(st->token_in, s->word + 12, 20);
  if (s->k == s->n - 1) memcpy(st->token_out, s->word + 12, 20);
  if (++s->k == s->n) return input_done(s);
  return next_in_input(s, s->pos - s->base);
}

/* ---- V4_SWAP -------------------------------------------------------------
 * The input is abi.encode(bytes actions, bytes[] params) for the router's
 * V4Router (V4_ROUTERS: v4-periphery as built into it). Accepted action
 * lists:
 *   exact-in or exact-out, SETTLE or SETTLE_ALL, TAKE or TAKE_ALL
 *   SETTLE, exact-in, TAKE or TAKE_ALL
 * Each swap can be a single pool or a path. TAKE_PORTION before TAKE is
 * supported on exact input. SETTLE alone must settle the router balance
 * and leave no open delta. The caller never pays for that step. */

/* ActionConstants.CONTRACT_BALANCE (1 << 255). */
static bool is_balance_word(const uint8_t w[32]) {
  return w[0] == 0x80 && is_zero(w + 1, 31);
}

/* int24, sign-extended. */
static bool narrow_int24(const uint8_t w[32]) {
  const uint8_t pad = (w[29] & 0x80) ? 0xff : 0x00;
  for (int i = 0; i < 29; i++) {
    if (w[i] != pad) return false;
  }
  return true;
}

static bool v4_swap_action(uint8_t a) {
  return a >= ACT_SWAP_EXACT_IN_SINGLE && a <= ACT_SWAP_EXACT_OUT;
}

/* The next word of the current param, at `rel` into its payload. */
static bool next_in_param(UrStream* s, uint64_t rel) {
  if (rel > s->v4.len || s->v4.len - rel < 32) return fail(s);
  return next_at(s, (uint64_t)s->v4.base + rel);
}

static bool v4_param_start(UrStream* s) {
  const uint64_t at = (uint64_t)s->v4.heads + s->v4.elem[s->v4.act];
  /* Params in index order, none starting inside the previous one. */
  if (s->v4.act > 0 && at < (uint64_t)s->v4.base + s->v4.len) return fail(s);
  if (at < s->base) return fail(s);
  s->state = S4_PARAM_LEN;
  return next_in_input(s, at - s->base);
}

static bool v4_done(UrStream* s) {
  if (s->v4.settle_only) return input_done(s);
  UrStep* st = current_step(s);
  /* SETTLE pays the swap's input, TAKE takes its output. */
  if (memcmp(s->v4.settle_cur, st->token_in, 20) != 0 ||
      memcmp(s->v4.take_cur, st->token_out, 20) != 0 ||
      memcmp(st->token_in, st->token_out, 20) == 0) {
    return fail(s);
  }
  if (s->nsteps > s->pstep + 1) {
    const UrStep* fee = &s->plan->steps[s->pstep + 1];
    if (memcmp(fee->token_in, st->token_out, 20) != 0) return fail(s);
  }
  /* Native ETH is settled from the router's balance (msg.value), whatever
   * the payer flag says (DeltaResolver._settle). */
  if (is_zero(st->token_in, 20)) st->payer_is_user = false;
  return input_done(s);
}

static bool v4_param_done(UrStream* s) {
  if (++s->v4.act < s->v4.nacts) return v4_param_start(s);
  return v4_done(s);
}

static bool v4_action_byte(UrStream* s, uint8_t b) {
  s->v4.acts[s->k++] = b;
  if (s->k < s->v4.nacts) return next_at(s, s->pos);
  const uint8_t* a = s->v4.acts;
  const uint8_t n = s->v4.nacts;
  if (n <= 2 && a[0] == ACT_SETTLE && a[n - 1] == ACT_SETTLE) {
    s->v4.settle_only = true;
    s->state = S4_PARAMS_LEN;
    return next_in_input(s, s->v4.heads);
  }
  /* A validated SETTLE-only input consumes no review slot. */
  if (!add_step(s)) return false;
  const bool prepaid = a[0] == ACT_SETTLE;
  const uint8_t swap = a[prepaid], settle = a[!prepaid], take = a[n - 1];
  const bool exact_in = swap <= ACT_SWAP_EXACT_IN;
  const bool portion = n == 4;
  if (n < 3 || !v4_swap_action(swap) || (prepaid && !exact_in) ||
      (settle != ACT_SETTLE && settle != ACT_SETTLE_ALL) ||
      (take != ACT_TAKE && take != ACT_TAKE_ALL) ||
      (portion && (!exact_in || a[2] != ACT_TAKE_PORTION || take != ACT_TAKE)))
    return fail(s);

  UrStep* st = current_step(s);
  st->kind = exact_in ? UR_V4_SWAP_EXACT_IN : UR_V4_SWAP_EXACT_OUT;
  s->v4.single =
      swap == ACT_SWAP_EXACT_IN_SINGLE || swap == ACT_SWAP_EXACT_OUT_SINGLE;
  st->settle_actual_debt = exact_in && !prepaid;
  st->payer_is_user = settle == ACT_SETTLE_ALL;
  if (take == ACT_TAKE_ALL) st->recipient[19] = UR_RECIPIENT_MSG_SENDER;
  if (portion) {
    UrStep* fee = add_step(s);
    if (!fee) return false;
    fee->kind = UR_V4_TAKE_PORTION;
  }
  s->state = S4_PARAMS_LEN;
  return next_in_input(s, s->v4.heads); /* the params offset, for now */
}

/* SETTLE (currency, amount, payerIsUser), TAKE (currency, recipient,
 * amount), TAKE_PORTION (currency, recipient, bips), SETTLE_ALL (currency,
 * maxAmount), TAKE_ALL (currency, minAmount). */
static bool v4_arg(UrStream* s) {
  UrStep* st = s->v4.settle_only ? NULL : current_step(s);
  const uint8_t a = s->v4.acts[s->v4.act];
  /* TAKE_PORTION's own step, allocated with the action list. */
  UrStep* fee = a == ACT_TAKE_PORTION ? &s->plan->steps[s->pstep + 1] : NULL;
  const uint8_t* w = s->word;
  const bool all = a == ACT_SETTLE_ALL || a == ACT_TAKE_ALL;
  if (s->field == 0 || (s->field == 1 && a != ACT_SETTLE && !all)) {
    if (!is_zero(w, 12)) return fail(s);
  }
  switch (s->field) {
    case 0:
      memcpy(a == ACT_SETTLE || a == ACT_SETTLE_ALL ? s->v4.settle_cur
             : a == ACT_TAKE || a == ACT_TAKE_ALL   ? s->v4.take_cur
                                                    : fee->token_in,
             w + 12, 20);
      break;
    case 1:
      if (all) {
        /* SETTLE_ALL caps the debt. TAKE_ALL checks the whole credit.
         * Do not use an output minimum as an input cap on exact-out. */
        if (s->v4.len != 64) return fail(s);
        bool in = st->kind == UR_V4_SWAP_EXACT_IN;
        if (a == ACT_SETTLE_ALL) {
          uint8_t* cap = in ? st->amount : st->limit;
          if (memcmp(w, cap, 32) < 0) memcpy(cap, w, 32);
        } else if (memcmp(w, in ? st->limit : st->amount, 32) > 0) {
          if (!in) return fail(s);
          memcpy(st->limit, w, 32);
        }
      } else if (a == ACT_TAKE) {
        memcpy(st->recipient, w + 12, 20);
      } else if (a == ACT_TAKE_PORTION) {
        memcpy(fee->recipient, w + 12, 20);
      } else if (s->v4.settle_only) {
        if (!is_balance_word(w)) return fail(s);
      } else if (!s->v4.swap_done) {
        /* SETTLE first pays what the swap then spends (OPEN_DELTA): an
         * amount, or the router's whole balance. Nothing owed yet, so
         * OPEN_DELTA here would pay nothing. */
        if (is_zero(w, 32)) return fail(s);
        memcpy(st->amount, w, 32);
      } else if (!is_zero(w, 32)) {
        /* After the swap only OPEN_DELTA: exactly the debt. */
        return fail(s);
      }
      break;
    default:
      if (a == ACT_SETTLE) {
        if (!is_zero(w, 31) || w[31] > 1 || (s->v4.settle_only && w[31])) {
          return fail(s);
        }
        if (s->v4.settle_only) break;
        st->payer_is_user = w[31];
        /* The user paying the router's own balance: refused. */
        if (!s->v4.swap_done && st->payer_is_user &&
            is_balance_word(st->amount)) {
          return fail(s);
        }
      } else if (a == ACT_TAKE_PORTION) {
        memcpy(fee->amount, w, 32);
      } else if (!is_zero(w, 32) && (st->kind != UR_V4_SWAP_EXACT_OUT ||
                                     memcmp(w, st->amount, 32) != 0)) {
        /* TAKE: the whole credit (OPEN_DELTA), or exactly an exact-output
         * swap's amount. */
        return fail(s);
      }
      break;
  }
  if (++s->field < (all ? 2 : 3)) return next_in_param(s, 32u * s->field);
  return v4_param_done(s);
}

/* Exact{In,Out}putParams: (currency, PathKey[] path, uint256[]
 * minHopPriceX36, uint128 amount, uint128 limit), without minHopPriceX36
 * on UR 2.0. minHopPriceX36 only adds revert conditions and is not read. */
static bool v4_amount(UrStream* s) {
  UrStep* st = current_step(s);
  const uint8_t* w = s->word;
  if (!is_zero(w, 16)) return false;
  /* A prepaid swap spends either the whole credit or an exact match. */
  const bool prepaid = s->v4.acts[0] == ACT_SETTLE;
  if (is_zero(w + 16, 16)) return prepaid;
  if (prepaid) return !memcmp(w, st->amount, 32);
  memcpy(st->amount, w, 32);
  return true;
}

static bool v4_swap_head(UrStream* s) {
  UrStep* st = current_step(s);
  const bool exact_in = st->kind == UR_V4_SWAP_EXACT_IN;
  const uint8_t* w = s->word;
  uint64_t v = 0;
  /* The field read, numbered as in the UR 2.1.x layout. */
  const uint8_t f = s->field + (s->field >= 2 && !(s->v4_layout & V4_MIN_HOP));
  switch (f) {
    case 0:
      if (!is_zero(w, 12)) return fail(s);
      memcpy(exact_in ? st->token_in : st->token_out, w + 12, 20);
      break;
    case 1:
      if (!narrow(w, 4, &v)) return fail(s);
      s->v4.path = (uint32_t)v; /* relative to the struct, for now */
      break;
    case 2:
      if (!is_zero(w, 28)) return fail(s);
      break;
    case 3:
      if (!v4_amount(s)) return fail(s);
      break;
    default:
      if (!is_zero(w, 16)) return fail(s);
      memcpy(st->limit, w, 32);
      s->state = S4_PATH_LEN;
      return next_in_param(s, (uint64_t)s->v4.sw + s->v4.path);
  }
  s->field++;
  return next_in_param(s, (uint64_t)s->v4.sw + 32u * s->field);
}

static bool v4_pathkey_start(UrStream* s) {
  const uint64_t at = (uint64_t)s->v4.path + s->v4.pk[s->k];
  if (at < s->v4.base) return fail(s);
  s->v4.pkb = (uint32_t)(at - s->v4.base);
  s->field = 0;
  s->state = S4_PK;
  return next_in_param(s, s->v4.pkb);
}

static bool add_hook(UrStream* s, const uint8_t h[20]) {
  UrPlan* p = s->plan;
  for (uint8_t i = 0; i < p->n_hooks; i++) {
    if (memcmp(p->hooks[i], h, 20) == 0) return true;
  }
  if (p->n_hooks >= UR_MAX_HOOKS) return fail(s);
  memcpy(p->hooks[p->n_hooks++], h, 20);
  return true;
}

/* PathKey (intermediateCurrency, uint24 fee, int24 tickSpacing, hooks,
 * bytes hookData). Exact input walks currencyIn -> path[0] -> ... ->
 * path[n-1] (the output); exact output walks back from currencyOut, so
 * path[0] is the input. */
static bool v4_pathkey(UrStream* s) {
  UrStep* st = current_step(s);
  const uint8_t* w = s->word;
  uint64_t v = 0;
  switch (s->field) {
    case 0:
      if (!is_zero(w, 12)) return fail(s);
      if (st->kind == UR_V4_SWAP_EXACT_IN) {
        memcpy(st->token_out, w + 12, 20);
      } else if (s->k == 0) {
        memcpy(st->token_in, w + 12, 20);
      }
      break;
    case 1:
      if (!is_zero(w, 29)) return fail(s);
      break;
    case 2:
      if (!narrow_int24(w)) return fail(s);
      break;
    case 3:
      if (!is_zero(w, 12)) return fail(s);
      if (!is_zero(w + 12, 20) && !add_hook(s, w + 12)) return false;
      break;
    default:
      if (!narrow(w, 4, &v)) return fail(s);
      s->state = S4_PK_HOOKDATA;
      return next_in_param(s, (uint64_t)s->v4.pkb + v);
  }
  s->field++;
  return next_in_param(s, (uint64_t)s->v4.pkb + 32u * s->field);
}

/* The two single-pool layouts use the same fields for amount and
 * limit. On 2.1.x a price constraint precedes the hookData offset. */
static bool v4_single_head(UrStream* s) {
  UrStep* st = current_step(s);
  const uint8_t* w = s->word;
  uint64_t v = 0;
  switch (s->field) {
    case 0:
    case 1:
    case 4:
      if (!is_zero(w, 12)) return fail(s);
      if (s->field == 4) {
        if (!is_zero(w + 12, 20) && !add_hook(s, w + 12)) return false;
      } else {
        memcpy(s->field == 0 ? st->token_in : st->token_out, w + 12, 20);
      }
      break;
    case 2:
      if (!is_zero(w, 29)) return fail(s);
      break;
    case 3:
      if (!narrow_int24(w)) return fail(s);
      break;
    case 5:
      if (!is_zero(w, 31) || w[31] > 1) return fail(s);
      if (!w[31]) { /* currency1 -> currency0 */
        uint8_t t[20];
        memcpy(t, st->token_in, 20);
        memcpy(st->token_in, st->token_out, 20);
        memcpy(st->token_out, t, 20);
      }
      break;
    case 6:
      if (!v4_amount(s)) return fail(s);
      break;
    case 7:
      if (!is_zero(w, 16)) return fail(s);
      memcpy(st->limit, w, 32);
      break;
    case 8:
      if (s->v4_layout & V4_MIN_HOP) break; /* minHopPriceX36 */
      /* fall through */
    default:
      if (!narrow(w, 4, &v)) return fail(s);
      s->v4.npath = 1;
      s->k = 0;
      s->state = S4_PK_HOOKDATA;
      return next_in_param(s, (uint64_t)s->v4.sw + v);
  }
  s->field++;
  return next_in_param(s, (uint64_t)s->v4.sw + 32u * s->field);
}

static bool v4_word(UrStream* s) {
  uint32_t v;
  switch (s->state) {
    case S4_HEAD:
      /* actions offset, params offset: relative to the input. */
      if (!word_u32(s, s->field == 0 ? &s->n : &s->v4.heads)) return false;
      if (++s->field < 2) return next_in_input(s, 32);
      s->state = S4_ACTS_LEN;
      return next_in_input(s, s->n);
    case S4_ACTS_LEN:
      if (!word_u32(s, &v)) return false;
      if (v < 1 || v > 4) return fail(s);
      s->v4.nacts = (uint8_t)v;
      s->k = 0;
      s->state = S4_ACTS;
      return next_at(s, s->pos);
    case S4_PARAMS_LEN:
      if (!word_u32(s, &v)) return false;
      if (v != s->v4.nacts) return fail(s);
      s->v4.heads = s->pos;
      s->k = 0;
      s->state = S4_PARAM_HEAD;
      return next_at(s, s->pos);
    case S4_PARAM_HEAD:
      if (!word_u32(s, &s->v4.elem[s->k])) return false;
      if (++s->k < s->v4.nacts) return next_at(s, s->pos);
      s->v4.act = 0;
      return v4_param_start(s);
    case S4_PARAM_LEN:
      if (!word_u32(s, &s->v4.len)) return false;
      if (s->v4.len > s->base + s->len - s->pos) return fail(s);
      s->v4.base = s->pos;
      s->field = 0;
      s->state = v4_swap_action(s->v4.acts[s->v4.act]) ? S4_SW_OFF : S4_ARGS;
      return next_in_param(s, 0);
    case S4_ARGS:
      return v4_arg(s);
    case S4_SW_OFF:
      if (!word_u32(s, &s->v4.sw)) return false;
      s->state = S4_SW_HEAD;
      /* The router reads the struct at param + this word. 0 (an app's
       * encoding when currency0 is native ETH, 0) puts it right here: this
       * word is its first field. */
      if (s->v4.sw == 0) return v4_word(s);
      return next_in_param(s, s->v4.sw);
    case S4_SW_HEAD:
      return s->v4.single ? v4_single_head(s) : v4_swap_head(s);
    case S4_PATH_LEN:
      if (!word_u32(s, &v)) return false;
      if (v == 0 || v > UR_V4_MAX_PATH) return fail(s);
      s->v4.npath = (uint8_t)v;
      s->v4.path = s->pos;
      s->k = 0;
      s->state = S4_PATH_HEAD;
      return next_at(s, s->pos);
    case S4_PATH_HEAD:
      if (!word_u32(s, &s->v4.pk[s->k])) return false;
      if (++s->k < s->v4.npath) return next_at(s, s->pos);
      s->k = 0;
      return v4_pathkey_start(s);
    case S4_PK:
      return v4_pathkey(s);
    case S4_PK_HOOKDATA:
      /* hookData is opaque input to a third-party contract: none is
       * accepted (none in the D-021 sample). */
      if (!is_zero(s->word, 32)) return fail(s);
      if (++s->k < s->v4.npath) return v4_pathkey_start(s);
      s->v4.swap_done = true;
      return v4_param_done(s);
    default:
      return fail(s);
  }
}

static bool on_byte(UrStream* s, uint8_t b) {
  if (s->state == S_CMDS) {
    if ((b & CMD_FLAGS) != 0 || !command(b)) return fail(s);
    s->cmds[s->k++] = b;
    if (s->k < s->ncmds) return next_at(s, s->pos);
    s->state = S_INPUTS_LEN;
    return next_at(s, (uint64_t)4 + s->heads);
  }
  if (s->state == S4_ACTS) return v4_action_byte(s, b);
  return v3_path_byte(s, b);
}

static bool on_word(UrStream* s) {
  static const uint8_t SEL_DEADLINE[4] = {0x35, 0x93, 0x56, 0x4c};
  static const uint8_t SEL_NO_DEADLINE[4] = {0x24, 0x85, 0x6b, 0xc3};
  uint32_t v;
  switch (s->state) {
    case S_SELECTOR:
      if (memcmp(s->word, SEL_DEADLINE, 4) == 0) {
        s->plan->has_deadline = true;
      } else if (memcmp(s->word, SEL_NO_DEADLINE, 4) != 0) {
        return fail(s);
      }
      s->state = S_HEAD;
      return next_at(s, s->pos);
    case S_HEAD:
      /* commands offset, inputs offset[, deadline]: relative to the body. */
      if (s->field == 2) {
        if (!narrow(s->word, 8, &s->plan->deadline)) return fail(s);
      } else if (!word_u32(s, s->field == 0 ? &s->base : &s->heads)) {
        return false;
      }
      if (++s->field < (s->plan->has_deadline ? 3 : 2)) {
        return next_at(s, s->pos);
      }
      s->state = S_CMDS_LEN;
      return next_at(s, (uint64_t)4 + s->base);
    case S_CMDS_LEN:
      if (!word_u32(s, &v)) return false;
      if (v == 0 || v > UR_MAX_STEPS) return fail(s);
      s->ncmds = (uint8_t)v;
      s->k = 0;
      s->state = S_CMDS;
      return next_at(s, s->pos);
    case S_INPUTS_LEN:
      if (!word_u32(s, &v)) return false;
      if (v != s->ncmds) return fail(s);
      s->heads = s->pos; /* element heads are relative to the first one */
      s->k = 0;
      s->state = S_INPUT_HEAD;
      return next_at(s, s->pos);
    case S_INPUT_HEAD:
      if (!word_u32(s, &s->elem[s->k])) return false;
      if (++s->k < s->ncmds) return next_at(s, s->pos);
      s->step = 0;
      return next_input(s);
    case S_ELEM_LEN: {
      if (!word_u32(s, &s->len)) return false;
      if (s->len > s->total - s->pos) return fail(s);
      s->base = s->pos;
      s->pstep = s->nsteps;
      s->field = 0;
      s->state = S_FIELD;
      if (s->cmds[s->step] == CMD_V4_SWAP) {
        /* Only a router whose V4Router layout is known. */
        if (!(s->v4_layout & V4_DECODED)) return fail(s);
        memset(&s->v4, 0, sizeof(s->v4));
        s->state = S4_HEAD;
      } else {
        UrStep* st = add_step(s);
        if (!st) return false;
        st->kind = (UrKind)current(s)->kind;
      }
      return next_in_input(s, 0);
    }
    case S_FIELD:
      return head_field(s);
    case S_DYN_LEN:
      return dyn_len(s);
    case S_V2_PATH:
      return v2_path_word(s);
    default:
      return v4_word(s);
  }
}

void ur_stream_begin(UrStream* s, UrPlan* out, size_t total,
                     const uint8_t router[20]) {
  memset(s, 0, sizeof(*s));
  memset(out, 0, sizeof(*out));
  s->plan = out;
  s->v4_layout = v4_flags(router);
  if (total > UINT32_MAX) {
    s->failed = true;
    return;
  }
  s->total = (uint32_t)total;
  s->state = S_SELECTOR;
}

bool ur_stream_feed(UrStream* s, const uint8_t* data, size_t len) {
  if (len > s->total - s->pos) {
    s->pos = s->total;
    return fail(s);
  }
  for (size_t i = 0; i < len && !s->failed; i++) {
    const uint32_t off = s->pos++;
    if (off < s->at || s->state == S_DONE) continue; /* not read */
    if (s->state == S_CMDS || s->state == S_V3_PATH || s->state == S4_ACTS) {
      on_byte(s, data[i]);
      continue;
    }
    s->word[s->got++] = data[i];
    if (s->got == (s->state == S_SELECTOR ? 4 : 32)) {
      s->got = 0;
      on_word(s);
    }
  }
  return !s->failed;
}

bool ur_stream_finish(UrStream* s) {
  if (s->failed || s->state != S_DONE || s->pos != s->total) {
    if (s->plan) memset(s->plan, 0, sizeof(*s->plan));
    s->failed = true;
    return false;
  }
  s->plan->n = s->nsteps;
  return true;
}

bool ur_decode(const uint8_t* calldata, size_t len, const uint8_t router[20],
               UrPlan* out) {
  UrStream s;
  ur_stream_begin(&s, out, len, router);
  if (calldata && len) ur_stream_feed(&s, calldata, len);
  return ur_stream_finish(&s);
}

bool ur_recipient_is_constant(const uint8_t recipient[20], uint8_t which) {
  return recipient[19] == which && is_zero(recipient, 19);
}

/* The router itself, by placeholder or by its own address: either way it
 * holds the funds for a later step. Apps encode both. */
static bool is_router(const uint8_t r[20], const uint8_t router[20]) {
  return ur_recipient_is_constant(r, UR_RECIPIENT_ADDRESS_THIS) ||
         memcmp(r, router, 20) == 0;
}

/* The MSG_SENDER placeholder: the router pays the signer. A fee to it
 * would read as paid to 0x..01; apps never charge the payer a fee. */
static bool is_payer(const uint8_t r[20]) {
  return ur_recipient_is_constant(r, UR_RECIPIENT_MSG_SENDER);
}

/* a += b, big-endian; false on overflow. */
static bool add32(uint8_t a[32], const uint8_t b[32]) {
  unsigned carry = 0;
  for (int i = 31; i >= 0; i--) {
    carry += (unsigned)a[i] + b[i];
    a[i] = (uint8_t)carry;
    carry >>= 8;
  }
  return carry == 0;
}

/* TAKE_PORTION leaves a - floor(a * bips / 10000), equivalently
 * ceil(a * (10000 - bips) / 10000). The input is the swap's uint128
 * minimum, so the product plus the rounding adjustment fits in one word. */
static bool minus_portion(const uint8_t a[32], uint16_t bips, uint8_t out[32]) {
  if (!is_zero(a, 16)) return false;
  uint32_t carry = 9999;
  for (int i = 31; i >= 0; i--) {
    carry += (uint32_t)a[i] * (10000u - bips);
    out[i] = (uint8_t)carry;
    carry >>= 8;
  }
  for (unsigned i = 0; i < 32; i++) {
    carry = (carry << 8) | out[i];
    out[i] = (uint8_t)(carry / 10000);
    carry %= 10000;
  }
  return true;
}

static bool is_swap(UrKind k) {
  return (unsigned)k <= UR_V2_SWAP_EXACT_OUT || k == UR_V4_SWAP_EXACT_IN ||
         k == UR_V4_SWAP_EXACT_OUT;
}

static bool is_exact_in(UrKind k) {
  return k == UR_V3_SWAP_EXACT_IN || k == UR_V2_SWAP_EXACT_IN ||
         k == UR_V4_SWAP_EXACT_IN;
}

/* A bips word: 1..10000. */
static bool fee_bips(const uint8_t a[32], uint16_t* bips) {
  if (!is_zero(a, 30)) return false;
  const unsigned v = ((unsigned)a[30] << 8) | a[31];
  if (v == 0 || v > 10000) return false;
  *bips = (uint16_t)v;
  return true;
}

/* The asset a step hands to someone other than the router. ETH (native) is
 * the zero address. */
typedef struct {
  bool set;
  bool eth;
  uint8_t token[20];
} Asset;

static bool same_asset(Asset* z, bool eth, const uint8_t token[20]) {
  if (!z->set) {
    z->set = true;
    z->eth = eth;
    if (!eth) memcpy(z->token, token, 20);
    return true;
  }
  return z->eth == eth && (eth || memcmp(z->token, token, 20) == 0);
}

static bool same_recipient(const uint8_t** r, const uint8_t* to,
                           const uint8_t router[20]) {
  if (is_router(to, router)) return false;
  if (!*r) *r = to;
  return memcmp(*r, to, 20) == 0;
}

/* In an exact-output route paid by PERMIT2_TRANSFER_FROM: an exact-input
 * swap of the router's whole balance of what is left over, by the router,
 * back into the pulled token, kept in the router (the Uniswap app's
 * refund leg). It only turns leftovers into the token the user paid with. */
static bool is_refund_swap(const UrStep* s, const UrStep* xfer,
                           const uint8_t router[20]) {
  return xfer &&
         (s->kind == UR_V3_SWAP_EXACT_IN || s->kind == UR_V2_SWAP_EXACT_IN) &&
         !s->payer_is_user && !is_zero(s->token_in, 20) &&
         is_balance_word(s->amount) && is_router(s->recipient, router) &&
         memcmp(s->token_out, xfer->token_in, 20) == 0;
}

/* A route is read as token flow through the router (uniswap_ur.h). The user
 * pays with one asset: msg.value, or one token pulled by the swaps it pays
 * for (payerIsUser). Every other swap is paid from what the router holds.
 * Exactly one asset reaches exactly one recipient: from swaps that deliver
 * to it, and from SWEEP / UNWRAP_WETH of what the router holds. The review
 * states the sum of what the user pays, the sum of the minimums every one
 * of those deliveries enforces, and at most one fee. */
bool ur_summarize(const UrPlan* plan, const uint8_t router[20],
                  const uint8_t value[32], UrSummary* out) {
  memset(out, 0, sizeof(*out));
  if (!plan || plan->n == 0 || plan->n > UR_MAX_STEPS) return false;
  const bool eth = !is_zero(value, 32);
  const UrStep* permit = NULL;
  const UrStep* xfer = NULL;
  const UrStep* first_swap = NULL;
  const UrStep* last_swap = NULL;
  const UrStep* fee = NULL;
  const uint8_t* recipient = NULL;
  const uint8_t* payer_token = NULL;
  Asset z = {0};
  bool exact_in = true, uses_eth = false;
  /* A V4 exact output on a router that may deliver less (no V4_EXACT_OUT):
   * only a SWEEP minimum says what arrives. */
  bool swept_only = false;
  uint8_t spent[32] = {0};
  const uint8_t v4f = v4_flags(router);

  /* Pass 1: what is paid, by whom, and what each swap delivers where. */
  for (uint8_t i = 0; i < plan->n; i++) {
    const UrStep* s = &plan->steps[i];
    switch (s->kind) {
      case UR_PERMIT2_PERMIT:
        if (i != 0) return false;
        permit = s;
        break;
      case UR_WRAP_ETH:
        if (!is_router(s->recipient, router)) return false;
        if (!is_balance_word(s->amount) &&
            !(eth && !memcmp(s->amount, value, 32))) {
          /* Only part of msg.value is wrapped. The rest must be paid
           * directly into pools. No token pulls are allowed with ETH. */
          if (i || !eth || is_zero(s->amount, 32)) return false;
          memcpy(spent, s->amount, 32);
        }
        uses_eth = uses_eth || eth;
        break;
      case UR_PERMIT2_TRANSFER_FROM:
        /* The user's token into the router, before any swap spends it; one
         * such pull, never with msg.value. Checked against the swaps below. */
        if (xfer || first_swap || eth || !is_router(s->recipient, router) ||
            is_zero(s->token_in, 20) || is_zero(s->amount, 32)) {
          return false;
        }
        xfer = s;
        break;
      case UR_UNWRAP_WETH:
      case UR_SWEEP:
      case UR_PAY_PORTION:
      case UR_V4_TAKE_PORTION:
      case UR_TRANSFER:
        break; /* pass 2 */
      default: {
        if (!is_swap(s->kind)) return false;
        if (first_swap && !exact_in && is_refund_swap(s, xfer, router)) break;
        if (!first_swap) {
          first_swap = s;
          exact_in = is_exact_in(s->kind);
        } else if (exact_in != is_exact_in(s->kind)) {
          return false;
        }
        last_swap = s;
        const bool v4 =
            s->kind == UR_V4_SWAP_EXACT_IN || s->kind == UR_V4_SWAP_EXACT_OUT;
        if (v4 && !(v4f & V4_DECODED)) return false;
        if (s->kind == UR_V4_SWAP_EXACT_OUT && !(v4f & V4_EXACT_OUT)) {
          /* An intermediate underfill on a path that revisits the input
           * currency can leave the user owing more than the swap limit.
           * A later SWEEP bounds only the output. */
          if (s->payer_is_user || !is_router(s->recipient, router)) {
            return false;
          }
          swept_only = true;
        }
        /* Only a V4 swap moves native ETH. */
        if (!v4 && (is_zero(s->token_in, 20) || is_zero(s->token_out, 20))) {
          return false;
        }
        if (s->payer_is_user) {
          /* The user's token, pulled through Permit2: one token only, and
           * never "the router's balance" taken from the user. */
          if (eth || is_balance_word(s->amount) ||
              (payer_token && memcmp(payer_token, s->token_in, 20) != 0)) {
            return false;
          }
          if (s->settle_actual_debt) out->maximum_in = true;
          payer_token = s->token_in;
          if (!add32(spent, exact_in ? s->amount : s->limit)) return false;
        } else if (v4 && is_zero(s->token_in, 20)) {
          if (eth && !is_zero(spent, 32) &&
              (!exact_in || s->settle_actual_debt || !add32(spent, s->amount)))
            return false;
          uses_eth = uses_eth || eth;
        }
        if (!is_router(s->recipient, router)) {
          if (!same_recipient(&recipient, s->recipient, router) ||
              !same_asset(&z, v4 && is_zero(s->token_out, 20), s->token_out)) {
            return false;
          }
        }
        break;
      }
    }
  }
  if (!first_swap) return false;

  /* No second source of payment. The input is the native value, the
   * full Permit2 pull, or just the amounts requested of the payer. */
  const uint8_t* paid = value;
  if (eth) {
    if (!uses_eth || permit ||
        (!is_zero(spent, 32) && memcmp(spent, value, 32)))
      return false;
    payer_token = first_swap->token_in;
  } else if (xfer) {
    if (payer_token) return false;
    payer_token = xfer->token_in;
    paid = xfer->amount;
  } else {
    if (!payer_token) return false;
    paid = spent;
  }

  /* For native split routes the partial WRAP and direct V4 payments
   * already sum to msg.value. Count the swaps of that wrapped balance
   * separately from later intermediate hops. The zero input denotes
   * native currency until we fill in the endpoints below. */
  if (!exact_in) out->maximum_in = true;
  if (eth || (xfer && exact_in)) {
    const uint8_t* total = paid;
    const uint8_t* input = xfer ? payer_token : out->token_in;
    uint8_t* used = out->amount_in;
    unsigned whole = 0;
    for (uint8_t i = 0; i < plan->n; i++) {
      const UrStep* s = &plan->steps[i];
      if (eth && s->kind == UR_WRAP_ETH) {
        if (!is_balance_word(s->amount)) total = s->amount;
        input = NULL;
      }
      if (!is_swap(s->kind)) continue;
      if (!exact_in) {
        if (!add32(used, s->limit)) return false;
        continue;
      }
      if (!input) {
        if (is_zero(s->token_in, 20)) continue;
        input = s->token_in;
      }
      if (memcmp(s->token_in, input, 20)) continue;
      if (is_balance_word(s->amount)) {
        whole++;
      } else if (!add32(used, s->amount)) {
        if (xfer) return false;
        out->maximum_in = true;
      }
    }
    const int cmp = memcmp(used, total, 32);
    if (!exact_in) {
      if (cmp > 0) return false;
    } else if (xfer) {
      if (whole ? (whole > 1 || !is_zero(used, 32)) : cmp) return false;
    } else if (!whole && cmp)
      out->maximum_in = true;
  }
  out->in_is_eth = eth;
  memcpy(out->token_in, payer_token, 20);
  memcpy(out->amount_in, paid, 32);
  if (permit) {
    if (memcmp(permit->token_out /* spender */, router, 20) != 0 ||
        memcmp(permit->token_in, payer_token, 20) != 0) {
      return false;
    }
    out->has_permit = true;
    memcpy(out->permit_token, permit->token_in, 20);
    memcpy(out->permit_amount, permit->amount, 32);
    out->permit_expiration = permit->expiration;
  }

  /* Pass 2: the asset delivered from the router, the recipient, the fee. */
  bool from_router_step = false;
  for (uint8_t i = 0; i < plan->n && !z.set; i++) {
    const UrStep* s = &plan->steps[i];
    if (s->kind == UR_SWEEP &&
        !(xfer && memcmp(s->token_in, xfer->token_in, 20) == 0)) {
      same_asset(&z, is_zero(s->token_in, 20), s->token_in);
    } else if (s->kind == UR_UNWRAP_WETH && !is_router(s->recipient, router)) {
      same_asset(&z, true, NULL);
    }
  }
  if (!z.set) return false; /* nothing reaches anyone */
  uint8_t direct[32] = {0}, swept[32] = {0}, held[32] = {0};
  /* unswept: a swap left the asset in the router after its last SWEEP.
   * SWEEP moves only what the router holds when it runs. */
  bool consumed = false, unswept = false;
  bool wrapped = false, returned = false;
  for (uint8_t i = 0; i < plan->n; i++) {
    const UrStep* s = &plan->steps[i];
    uint8_t g[32];
    switch (s->kind) {
      case UR_WRAP_ETH:
        wrapped = true;
        break;
      case UR_SWEEP:
      case UR_UNWRAP_WETH: {
        const bool is_eth =
            s->kind == UR_UNWRAP_WETH || is_zero(s->token_in, 20);
        if (s->kind == UR_UNWRAP_WETH && is_router(s->recipient, router)) {
          wrapped = false;
          consumed = consumed || !z.eth; /* WETH -> ETH inside the route */
          break;
        }
        if (!same_recipient(&recipient, s->recipient, router)) return false;
        if (z.eth != is_eth || (!is_eth && memcmp(z.token, s->token_in, 20))) {
          /* Only the same prefunded asset can come back. A native sweep
           * cannot return WETH and an unwrap cannot return native dust. */
          if (!is_eth && !(xfer && !memcmp(s->token_in, xfer->token_in, 20)))
            return false;
          if (!is_eth || (eth && wrapped == (s->kind == UR_UNWRAP_WETH)))
            returned = true;
          break;
        }
        if (is_balance_word(s->amount) || !add32(swept, s->amount)) {
          return false;
        }
        from_router_step = true;
        unswept = false;
        break;
      }
      case UR_PAY_PORTION:
      case UR_V4_TAKE_PORTION: {
        uint16_t bips;
        if (fee || !fee_bips(s->amount, &bips) ||
            is_router(s->recipient, router) || is_payer(s->recipient)) {
          return false;
        }
        fee = s;
        out->has_fee = true;
        out->fee_bips = bips;
        memcpy(out->fee_recipient, s->recipient, 20);
        break;
      }
      case UR_TRANSFER:
        /* A fixed amount of the delivered token, out of what the router
         * holds, to someone else: the fee, shown as that amount. */
        if (fee || z.eth || memcmp(s->token_in, z.token, 20) != 0 ||
            is_zero(s->amount, 32) || is_balance_word(s->amount) ||
            is_router(s->recipient, router) || is_payer(s->recipient)) {
          return false;
        }
        fee = s;
        out->has_fee = true;
        memcpy(out->fee_amount, s->amount, 32);
        memcpy(out->fee_recipient, s->recipient, 20);
        break;
      default:
        if (!is_swap(s->kind)) break;
        returned = false; /* Any later swap can leave new change. */
        if (!exact_in && is_refund_swap(s, xfer, router)) {
          /* A refund never spends the delivered token: that would drain
           * what the review says the user receives exactly. */
          if (!z.eth && memcmp(s->token_in, z.token, 20) == 0) return false;
          break;
        }
        memcpy(g, exact_in ? s->limit : s->amount, 32);
        if (!is_router(s->recipient, router)) {
          const UrStep* next = i + 1 < plan->n ? &plan->steps[i + 1] : NULL;
          if (next && next->kind == UR_V4_TAKE_PORTION) {
            /* The fee comes out of this swap's credit before TAKE. */
            uint16_t bips;
            if (!exact_in || !fee_bips(next->amount, &bips) ||
                !minus_portion(s->limit, bips, g)) {
              return false;
            }
          }
          if (!add32(direct, g)) return false;
        } else if (!z.eth && memcmp(s->token_out, z.token, 20) == 0) {
          if (!add32(held, g)) return false;
          unswept = true;
        }
        if (!s->payer_is_user && !z.eth &&
            memcmp(s->token_in, z.token, 20) == 0) {
          consumed = true; /* the router spends the asset again */
        }
        break;
    }
  }
  if (!recipient || unswept) return false;
  if (fee) {
    /* PAY_PORTION takes from what the router holds for the user (the
     * token, or WETH/ETH before an unwrap); TAKE_PORTION from its own
     * swap's output, which must deliver to the user. */
    if (fee->kind == UR_PAY_PORTION) {
      bool held_fee = !z.eth ? memcmp(fee->token_in, z.token, 20) == 0
                             : is_zero(fee->token_in, 20);
      for (uint8_t i = 0; i < plan->n && !held_fee && z.eth; i++) {
        const UrStep* s = &plan->steps[i];
        held_fee = is_swap(s->kind) && is_router(s->recipient, router) &&
                   memcmp(s->token_out, fee->token_in, 20) == 0;
      }
      if (!held_fee || !from_router_step) return false;
    } else if (fee->kind == UR_TRANSFER) {
      /* Paid before the SWEEP that delivers the token: that SWEEP's
       * minimum is what the user receives, after the fee. */
      bool swept_after = false;
      for (const UrStep* s = fee + 1; s < plan->steps + plan->n; s++) {
        swept_after = swept_after || (s->kind == UR_SWEEP &&
                                      memcmp(s->token_in, z.token, 20) == 0);
      }
      if (!swept_after) return false;
    } else {
      const UrStep* swap = fee - 1;
      if (fee == plan->steps || swap->kind != UR_V4_SWAP_EXACT_IN ||
          is_router(swap->recipient, router)) {
        return false;
      }
    }
  }
  /* What the router holds for the user: its SWEEP / UNWRAP minimums, or,
   * with no fee taken from it (PAY_PORTION, TRANSFER) and nothing spending
   * it again, the larger of those and the minimums of the swaps that
   * filled it (apps put the floor on one or the other). An unwrap's WETH is
   * not identifiable, so only its own minimum counts. */
  uint8_t from_router[32];
  memcpy(from_router, swept, 32);
  if ((!fee || fee->kind == UR_V4_TAKE_PORTION) && !consumed && !z.eth &&
      !swept_only && memcmp(held, swept, 32) > 0) {
    memcpy(from_router, held, 32);
  }
  if (!add32(direct, from_router)) return false;

  out->exact_in = exact_in;
  if ((eth || xfer) && out->maximum_in && !returned) {
    out->unreturned = true;
    out->maximum_in = false;
  }
  out->minimum_out = exact_in || from_router_step;
  out->out_is_eth = z.eth;
  memcpy(out->token_out, z.eth ? last_swap->token_out : z.token, 20);
  memcpy(out->amount_out, direct, 32);
  out->recipient_is_sender =
      ur_recipient_is_constant(recipient, UR_RECIPIENT_MSG_SENDER);
  memcpy(out->recipient, recipient, 20);
  out->n_hooks = plan->n_hooks;
  memcpy(out->hooks, plan->hooks, sizeof(out->hooks));
  return true;
}
