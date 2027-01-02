#include "keepkey/firmware/safe_review.h"

#include <string.h>

/* The chains a deployment is bound to, one bit each, in this order. */
static const uint32_t safe_chains[] = {1,   10,   56,   100,   137,  143,
                                       324, 4663, 8453, 42161, 43114};
#define SAFE_INFO(kind, chains) (uint16_t)((kind) << 12 | (chains))

/* Every address variant of each release, from safe-global/safe-deployments
 * 685f22be940739259cfc4148db3df7048f39a4e8, src/assets/v1.x.x/<name>.json,
 * each bound to the chains above whose networkAddresses list that variant.
 * MultiSend from 1.1.1 on (1.0.0 takes ABI words). Elsewhere, or for any
 * other address, a delegatecall keeps the full-authority warning. */
static const uint8_t safe_contracts[][20] = {
    /* 1.1.1 MultiSend canonical */
    {0x8d, 0x29, 0xbe, 0x29, 0x92, 0x3b, 0x68, 0xab, 0xfd, 0xd2,
     0x1e, 0x54, 0x1b, 0x93, 0x74, 0x73, 0x7b, 0x49, 0xcd, 0xad},
    /* 1.3.0 MultiSend canonical */
    {0xa2, 0x38, 0xcb, 0xeb, 0x14, 0x2c, 0x10, 0xef, 0x7a, 0xd8,
     0x44, 0x2c, 0x6d, 0x1f, 0x9e, 0x89, 0xe0, 0x7e, 0x77, 0x61},
    /* 1.3.0 MultiSend eip155 */
    {0x99, 0x87, 0x39, 0xbf, 0xda, 0xad, 0xde, 0x7c, 0x93, 0x3b,
     0x94, 0x2a, 0x68, 0x05, 0x39, 0x33, 0x09, 0x8f, 0x9e, 0xda},
    /* 1.3.0 MultiSend zksync */
    {0x0d, 0xfc, 0xcc, 0xb9, 0x52, 0x25, 0xff, 0xb0, 0x3c, 0x6f,
     0xbb, 0x25, 0x59, 0xb5, 0x30, 0xc2, 0xb7, 0xc8, 0xa9, 0x12},
    /* 1.3.0 MultiSendCallOnly canonical */
    {0x40, 0xa2, 0xac, 0xcb, 0xd9, 0x2b, 0xca, 0x93, 0x8b, 0x02,
     0x01, 0x0e, 0x17, 0xa5, 0xb8, 0x92, 0x9b, 0x49, 0x13, 0x0d},
    /* 1.3.0 MultiSendCallOnly eip155 */
    {0xa1, 0xda, 0xbe, 0xf3, 0x3b, 0x3b, 0x82, 0xc7, 0x81, 0x4b,
     0x6d, 0x82, 0xa7, 0x9e, 0x50, 0xf4, 0xac, 0x44, 0x10, 0x2b},
    /* 1.3.0 MultiSendCallOnly zksync */
    {0xf2, 0x20, 0xd3, 0xb4, 0xdf, 0xb2, 0x3c, 0x4a, 0xde, 0x8c,
     0x88, 0xe5, 0x26, 0xc1, 0x35, 0x3a, 0xba, 0xcb, 0xc3, 0x8f},
    /* 1.4.1 MultiSend canonical */
    {0x38, 0x86, 0x9b, 0xf6, 0x6a, 0x61, 0xcf, 0x6b, 0xdb, 0x99,
     0x6a, 0x6a, 0xe4, 0x0d, 0x58, 0x53, 0xfd, 0x43, 0xb5, 0x26},
    /* 1.4.1 MultiSend zksync */
    {0x30, 0x9d, 0x0b, 0x19, 0x0f, 0xec, 0xca, 0x8e, 0x1d, 0x5d,
     0x83, 0x09, 0xa1, 0x6f, 0x7e, 0x3c, 0xb1, 0x33, 0xe8, 0x85},
    /* 1.4.1 MultiSendCallOnly canonical */
    {0x96, 0x41, 0xd7, 0x64, 0xfc, 0x13, 0xc8, 0xb6, 0x24, 0xc0,
     0x44, 0x30, 0xc7, 0x35, 0x6c, 0x1c, 0x7c, 0x81, 0x02, 0xe2},
    /* 1.4.1 MultiSendCallOnly zksync */
    {0x04, 0x08, 0xef, 0x01, 0x19, 0x60, 0xd0, 0x23, 0x49, 0xd5,
     0x02, 0x86, 0xd2, 0x05, 0x31, 0x22, 0x9b, 0xce, 0xf7, 0x73},
    /* 1.5.0 MultiSend canonical */
    {0x21, 0x85, 0x43, 0x28, 0x80, 0x04, 0xcd, 0x07, 0x83, 0x24,
     0x72, 0xd4, 0x64, 0x64, 0x81, 0x73, 0xc7, 0x7d, 0x7e, 0xb7},
    /* 1.5.0 MultiSendCallOnly canonical */
    {0xa8, 0x3c, 0x33, 0x6b, 0x20, 0x40, 0x1a, 0xf7, 0x73, 0xb6,
     0x21, 0x9b, 0xa5, 0x02, 0x71, 0x74, 0x33, 0x8d, 0x18, 0x36},
    /* 1.4.1 SafeMigration canonical */
    {0x52, 0x66, 0x43, 0xf6, 0x9b, 0x81, 0xb0, 0x08, 0xf4, 0x6d,
     0x95, 0xcd, 0x5c, 0xed, 0x5e, 0xc0, 0xed, 0xff, 0xda, 0xc6},
    /* 1.4.1 SafeMigration zksync */
    {0x81, 0x77, 0x56, 0xc6, 0xc5, 0x55, 0xa9, 0x4b, 0xce, 0xe3,
     0x9e, 0xb5, 0xa1, 0x02, 0xab, 0xc1, 0x67, 0x8b, 0x09, 0xa7},
    /* 1.5.0 SafeMigration canonical */
    {0x64, 0x39, 0xe7, 0xab, 0xd8, 0xbb, 0x91, 0x5a, 0x52, 0x63,
     0x09, 0x47, 0x84, 0xc5, 0xcf, 0x56, 0x1c, 0x41, 0x72, 0xac},
    /* 1.4.1 SafeToL2Setup canonical */
    {0xbd, 0x89, 0xa1, 0xce, 0x4d, 0xde, 0x36, 0x8f, 0xfa, 0xb0,
     0xec, 0x35, 0x50, 0x6e, 0xec, 0xe0, 0xb1, 0xff, 0xdc, 0x54},
    /* 1.4.1 SafeToL2Setup zksync */
    {0x19, 0x9a, 0x9d, 0xf0, 0x22, 0x40, 0x31, 0xc2, 0x0c, 0xc2,
     0x70, 0x83, 0xa4, 0x16, 0x4c, 0x9c, 0x8f, 0x1b, 0xcb, 0x39},
    /* 1.5.0 SafeToL2Setup canonical */
    {0x90, 0x0c, 0x75, 0x89, 0x20, 0x00, 0x10, 0xd6, 0xc6, 0xec,
     0xaa, 0xe5, 0xb0, 0x6e, 0xbe, 0x65, 0x3b, 0xc2, 0xd8, 0x2a},
    /* 1.4.1 SafeToL2Migration canonical */
    {0xff, 0x83, 0xf6, 0x33, 0x5d, 0x89, 0x30, 0xcb, 0xad, 0x1c,
     0x0d, 0x43, 0x9a, 0x84, 0x1f, 0x01, 0x88, 0x8d, 0x9f, 0x69},
    /* 1.4.1 SafeToL2Migration zksync */
    {0xa2, 0x66, 0x20, 0xd1, 0xf8, 0xf1, 0xa2, 0x43, 0x3f, 0x0d,
     0x25, 0x02, 0x7f, 0x14, 0x1a, 0xac, 0xaf, 0xb3, 0xe5, 0x90},
    /* 1.3.0 GnosisSafeL2 canonical */
    {0x3e, 0x5c, 0x63, 0x64, 0x4e, 0x68, 0x35, 0x49, 0x05, 0x5b,
     0x9b, 0xe8, 0x65, 0x3d, 0xe2, 0x6e, 0x0b, 0x4c, 0xd3, 0x6e},
    /* 1.3.0 GnosisSafeL2 eip155 */
    {0xfb, 0x1b, 0xff, 0xc9, 0xd7, 0x39, 0xb8, 0xd5, 0x20, 0xda,
     0xf3, 0x7d, 0xf6, 0x66, 0xda, 0x4c, 0x68, 0x71, 0x91, 0xea},
    /* 1.3.0 GnosisSafeL2 zksync */
    {0x17, 0x27, 0xc2, 0xc5, 0x31, 0xcf, 0x96, 0x6f, 0x90, 0x2e,
     0x59, 0x27, 0xb9, 0x84, 0x90, 0xfd, 0xfb, 0x3b, 0x2b, 0x70},
    /* 1.4.1 SafeL2 canonical */
    {0x29, 0xfc, 0xb4, 0x3b, 0x46, 0x53, 0x1b, 0xca, 0x00, 0x3d,
     0xdc, 0x8f, 0xcb, 0x67, 0xff, 0xe9, 0x19, 0x00, 0xc7, 0x62},
    /* 1.4.1 SafeL2 zksync */
    {0x61, 0x0f, 0xca, 0x2e, 0x02, 0x79, 0xfa, 0x1f, 0x8c, 0x00,
     0xc8, 0xc2, 0xf7, 0x1d, 0xf5, 0x22, 0xad, 0x46, 0x93, 0x80},
    /* 1.5.0 SafeL2 canonical */
    {0xed, 0xd1, 0x60, 0xfe, 0xbb, 0xd9, 0x2e, 0x35, 0x0d, 0x4d,
     0x39, 0x8f, 0xb6, 0x36, 0x30, 0x2f, 0xcc, 0xd6, 0x7c, 0x7e},
    /* 1.3.0 CompatibilityFallbackHandler canonical */
    {0xf4, 0x8f, 0x2b, 0x2d, 0x2a, 0x53, 0x4e, 0x40, 0x24, 0x87,
     0xb3, 0xee, 0x7c, 0x18, 0xc3, 0x3a, 0xec, 0x0f, 0xe5, 0xe4},
    /* 1.3.0 CompatibilityFallbackHandler eip155 */
    {0x01, 0x70, 0x62, 0xa1, 0xde, 0x2f, 0xe6, 0xb9, 0x9b, 0xe3,
     0xd9, 0xd3, 0x78, 0x41, 0xfe, 0xd1, 0x9f, 0x57, 0x38, 0x04},
    /* 1.3.0 CompatibilityFallbackHandler zksync */
    {0x2f, 0x87, 0x0a, 0x80, 0x64, 0x7b, 0xbc, 0x55, 0x4f, 0x3a,
     0x0e, 0xbd, 0x09, 0x3f, 0x11, 0xb4, 0xd2, 0xa7, 0x49, 0x2a},
    /* 1.4.1 CompatibilityFallbackHandler canonical */
    {0xfd, 0x07, 0x32, 0xdc, 0x9e, 0x30, 0x3f, 0x09, 0xfc, 0xef,
     0x3a, 0x73, 0x88, 0xad, 0x10, 0xa8, 0x34, 0x59, 0xec, 0x99},
    /* 1.4.1 CompatibilityFallbackHandler zksync */
    {0x93, 0x01, 0xe9, 0x8d, 0xd3, 0x67, 0x13, 0x5f, 0x21, 0xbd,
     0xf6, 0x6f, 0x34, 0x2a, 0x24, 0x9c, 0x9d, 0x5f, 0x90, 0x69},
    /* 1.5.0 CompatibilityFallbackHandler canonical */
    {0x3e, 0xfc, 0xbb, 0x83, 0xa4, 0xa7, 0xaf, 0xcb, 0x4f, 0x68,
     0xd5, 0x01, 0xe2, 0xc2, 0x20, 0x3a, 0x38, 0xbe, 0x77, 0xf4},
    /* 1.4.1 Safe canonical (not a SafeL2 setup argument) */
    {0x41, 0x67, 0x5c, 0x09, 0x9f, 0x32, 0x34, 0x1b, 0xf8, 0x4b,
     0xfc, 0x53, 0x82, 0xaf, 0x53, 0x4d, 0xf5, 0xc7, 0x46, 0x1a},
};

static const uint16_t safe_contract_info[] = {
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x009),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x040),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x040),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x040),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x040),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MULTISEND, 0x7ff),
    SAFE_INFO(SAFE_LIB_MIGRATION, 0x7ff),
    SAFE_INFO(SAFE_LIB_MIGRATION, 0x040),
    SAFE_INFO(SAFE_LIB_MIGRATION, 0x7ff),
    SAFE_INFO(SAFE_LIB_TO_L2_SETUP, 0x7ff),
    SAFE_INFO(SAFE_LIB_TO_L2_SETUP, 0x040),
    SAFE_INFO(SAFE_LIB_TO_L2_SETUP, 0x7ff),
    SAFE_INFO(SAFE_LIB_TO_L2_MIGRATION, 0x7ff),
    SAFE_INFO(SAFE_LIB_TO_L2_MIGRATION, 0x040),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x7ff),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x7ff),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x040),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x7ff),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x040),
    SAFE_INFO(SAFE_ARG_L2_SINGLETON, 0x7ff),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x7ff),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x7ff),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x040),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x7ff),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x040),
    SAFE_INFO(SAFE_ARG_HANDLER, 0x7ff),
    SAFE_INFO(SAFE_ARG_SINGLETON, 0x7ff),
};
_Static_assert(sizeof(safe_contracts) / sizeof(safe_contracts[0]) ==
                   sizeof(safe_contract_info) / sizeof(safe_contract_info[0]),
               "one safe_contract_info row per safe_contracts address");

/* What `address` is on `chain`: SAFE_LIB_NONE unless pinned there. */
uint8_t safe_contract_on(const uint8_t* address, uint64_t chain) {
  uint16_t bit = 0;
  for (size_t i = 0; i < sizeof(safe_chains) / sizeof(safe_chains[0]); i++)
    if (safe_chains[i] == chain) bit = (uint16_t)(1u << i);
  if (!bit || !address) return SAFE_LIB_NONE;
  for (size_t i = 0; i < sizeof(safe_contracts) / sizeof(safe_contracts[0]);
       i++)
    if ((safe_contract_info[i] & bit) &&
        memcmp(address, safe_contracts[i], 20) == 0)
      return (uint8_t)(safe_contract_info[i] >> 12);
  return SAFE_LIB_NONE;
}

/* SafeMigration also has public getters. Only these four no-argument calls
 * change the singleton or its fallback handler. */
bool safe_migration_call(const uint8_t* data, size_t len) {
  static const uint8_t selectors[][4] = {
      {0x07, 0xf4, 0x64, 0xa4},  /* migrateL2Singleton() */
      {0x68, 0xcb, 0x3d, 0x94},  /* migrateL2WithFallbackHandler() */
      {0xf6, 0x68, 0x2a, 0xb0},  /* migrateSingleton() */
      {0xed, 0x00, 0x7f, 0xc6}}; /* migrateWithFallbackHandler() */
  if (len != 4) return false;
  for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++)
    if (memcmp(data, selectors[i], 4) == 0) return true;
  return false;
}

/* ABI word `n` of `data` after the selector is a pinned `kind`. */
static bool safe_arg_is(uint64_t chain, const uint8_t* data, size_t n,
                        uint8_t kind) {
  const uint8_t* w = data + 4 + 32 * n;
  for (size_t i = 0; i < 12; i++)
    if (w[i]) return false;
  return safe_contract_on(w + 12, chain) == kind;
}

/* For a known whole call, return its required pinned library. */
uint8_t safe_library_call(uint64_t chain, const uint8_t* data, size_t len) {
  if (safe_migration_call(data, len)) return SAFE_LIB_MIGRATION;
  if (len == 36 && memcmp(data, "\xfe\x51\xf6\x43", 4) == 0 &&
      safe_arg_is(chain, data, 0, SAFE_ARG_L2_SINGLETON))
    return SAFE_LIB_TO_L2_SETUP; /* setupToL2(address) */
  if (len == 36 && memcmp(data, "\xef\x26\x24\xae", 4) == 0 &&
      safe_arg_is(chain, data, 0, SAFE_ARG_L2_SINGLETON))
    return SAFE_LIB_TO_L2_MIGRATION; /* migrateToL2(address) */
  if (len == 68 && memcmp(data, "\xd9\xa2\x08\x12", 4) == 0 &&
      safe_arg_is(chain, data, 0, SAFE_ARG_L2_SINGLETON) &&
      safe_arg_is(chain, data, 1, SAFE_ARG_HANDLER))
    return SAFE_LIB_TO_L2_MIGRATION; /* migrateFromV111(address,address) */
  return 0;
}

static uint32_t be32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}

static bool zero(const uint8_t* p, size_t n) {
  while (n--)
    if (*p++) return false;
  return true;
}

/* All offsets and lengths in a 16 MB call fit easily. Reject the high
 * 224 bits before doing any arithmetic, including rounding up to a word. */
static uint32_t size_word(const uint8_t* word) {
  return zero(word, 28) ? be32(word + 28) : UINT32_MAX;
}

uint8_t safe_exec_words(const uint8_t selector[4]) {
  switch (be32(selector)) {
    case 0x6a761202:
      return 10;     /* execTransaction */
    case 0x468721a7: /* execTransactionFromModule */
    case 0x5229073f: /* ...ReturnData */
    case 0xee072baf:
      return 4;      /* Delay.executeNextTx */
    case 0x6928e74b: /* Roles v1, uint16 */
    case 0xb0c19912:
    case 0xc6fe8747: /* Roles v2, bytes32 */
    case 0x2b99e506:
      return 6;
    default:
      return 0;
  }
}

bool safe_exec_actor(const uint8_t selector[4]) {
  return safe_exec_words(selector) == 10;
}

static bool factory(const uint8_t* selector) {
  return be32(selector) == 0x1688f0b9 || be32(selector) == 0xec9e80bb;
}

static bool erc1155(const uint8_t selector[4]) {
  return !memcmp(selector, "\xf2\x42\x43\x2a", 4) ||
         !memcmp(selector, "\x2e\xb2\xc2\xd6", 4);
}

bool safe_wallet_call(const uint8_t* selector, uint32_t length,
                      size_t available) {
  /* Never switch away from the ordinary review on a partial selector. */
  if (available < 4 || length < 4) return false;
  if (erc1155(selector)) return true;
  /* An incomplete static head stays on the raw path, including the existing
   * operation-word warning. A direct MultiSend isn't a Safe execution. */
  uint8_t words = safe_exec_words(selector);
  const SafeActionKind kind = safe_fixed_selector(selector);
  return (words && length >= 36u + words * 32u) || factory(selector) ||
         kind == SAFE_APPROVE_HASH ||
         (kind == SAFE_COW_ORDER && length == 164) ||
         (kind >= SAFE_VAULT_DEPOSIT && kind <= SAFE_VAULT_REDEEM);
}

#define NEW_MODULE_LENGTH 324u

/* ModuleProxyFactory 1.2.0 (the same address on every chain):
 * deployModule(template, setUp(abi.encode(owner, avatar, target)), salt). */
static bool new_module(const SafeReviewFrame* f, const uint8_t* data,
                       uint32_t len) {
  static const uint8_t zodiac[20] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xad,
                                     0xdb, 0x49, 0x79, 0x5b, 0x0f, 0x9b, 0xa5,
                                     0xbc, 0x29, 0x8c, 0xdd, 0xa2, 0x36};
  return len == NEW_MODULE_LENGTH && be32(data) == 0xf1ab873c &&
         !memcmp(f->to, zodiac, 20) && zero(data + 4, 12) &&
         size_word(data + 36) == 96 && size_word(data + 100) == 164 &&
         be32(data + 132) == 0xa4f9edbf && size_word(data + 136) == 32 &&
         size_word(data + 168) == 96 && zero(data + 200, 12) &&
         zero(data + 232, 12) && zero(data + 264, 12) && zero(data + 296, 28);
}

/* The two transfers have five head words. The sixth word gives the
 * data length for a single transfer or the ID count for a batch. */
static bool item_data(SafeItems* t, uint32_t size, uint32_t room) {
  t->size = size;
  return size <= room && room - size < 32;
}

static bool item_head(SafeItems* t, const uint8_t* data, uint32_t len) {
  if (len < 196 || (len - 4) % 32 || !zero(data + 4, 12) ||
      !zero(data + 36, 12))
    return false;
  uint32_t n = size_word(data + 164);
  if (data[0] == 0xf2) {
    t->count = 1;
    memcpy(t->pair[0], data + 68, 64);
    return size_word(data + 132) == 160 && item_data(t, n, len - 196);
  }
  t->count = n;
  return len >= 260 && n <= (len - 260) / 64 && size_word(data + 68) == 160 &&
         size_word(data + 100) == 192 + 32 * n &&
         size_word(data + 132) == 224 + 64 * n;
}

/* Row order is the action kind. The address mask also checks uint160.
 * Dynamic Roles heads are checked here and the tails one word at a time. */
static const struct {
  uint8_t selector[4], words, addresses;
} calls[] = {
    {{0xa9, 0x05, 0x9c, 0xbb}, 2, 1}, /* transfer */
    {{0x23, 0xb8, 0x72, 0xdd}, 3, 3}, /* transferFrom */
    {{0x09, 0x5e, 0xa7, 0xb3}, 2, 1}, /* approve */
    {{0x39, 0x50, 0x93, 0x51}, 2, 1}, /* increaseAllowance */
    {{0xa4, 0x57, 0xc2, 0xd7}, 2, 1}, /* decreaseAllowance */
    {{0xd7, 0x3d, 0xd6, 0x23}, 2, 1}, /* increaseApproval */
    {{0x87, 0x51, 0x7c, 0x45},
     4,
     7}, /* Permit2: uint160 also has 12 zero bytes */
    {{0xa2, 0x2c, 0xb4, 0x65}, 2, 1}, /* setApprovalForAll */
    {{0x42, 0x84, 0x2e, 0x0e}, 3, 3}, /* safeTransferFrom */
    {{0xd0, 0xe3, 0x0d, 0xb0}, 0, 0}, /* deposit */
    {{0x2e, 0x1a, 0x7d, 0x4d}, 1, 0}, /* withdraw */
    {{0x0d, 0x58, 0x2f, 0x13}, 2, 1}, /* addOwnerWithThreshold */
    {{0xf8, 0xdc, 0x5d, 0xd9}, 3, 3}, /* removeOwner */
    {{0xe3, 0x18, 0xb5, 0x2b}, 3, 7}, /* swapOwner */
    {{0x69, 0x4e, 0x80, 0xc3}, 1, 0}, /* changeThreshold */
    {{0x61, 0x0b, 0x59, 0x25}, 1, 1}, /* enableModule */
    {{0xe0, 0x09, 0xcf, 0xde}, 2, 3}, /* disableModule */
    {{0xe1, 0x9a, 0x9d, 0xd9}, 1, 1}, /* setGuard */
    {{0xe0, 0x68, 0xdf, 0x37}, 1, 1}, /* setModuleGuard */
    {{0xf0, 0x8a, 0x03, 0x23}, 1, 1}, /* setFallbackHandler */
    {{0xd4, 0xd9, 0xbd, 0xcd}, 1, 0}, /* approveHash */
    {{0x33, 0x65, 0x58, 0x2c}, 2, 2}, /* setDomainVerifier */
    {{0xec, 0x6c, 0xb1, 0x3f}, 5, 0}, /* setPreSignature(bytes,bool) */
    {{0x6e, 0x55, 0x3f, 0x65}, 2, 2}, /* ERC-4626 deposit */
    {{0x94, 0xbf, 0x80, 0x4d}, 2, 2}, /* mint */
    {{0xb4, 0x60, 0xaf, 0x94}, 3, 6}, /* withdraw */
    {{0xba, 0x08, 0x76, 0x52}, 3, 6}, /* redeem */
    {{0x95, 0x7e, 0xd2, 0xb3}, 0, 1}, /* assignRoles */
    {{0x0c, 0x6c, 0x76, 0xb8}, 2, 2}, /* scopeTarget */
    {{0x7b, 0x0d, 0xa5, 0xb2}, 3, 2}, /* allowTarget */
    {{0x01, 0x72, 0xa4, 0x3a}, 2, 2}, /* revokeTarget */
    {{0xb3, 0xdd, 0x25, 0xc7}, 4, 2}, /* allowFunction */
    {{0x66, 0x52, 0x3f, 0x7d}, 3, 2}, /* revokeFunction */
    {{0x29, 0x16, 0xa9, 0xaf}, 3, 5}, /* setTransactionUnwrapper */
    {{0x94, 0x6d, 0x36, 0x4e}, 2, 1}, /* setDefaultRole */
    {{0xa8, 0xec, 0x43, 0xee}, 6, 0}, /* setAllowance */
    {{0x75, 0x08, 0xdd, 0x98}, 0, 2}, /* scopeFunction */
};
_Static_assert(sizeof(calls) / sizeof(calls[0]) ==
                   SAFE_SCOPE_FUNCTION - SAFE_TRANSFER + 1,
               "one row per fixed call");

SafeActionKind safe_fixed_selector(const uint8_t selector[4]) {
  /* decreaseApproval(address,uint256) uses the decreaseAllowance layout
   * and only reduces an allowance, even for a maximum-width amount. */
  if (!memcmp(selector, "\x66\x18\x84\x63", 4)) return SAFE_DECREASE;
  for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); ++i)
    if (!memcmp(selector, calls[i].selector, 4))
      return (SafeActionKind)(SAFE_TRANSFER + i);
  return SAFE_UNKNOWN;
}

uint8_t safe_vault_words(const uint8_t selector[4]) {
  SafeActionKind kind = safe_fixed_selector(selector);
  return kind >= SAFE_VAULT_DEPOSIT && kind <= SAFE_VAULT_REDEEM
             ? calls[kind - SAFE_TRANSFER].words
             : 0;
}

static SafeActionKind fixed_call(SafeReview* r, const SafeReviewFrame* f,
                                 const uint8_t* data, uint32_t len) {
  if (f->operation) {
    if (f->operation == 1) {
      const uint8_t lib = safe_library_call(r->chain, data, len);
      if (lib && lib == safe_contract_on(f->to, r->chain))
        return (SafeActionKind)(SAFE_MIGRATION + lib - SAFE_LIB_MIGRATION);
    }
    return SAFE_UNKNOWN;
  }
  if (!len)
    return !r->depth && zero(f->value, 32) && !memcmp(f->to, f->actor, 20)
               ? SAFE_CANCEL
               : SAFE_SEND;
  if (len < 4) return SAFE_UNKNOWN;
  if (erc1155(data))
    return item_head(&r->items, data, len) ? SAFE_ERC1155 : SAFE_UNKNOWN;
  if (new_module(f, data, len)) return SAFE_NEW_MODULE;
  const SafeActionKind kind = safe_fixed_selector(data);
  if (kind == SAFE_UNKNOWN) return kind;
  /* A Safe takes these from itself only, so to any other address they are an
   * unknown call. Zodiac modules also have enableModule, disableModule and
   * setGuard. Which Safe a module acts for is not known here. */
  if (f->from_safe && memcmp(f->to, f->actor, 20) &&
      ((kind >= SAFE_ADD_OWNER && kind <= SAFE_THRESHOLD) ||
       kind == SAFE_MODULE_GUARD || kind == SAFE_FALLBACK ||
       kind == SAFE_DOMAIN_VERIFIER))
    return SAFE_UNKNOWN;
  const unsigned i = kind - SAFE_TRANSFER;
  if (kind == SAFE_ASSIGN_ROLES) {
    if (len < 164) return SAFE_UNKNOWN;
    uint32_t n = size_word(data + 100);
    if (n > SAFE_MAX_ROLES || len != 164 + 64 * n ||
        size_word(data + 36) != 96 || size_word(data + 68) != 128 + 32 * n)
      return SAFE_UNKNOWN;
  } else if (kind == SAFE_SCOPE_FUNCTION) {
    if (len < 196 || size_word(data + 100) != 160 || size_word(data + 132) > 3)
      return SAFE_UNKNOWN;
  } else if (len != 4u + 32u * calls[i].words) {
    return SAFE_UNKNOWN;
  }
  const uint8_t* p = data + 4;
  for (uint8_t mask = calls[i].addresses; mask; mask >>= 1, p += 32)
    if ((mask & 1) && !zero(p, 12)) return SAFE_UNKNOWN;
  if (((kind == SAFE_ALLOW_FUNCTION || kind == SAFE_REVOKE_FUNCTION ||
        kind == SAFE_SCOPE_FUNCTION) &&
       !zero(data + 72, 28)) ||
      (kind == SAFE_UNWRAPPER && !zero(data + 40, 28)) ||
      (kind == SAFE_ALLOW_TARGET && size_word(data + 68) > 3) ||
      (kind == SAFE_ALLOW_FUNCTION && size_word(data + 100) > 3))
    return SAFE_UNKNOWN;
  if (kind == SAFE_ALLOWANCE)
    for (size_t j = 36; j < 196; j += 32)
      if (!zero(data + j, j < 132 ? 16 : 24)) return SAFE_UNKNOWN;
  /* GPv2Settlement has the same address on every supported chain. */
  static const uint8_t settlement[20] =
      "\x90\x08\xd1\x9f\x58\xaa\xbd\x9e\xd0\xd6\x09\x71\x56\x5a\xa8\x51\x05\x60"
      "\xab\x41";
  if (kind == SAFE_COW_ORDER &&
      (memcmp(f->to, settlement, sizeof(settlement)) ||
       size_word(data + 4) != 64 || size_word(data + 68) != 56 ||
       !zero(data + 156, 8)))
    return SAFE_UNKNOWN;
  if (((kind == SAFE_OPERATOR || kind == SAFE_COW_ORDER) &&
       size_word(data + 36) > 1) ||
      (kind == SAFE_PERMIT2 && !zero(data + 100, 26)) ||
      ((kind == SAFE_DEPOSIT || kind == SAFE_WITHDRAW) &&
       (!r->chain || !r->callbacks->known_token ||
        !r->callbacks->known_token(r->callbacks->ctx, f->to))))
    return SAFE_UNKNOWN;
  return kind;
}

/* Exactly one live prefix and one leaf hash, regardless of depth. stop is
 * the absolute end of the current interval. All intervals lie inside their
 * parent and are checked before reading a single byte of the interval. */
enum {
  SELECTOR,
  HEAD,
  PACKED,
  LEAF,
  PAD,
  SIGNATURE_LENGTH,
  SIGNATURES,
  DYNAMIC_WORD,
  FACTORY,
  OWNER,
  MODULE_LENGTH,
  MODULE_DATA,
  REMAINDER,
  END,
  DONE,
  FAILED
};

static void interval(SafeReview* r, uint8_t phase, uint32_t stop) {
  r->phase = phase;
  r->stop = stop;
  r->captured = 0;
}

static void start_call(SafeReview* r, const uint8_t* actor, const uint8_t* to,
                       const uint8_t* value, uint8_t operation, uint32_t len) {
  SafeReviewFrame* f = &r->frames[r->depth];
  f->actor = actor;
  memcpy(f->to, to, 20);
  memcpy(f->value, value, 32);
  f->operation = operation;
  f->start = r->pos;
  f->end = r->pos + len;
  f->first = r->actions;
  f->words = 0;
  if (!r->callbacks) r->plan.opaque[f->first] &= ~(1u << r->depth);
  interval(r, SELECTOR, r->pos + (len < 4 ? len : 4));
}

static bool safe_review_emit(SafeReview* r, const SafeReviewFrame* f,
                             SafeActionKind kind) {
  SafeAction a = {.kind = kind,
                  .actor = f->actor,
                  .to = f->to,
                  .value = f->value,
                  .operation = f->operation,
                  .index = f->first + 1u,
                  .depth = r->depth,
                  .words = f->words,
                  .from_safe = f->from_safe,
                  .too_deep = r->too_deep,
                  .data = r->head,
                  .length = f->end - f->start};
  if (kind == SAFE_SIGNATURES) {
    a.data = NULL;
    a.length = size_word(r->head);
  } else if (kind == SAFE_OWNER) {
    a.number = (r->pos - f->start - SAFE_CREATION_HEAD) / 32;
  } else if (kind == SAFE_CONFIGURATION) {
    a.number = r->pos - f->content_end;
    keccak_Final(&r->hash, a.hash);
  } else if (r->phase == REMAINDER) {
    a.index = 0;
    a.data = r->plan.prefix;
    a.too_deep = false;
    keccak_Final(r->whole, a.hash);
  } else {
    if (kind == SAFE_ASSIGN_ROLES || kind == SAFE_SCOPE_FUNCTION)
      a.rules = &r->rules;
    if (kind == SAFE_ERC1155) a.items = &r->items;
    if (kind == SAFE_ERC1155 || kind == SAFE_UNKNOWN ||
        kind == SAFE_SCOPE_FUNCTION || kind == SAFE_LIMITS_HIDDEN)
      keccak_Final(&r->hash, a.hash);
  }
  return r->callbacks->emit(r->callbacks->ctx, &a);
}

/* A wrapper may prove malformed only AFTER one or more of its children.
 * Roll back all their counts. On replay the (first action, depth) bit
 * prevents entering it at all, so its entire original data is hashed and
 * no speculative detail reaches the display. A fresh error on replay is
 * inconsistent with the first walk and cannot be signed. */
static bool opaque(SafeReview* r) {
  if (r->whole) {
    /* This is a format error, never a declined confirmation. No more
     * children, but every remaining byte must enter the whole-call hash. */
    r->depth = 0;
    interval(r, REMAINDER, r->plan.length);
    return true;
  }
  if (r->callbacks) return false;
  const SafeReviewFrame* f = &r->frames[r->depth];
  r->actions = f->first;
  r->plan.opaque[f->first] |= 1u << r->depth;
  interval(r, LEAF, f->end);
  return true;
}

/* The SafeTx operation comes after data. On walk one, a MultiSend can only
 * expand as a delegatecall, an exec only as CALL. Resolve this single guess
 * at finish. Nested operations are known before their data. */
static void select_head(SafeReview* r, SafeReviewFrame* f) {
  uint32_t len = f->end - f->start;
  if (len >= 4 &&
      (r->whole || !(r->plan.opaque[f->first] & (1u << r->depth)))) {
    const bool multi = be32(r->head) == 0x8d80ff0a;
    if (!r->callbacks && !r->depth) f->operation = multi;
    if (!f->operation && factory(r->head) && len >= SAFE_CREATION_HEAD) {
      r->phase = FACTORY;
      r->stop = f->start + SAFE_CREATION_HEAD;
      return;
    }
    if (multi && f->operation == 1 &&
        safe_contract_on(f->to, r->chain) == SAFE_LIB_MULTISEND)
      f->words = 1;
    else if (!f->operation)
      f->words = safe_exec_words(r->head);
  }
  r->too_deep = f->words && r->depth + 1u == SAFE_REVIEW_DEPTH;
  if (r->too_deep) f->words = 0;
  const uint32_t selector = len < 4 ? 0 : be32(r->head);
  const uint32_t need = f->words                 ? 36u + 32u * f->words
                        : selector == 0x957ed2b3 ? 132u
                        : selector == 0xf1ab873c ? NEW_MODULE_LENGTH
                                                 : 196u;
  r->phase = HEAD; /* keep selector */
  r->stop = f->start + (len < need ? len : need);
}

static bool wrapper(SafeReview* r, SafeReviewFrame* f) {
  const uint8_t* p = r->head + 4;
  const uint32_t head = f->words * 32u;
  const bool batch = f->words == 1;
  if (r->captured != 36 + head || size_word(p + (batch ? 0 : 64)) != head)
    return opaque(r);
  const uint32_t n = size_word(p + head);
  const uint32_t room = f->end - r->pos;
  if (n > room) return opaque(r);
  const uint32_t padded = (n + 31u) & ~31u;
  if (f->words == 10) {
    /* data followed immediately by signatures, offsets from after selector. */
    if (padded + 32 > room || size_word(p + 288) != head + 32 + padded ||
        !zero(p + 224, 12) || !zero(p + 256, 12))
      return opaque(r);
  } else if (padded != room)
    return opaque(r);
  if (batch) {
    if (n < 85) return opaque(r);
  } else {
    if (!zero(p, 12) || size_word(p + 96) > 1) return opaque(r);
    if (f->words == 6 &&
        (size_word(p + 160) > 1 ||
         ((r->head[0] == 0x69 || r->head[0] == 0xb0) && !zero(p + 128, 30))))
      return opaque(r);
  }
  if (r->callbacks && !safe_review_emit(r, f, SAFE_CONTAINER)) return false;
  if (batch) {
    f->content_end = r->pos + n;
    interval(r, PACKED, r->pos + 85);
  } else {
    f->content_end = r->pos + padded;
    r->depth++;
    start_call(r, f->to, p + 12, p + 32, p[127], n);
    r->frames[r->depth].from_safe = safe_exec_actor(r->head);
  }
  return true;
}

/* factory(singleton, setup(owners, threshold, to, data, handler, token,
 * payment, receiver), salt). The initializer is 4 mod 32, hence 28 outer
 * padding bytes in addition to the setup call's own data padding. */
static bool creation(SafeReview* r, SafeReviewFrame* f) {
  const uint8_t* p = r->head + 136;
  const uint32_t n = size_word(p + 256);
  const uint32_t threshold = size_word(p + 32);
  if (!zero(r->head + 4, 12) || size_word(r->head + 36) != 96 ||
      size_word(r->head + 100) != f->end - f->start - 160 ||
      be32(p - 4) != 0xb63e800d || size_word(p) != 256 || !threshold ||
      threshold > n || n > (f->end - r->pos) / 32 ||
      32 * n + 60 > f->end - r->pos || size_word(p + 96) != 288 + 32 * n ||
      !zero(p + 64, 12) || !zero(p + 128, 12) || !zero(p + 160, 12) ||
      !zero(p + 224, 12))
    return opaque(r);
  if (r->callbacks && !safe_review_emit(r, f, SAFE_CREATE)) return false;
  f->content_end = r->pos + 32 * n;
  interval(r, OWNER, r->pos + 32);
  r->captured = SAFE_CREATION_HEAD;
  return true;
}

/* Validate one dynamic word of an ERC-1155 transfer or permission.
 * A condition tuple must arrive at the
 * exact offset promised by the offsets array, immediately after the prior
 * tuple. Reuse each checked offset for that node's compare length. */
static bool dynamic_word(SafeReview* r, const SafeReviewFrame* f) {
  SafeRules* t = &r->rules;
  const uint8_t* w = r->head + 196;
  const uint32_t v = size_word(w);
  const uint32_t pos = r->pos - f->start - 32;
  if (r->kind == SAFE_ERC1155) {
    SafeItems* items = &r->items;
    if (r->head[0] == 0x2e) {
      const uint32_t i = (pos - 196) / 32, n = items->count;
      if (i == n) return v == n;
      if (i < 2 * n + 1) {
        const uint32_t index = i < n ? i : i - n - 1;
        if (index < SAFE_MAX_ITEMS) memcpy(items->pair[index][i > n], w, 32);
        return true;
      }
      if (i == 2 * n + 1) return item_data(items, v, f->end - r->pos);
    }
    const uint32_t pad = -items->size & 31;
    return r->pos < f->end || zero(w + 32 - pad, pad);
  }
  if (r->kind == SAFE_ASSIGN_ROLES) {
    uint32_t i = (pos - 132) / 32;
    if (i < t->count)
      memcpy(t->values + i * 32, w, 32);
    else if (i == t->count)
      return v == t->count;
    else {
      if (v > 1) return false;
      t->enabled[i - t->count - 1] = v;
    }
    return true; /* the header checked the exact extent of both arrays */
  }

  const uint32_t off = pos - 196;
  if (off < 32u * t->count) {
    if (v > UINT16_MAX) return false;
    t->nodes[off / 32].size = v;
    return true;
  }
  uint8_t i = t->index;
  if (i == t->count) return false;
  SafeCondition* c = &t->nodes[i];
  switch (t->part) {
    case 0: /* one root; parents precede children, in breadth-first order */
      if (c->size != off || (i ? v >= i || v < c[-1].parent : v != 0))
        return false;
      c->parent = v;
      c->depth = i ? t->nodes[v].depth + 1 : 0;
      break;
    case 1:
      if (v > 6) return false;
      c->type = v;
      break;
    case 2:
      if (v > UINT8_MAX) return false;
      c->op = v;
      break;
    case 3:
      if (v != 128) return false;
      break;
    case 4:
      if (v > sizeof(t->values) - t->used) return false;
      c->size = t->remaining = v;
      if (v) break;
      goto next;
    default: {
      const unsigned n = t->remaining < 32 ? t->remaining : 32;
      if (!zero(w + n, 32 - n)) return false;
      memcpy(t->values + t->used, w, n);
      t->used += n;
      t->remaining -= n;
      if (t->remaining) return true;
    next:
      t->part = 0;
      t->index++;
      return true;
    }
  }
  t->part++;
  return true;
}

static void dynamic_next(SafeReview* r) {
  interval(r, DYNAMIC_WORD, r->pos + 32);
  r->captured = 196;
}

static bool advance(SafeReview* r) {
  SafeReviewFrame* f = &r->frames[r->depth];
  switch (r->phase) {
    case SELECTOR:
      select_head(r, f);
      break;
    case HEAD:
      if (r->whole && !r->depth && r->captured >= sizeof(r->plan.prefix))
        memcpy(r->plan.prefix, r->head, sizeof(r->plan.prefix));
      if (f->words) return wrapper(r, f);
      if (r->callbacks) {
        keccak_256_Init(&r->hash);
        keccak_Update(&r->hash, r->head, r->captured);
        r->kind = fixed_call(r, f, r->head, f->end - f->start);
        if (r->kind == SAFE_ERC1155 && r->pos < f->end) {
          dynamic_next(r);
          break;
        }
        if (r->kind == SAFE_ASSIGN_ROLES || r->kind == SAFE_SCOPE_FUNCTION) {
          const uint32_t n = size_word(r->head + r->captured - 32);
          if (r->kind == SAFE_ASSIGN_ROLES ||
              (n && n <= SAFE_MAX_CONDITIONS && f->end - r->pos >= n * 192 &&
               (f->end - r->pos) % 32 == 0)) {
            r->rules.count = n;
            r->rules.index = r->rules.part = r->rules.used = 0;
            dynamic_next(r);
            break;
          }
          r->kind = SAFE_LIMITS_HIDDEN;
        }
      }
      interval(r, LEAF, f->end);
      break;
    case DYNAMIC_WORD:
      keccak_Update(&r->hash, r->head + 196, 32);
      if (!dynamic_word(r, f)) {
        r->kind =
            r->kind == SAFE_SCOPE_FUNCTION ? SAFE_LIMITS_HIDDEN : SAFE_UNKNOWN;
      } else if (r->pos < f->end) {
        dynamic_next(r);
        break;
      } else if (r->kind == SAFE_SCOPE_FUNCTION &&
                 r->rules.index != r->rules.count) {
        r->kind = SAFE_LIMITS_HIDDEN;
      }
      interval(r, LEAF, f->end);
      break;
    case FACTORY:
      if (r->whole && !r->depth)
        memcpy(r->plan.prefix, r->head, sizeof(r->plan.prefix));
      return creation(r, f);
    case OWNER:
      if (!zero(r->head + SAFE_CREATION_HEAD, 12)) return opaque(r);
      if (r->callbacks && !safe_review_emit(r, f, SAFE_OWNER)) return false;
      interval(r, r->pos < f->content_end ? OWNER : MODULE_LENGTH, r->pos + 32);
      r->captured = SAFE_CREATION_HEAD;
      break;
    case MODULE_LENGTH: {
      uint32_t n = size_word(r->head + SAFE_CREATION_HEAD);
      uint32_t room = f->end - r->pos;
      if (n > room || ((n + 31u) & ~31u) + 28 != room ||
          (n && zero(r->head + 212, 20)))
        return opaque(r);
      if (r->callbacks) keccak_256_Init(&r->hash);
      f->content_end = r->pos;
      interval(r, MODULE_DATA, r->pos + n);
      r->captured = SAFE_CREATION_HEAD;
      break;
    }
    case MODULE_DATA:
      if (r->callbacks && !safe_review_emit(r, f, SAFE_CONFIGURATION))
        return false;
      r->actions++;
      interval(r, PAD, f->end);
      break;
    case REMAINDER:
      if (!safe_review_emit(r, f, SAFE_UNKNOWN)) return false;
      r->phase = DONE;
      break;
    case LEAF:
      if (r->callbacks && !safe_review_emit(r, f, r->kind)) return false;
      r->actions++;
      interval(r, END, f->end);
      break;
    case PACKED: {
      const uint8_t* h = r->head;
      uint32_t n = size_word(h + 53);
      /* Some MultiSend versions redirect address zero to self. Never
       * describe that ambiguous target as a transfer to the zero address. */
      if (h[0] > 1 || zero(h + 1, 20) || n > f->content_end - r->pos)
        return opaque(r);
      r->depth++;
      start_call(r, f->actor, h + 1, h + 21, h[0], n);
      r->frames[r->depth].from_safe = f->from_safe;
      break;
    }
    case END:
      if (!r->depth) {
        r->phase = DONE;
        break;
      }
      f = &r->frames[--r->depth];
      if (f->words == 1 && r->pos < f->content_end) {
        if (r->actions == SAFE_REVIEW_MAX_ACTIONS) {
          r->depth = 0;
          r->plan.too_many = true;
          return opaque(r);
        }
        if (f->content_end - r->pos < 85) return opaque(r);
        interval(r, PACKED, r->pos + 85);
      } else {
        interval(r, PAD, f->words == 1 ? f->end : f->content_end);
      }
      break;
    case PAD:
      if (f->words == 10 && r->pos != f->end)
        interval(r, SIGNATURE_LENGTH, r->pos + 32);
      else
        interval(r, END, f->end);
      break;
    case SIGNATURE_LENGTH: {
      const uint32_t n = size_word(r->head);
      const uint32_t room = f->end - r->pos;
      if (n > room || ((n + 31u) & ~31u) != room) return opaque(r);
      interval(r, SIGNATURES, r->pos + n);
      break;
    }
    case SIGNATURES:
      if (r->callbacks && !safe_review_emit(r, f, SAFE_SIGNATURES))
        return false;
      interval(r, PAD, f->end);
      break;
    default:
      return false;
  }
  return true;
}

bool safe_review_begin(SafeReview* r, const SafeReviewCallbacks* cb,
                       uint64_t chain, const uint8_t safe[20],
                       const uint8_t to[20], const uint8_t value[32],
                       uint32_t length) {
  if (!r || !safe || !to || !value || length > 16000000u) return false;
  if (!cb) {
    memset(&r->plan, 0, sizeof(r->plan));
    r->plan.length = length;
  } else if (!cb->emit || !r->plan.count || length != r->plan.length) {
    return false;
  }
  r->callbacks = cb;
  r->whole = NULL;
  r->chain = chain;
  r->depth = r->actions = 0;
  r->pos = 0;
  start_call(r, safe, to, value, r->plan.operation, length);
  r->frames[0].from_safe = true;
  return true;
}

bool safe_review_call_begin(SafeReview* r, const SafeReviewCallbacks* cb,
                            uint64_t chain, const uint8_t to[20],
                            const uint8_t value[32], uint32_t length,
                            const uint8_t* initial, size_t size,
                            SHA3_CTX* whole) {
  if (!cb || !cb->emit || !whole || size > length ||
      !safe_review_begin(r, NULL, chain, to, to, value, length))
    return false;
  if (size == length)
    return safe_review_feed(r, initial, size) && safe_review_finish(r, 0) &&
           safe_review_begin(r, cb, chain, to, to, value, length);
  r->callbacks = cb;
  r->whole = whole;
  keccak_256_Init(whole);
  return true;
}

bool safe_review_feed(SafeReview* r, const uint8_t* bytes, size_t length) {
  if (!r || (!bytes && length) || r->phase >= DONE ||
      length > r->plan.length - r->pos)
    goto fail;
  if (r->whole && length) keccak_Update(r->whole, bytes, length);
  while (length || (r->phase != DONE && r->pos == r->stop)) {
    size_t n = r->stop - r->pos;
    if (n > length) n = length;
    if (n) {
      if (r->phase == PAD) {
        if (!zero(bytes, n) && !opaque(r)) goto fail;
      } else if (r->phase == LEAF || r->phase == MODULE_DATA) {
        if (r->callbacks) keccak_Update(&r->hash, bytes, n);
        if (r->phase == MODULE_DATA && r->captured < sizeof(r->head)) {
          size_t keep = sizeof(r->head) - r->captured;
          if (keep > n) keep = n;
          memcpy(r->head + r->captured, bytes, keep);
          r->captured += keep;
        }
      } else if (r->phase != SIGNATURES && r->phase != REMAINDER) {
        if (n > sizeof(r->head) - r->captured) goto fail;
        memcpy(r->head + r->captured, bytes, n);
        r->captured += n;
      }
      r->pos += n;
      bytes += n;
      length -= n;
    }
    if (r->pos == r->stop && !advance(r)) goto fail;
  }
  return true;
fail:
  if (r) r->phase = FAILED;
  return false;
}

bool safe_review_finish(SafeReview* r, uint8_t operation) {
  if (!r || r->pos != r->plan.length ||
      (r->phase != DONE && !safe_review_feed(r, NULL, 0)) || r->phase != DONE)
    return false;
  if (r->callbacks)
    return operation == r->plan.operation &&
           (r->whole || r->actions == r->plan.count);
  if (operation != r->frames[0].operation) r->plan.too_many = false;
  r->plan.operation = operation;
  r->plan.count = operation == r->frames[0].operation ? r->actions : 1;
  return true;
}

/* A smart-account call or one of two canonical batch layouts. The caller
 * holds the entire signed byte string. Validate the complete wrapper before
 * showing any leaf, then feed the same slices through the Safe reader. */
static bool account_calls(SafeReview* r, const uint8_t* sender,
                          const uint8_t* data, uint32_t len) {
  if (len < 132 || (len - 4) % 32) return false;
  const uint32_t sel = be32(data);
  const uint8_t *end = data + len, *base = data + 4, *cursor = base;
  const uint8_t *offsets = NULL, *to = NULL, *values = NULL;
  uint32_t n = 1;
  unsigned head = 96;
  switch (sel) {
    case 0x7bb37428: /* executeUserOp, Safe4337Module */
    case 0x541d63c8: /* executeUserOpWithErrorString */
      head = 128;
      break;
    case 0xb61d27f6: /* execute */
    case 0x67674a6f: /* executeUserOp(address,uint256,bytes) */
      break;
    case 0x34fcd5be: /* executeBatch((address,uint256,bytes)[]) */
      if (size_word(base) != 32) return false;
      n = size_word(base + 32);
      offsets = base + 64;
      break;
    case 0x47e1da2a: { /* executeBatch(address[],uint256[],bytes[]) */
      head = 0;
      n = size_word(base + 96);
      if (size_word(base) != 96 || n > SAFE_REVIEW_MAX_ACTIONS ||
          len < 196 + 32 * n || size_word(base + 32) != 128 + 32 * n)
        return false;
      to = base + 128;
      const uint8_t* amounts = to + 32 * n;
      const uint32_t m = size_word(amounts);
      if ((m && m != n) || len < 196 + 32 * (n + m) ||
          size_word(base + 64) != 160 + 32 * (n + m))
        return false;
      if (m) values = amounts + 32;
      offsets = amounts + 64 + 32 * m;
      if (size_word(offsets - 32) != n) return false;
      break;
    }
    default:
      return false;
  }
  if (offsets) {
    if (!n || n > SAFE_REVIEW_MAX_ACTIONS || (size_t)(end - offsets) < 32 * n)
      return false;
    cursor = offsets + 32 * n;
  }
  r->pos = r->actions = r->depth = 0;
  for (uint32_t i = 0; i < n; i++) {
    if (offsets && size_word(offsets + i * 32) != (size_t)(cursor - offsets))
      return false;
    const uint8_t* target = to ? to + 32 * i : cursor;
    if ((size_t)(end - cursor) < head + 32 || !zero(target, 12) ||
        (head && size_word(cursor + 64) != head))
      return false;
    const uint8_t* value = !to      ? cursor + 32
                           : values ? values + 32 * i
                                    : r->frames[0].value;
    const uint32_t op = head == 128 ? size_word(cursor + 96) : 0;
    cursor += head;
    const uint32_t size = size_word(cursor);
    cursor += 32;
    if (op > 1 || size > (size_t)(end - cursor) ||
        !zero(cursor + size, -size & 31u) ||
        r->actions == SAFE_REVIEW_MAX_ACTIONS)
      return false;
    /* A virtual parent keeps execute(self,0,empty) distinct from rejecting
     * a Safe nonce, and its operation is known before its child. */
    r->depth = 1;
    r->frames[0].content_end = r->pos + size;
    start_call(r, sender, target + 12, value, op, size);
    r->frames[1].from_safe = true; /* the account itself acts */
    if (!safe_review_feed(r, cursor, size) || r->plan.too_many) return false;
    cursor += (size + 31u) & ~31u;
  }
  return cursor == end;
}

bool safe_review_account(SafeReview* r, const SafeReviewCallbacks* cb,
                         uint64_t chain, const uint8_t sender[20],
                         const uint8_t* data, uint32_t len) {
  memset(r, 0, sizeof(*r));
  r->chain = chain;
  r->plan.length = len;
  if (!account_calls(r, sender, data, len)) return false;
  r->plan.count = r->actions;
  r->callbacks = cb;
  return account_calls(r, sender, data, len);
}
