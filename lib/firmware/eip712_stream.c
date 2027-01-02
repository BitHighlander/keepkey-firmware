/*
 * This file is part of the KeepKey project.
 *
 * Copyright (C) 2026 KeepKey
 *
 * Portions derived from OneKey firmware-classic1s
 * (legacy/firmware/ethereum_typed_data.h, commit 885e51d3), LGPL-3.0-or-later,
 * which itself carries the Trezor copyright chain (Alex Beregszaszi,
 * Pavol Rusnak, Jochen Hoenicke).
 *
 * Taken from that implementation: the encodeData rules, the leaf validation,
 * and the shape of the encodeType dependency closure.
 *
 * NOT taken from it: the memory design. OneKey declares a ~31 KB
 * TypedDataEnvelope on the stack and holds the whole schema; that is roughly
 * 1.8x this device's entire runtime SRAM. See eip712_stream.h for what
 * replaces it.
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

#include "keepkey/firmware/eip712_stream.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/util.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/erc7730_field.h"
#include "keepkey/firmware/erc7730_format.h"
#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/safe_review.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/bignum.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/sha3.h"

#define EIP712_QUEUE_BODY 96
/* Permit2's domain has exactly three members (name, chainId,
 * verifyingContract); a fourth proves it is not Permit2 and flushes. */
#define EIP712_QUEUE_SLOTS 3

/* Uniswap Permit2: one immutable deployment, the same address on every EVM
 * chain that uses the canonical CREATE2 factory. */
static const uint8_t EIP712_PERMIT2_ADDRESS[20] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xd4, 0x73, 0x03, 0x0f,
    0x11, 0x6d, 0xde, 0xe9, 0xf6, 0xb4, 0x3a, 0xc7, 0x8b, 0xa3};

typedef EthereumTypedDataStructAck_EthereumFieldType Eip712FieldType;
typedef EthereumTypedDataStructAck_EthereumDataType Eip712DataType;

static bool identifier_ok(const char* name, size_t max, bool colon) {
  if (!name) return false;
  size_t len = strlen(name);
  if (len == 0 || len + 1 > max) return false;
  char first = name[0];
  if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
        first == '_' || first == '$')) {
    return false;
  }
  for (size_t i = 1; i < len; i++) {
    char c = name[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '$' ||
          (colon && c == ':'))) {
      return false;
    }
  }
  return true;
}

bool eip712_identifier_ok(const char* name) {
  return identifier_ok(name, EIP712_MAX_MEMBER_NAME, false);
}

bool eip712_type_identifier_ok(const char* name) {
  return identifier_ok(name, EIP712_MAX_STRUCT_NAME, true);
}

/* encodeType spelling. Hashed into typeHash: a wrong character signs a
 * different document. Canonical only ("uint256", "bytes", "bytes32"). */
bool eip712_type_name(const Eip712FieldType* field, char* out, size_t out_len) {
  if (!field || !out || out_len == 0) return false;
  if (field->array_levels_count >
      sizeof(field->array_levels) / sizeof(field->array_levels[0]))
    return false;

  const char* base;
  char scratch[EIP712_MAX_TYPE_NAME];

  switch (field->data_type) {
    case EthereumTypedDataStructAck_EthereumDataType_UINT:
    case EthereumTypedDataStructAck_EthereumDataType_INT: {
      /* size is BYTES on the wire, spelled in BITS; only 1..32 is canonical. */
      if (!field->has_size || field->size < 1 || field->size > 32) return false;
      const char* stem =
          field->data_type == EthereumTypedDataStructAck_EthereumDataType_UINT
              ? "uint"
              : "int";
      snprintf(scratch, sizeof(scratch), "%s%u", stem,
               (unsigned)(field->size * 8));
      base = scratch;
      break;
    }
    case EthereumTypedDataStructAck_EthereumDataType_BYTES:
      if (field->has_size) {
        if (field->size < 1 || field->size > 32) return false;
        snprintf(scratch, sizeof(scratch), "bytes%u", (unsigned)field->size);
        base = scratch;
      } else {
        base = "bytes";
      }
      break;
    case EthereumTypedDataStructAck_EthereumDataType_STRING:
      base = "string";
      break;
    case EthereumTypedDataStructAck_EthereumDataType_BOOL:
      base = "bool";
      break;
    case EthereumTypedDataStructAck_EthereumDataType_ADDRESS:
      base = "address";
      break;
    case EthereumTypedDataStructAck_EthereumDataType_STRUCT:
      if (!field->has_struct_name ||
          !eip712_type_identifier_ok(field->struct_name))
        return false;
      base = field->struct_name;
      break;
    default:
      /* ARRAY is reserved: dimensions live in array_levels. */
      return false;
  }

  size_t len = strlen(base);
  if (len + 1 > out_len) return false;
  memcpy(out, base, len);
  out[len] = '\0';

  /* Dimensions in written order: int16[2][][4] is array_levels {2, 0, 4}. */
  for (size_t i = 0; i < field->array_levels_count; i++) {
    char dim[16];
    if (field->array_levels[i] == 0) {
      memcpy(dim, "[]", 3);
    } else {
      snprintf(dim, sizeof(dim), "[%u]", (unsigned)field->array_levels[i]);
    }
    size_t dim_len = strlen(dim);
    if (len + dim_len + 1 > out_len) return false;
    memcpy(out + len, dim, dim_len);
    len += dim_len;
    out[len] = '\0';
  }
  return true;
}

/* encodeData: every member is 32 bytes; atomics pad, dynamics hash. Structs
 * and arrays are folded by the walker before reaching here. */
static void write_rightpad32(const uint8_t* value, uint16_t value_len,
                             uint8_t out[32]) {
  memset(out, 0, 32);
  memcpy(out, value, value_len);
}

static void write_leftpad32(const uint8_t* value, uint16_t value_len,
                            bool is_signed, uint8_t out[32]) {
  /* Sign-extend a negative intN; everything else zero-extends. */
  if (is_signed && value_len > 0 && (value[0] & 0x80)) {
    memset(out, 0xFF, 32);
  } else {
    memset(out, 0x00, 32);
  }
  memcpy(out + (32 - value_len), value, value_len);
}

bool eip712_encode_leaf(const Eip712FieldType* field, const uint8_t* value,
                        uint16_t value_len, uint8_t out[32]) {
  if (!field || !out) return false;
  if (value_len > 32 &&
      field->data_type != EthereumTypedDataStructAck_EthereumDataType_STRING &&
      !(field->data_type == EthereumTypedDataStructAck_EthereumDataType_BYTES &&
        !field->has_size)) {
    /* Only dynamic forms may exceed a word; padders would truncate. */
    return false;
  }
  if (value_len > 0 && !value) return false;

  switch (field->data_type) {
    case EthereumTypedDataStructAck_EthereumDataType_BYTES:
      if (field->has_size) {
        write_rightpad32(value, value_len, out);
      } else {
        keccak_256(value, value_len, out);
      }
      return true;
    case EthereumTypedDataStructAck_EthereumDataType_STRING:
      keccak_256(value, value_len, out);
      return true;
    case EthereumTypedDataStructAck_EthereumDataType_INT:
      write_leftpad32(value, value_len, true, out);
      return true;
    case EthereumTypedDataStructAck_EthereumDataType_UINT:
    case EthereumTypedDataStructAck_EthereumDataType_BOOL:
    case EthereumTypedDataStructAck_EthereumDataType_ADDRESS:
      write_leftpad32(value, value_len, false, out);
      return true;
    default:
      return false;
  }
}

/* Leaf validation: runs before display AND encoding. Control bytes such as
 * a newline in a Snapshot vote's reason are valid: the review shows a single
 * space between words as a space and every other byte outside 0x21-0x7e as
 * \xNN, and a backslash as \\. Incremental, so a string sent in chunks is
 * checked by the same rules across chunk boundaries. */
static bool is_valid_utf8(const uint8_t* s, uint16_t len) {
  ConfirmUtf8 st = {0};
  return confirm_utf8_feed(&st, s, len) && st.need == 0;
}

bool eip712_validate_leaf(const Eip712FieldType* field, const uint8_t* value,
                          uint16_t value_len) {
  if (!field) return false;
  if (value_len > 0 && !value) return false;

  switch (field->data_type) {
    case EthereumTypedDataStructAck_EthereumDataType_BOOL:
      return value_len == 1 && (value[0] == 0 || value[0] == 1);
    case EthereumTypedDataStructAck_EthereumDataType_ADDRESS:
      return value_len == 20;
    case EthereumTypedDataStructAck_EthereumDataType_STRING:
      return is_valid_utf8(value, value_len);
    case EthereumTypedDataStructAck_EthereumDataType_BYTES:
      /* bytesN is exactly N, N in [1,32], rejected here as a validation error
       * rather than later as a Cancel. Dynamic bytes: any length we hold. */
      if (field->has_size)
        return field->size >= 1 && field->size <= 32 &&
               value_len == field->size;
      return value_len <= EIP712_MAX_LEAF;
    case EthereumTypedDataStructAck_EthereumDataType_UINT:
    case EthereumTypedDataStructAck_EthereumDataType_INT:
      /* Exactly the declared width, big endian: a short value would pad into
       * a different number. */
      if (!field->has_size || field->size < 1 || field->size > 32) return false;
      return value_len == field->size;
    default:
      return false;
  }
}

/* The facts' index of a domain member, 5 for a name they do not hold. */
static int domain_member_index(const char* member_name) {
  static const char* const members[] = {"name", "version", "salt", "chainId",
                                        "verifyingContract"};
  int index = 0;
  while (index < 5 && strcmp(member_name, members[index]) != 0) index++;
  return index;
}

bool eip712_domain_facts_observe(Eip712DomainFacts* facts,
                                 const char* member_name,
                                 const Eip712FieldType* field,
                                 const uint8_t* value, uint16_t value_len) {
  if (!facts || !member_name || !field || (!value && value_len != 0) ||
      !eip712_validate_leaf(field, value, value_len))
    return false;
  const int index = domain_member_index(member_name);
  if (index == 5) return true;
  const uint8_t bit = 1u << index;
  if ((facts->domain_present & bit) != 0) return false;
  facts->domain_present |= bit;

  const uint8_t type = field->data_type;
  if (index < 3) {
    if ((index < 2 &&
         type != EthereumTypedDataStructAck_EthereumDataType_STRING) ||
        (index == 2 &&
         (type != EthereumTypedDataStructAck_EthereumDataType_BYTES ||
          !field->has_size || field->size != 32))) {
      facts->domain_present |= EIP712_DOMAIN_UNBINDABLE;
      return true;
    }
    keccak_256(value, value_len, facts->domain_hashes[index]);
    return true;
  }
  if (index == 3) {
    size_t offset = 0;
    while (offset < value_len && value[offset] == 0) offset++;
    uint64_t chain_id = 0;
    if (type == EthereumTypedDataStructAck_EthereumDataType_UINT &&
        value_len - offset <= sizeof(facts->chain_id))
      for (size_t i = offset; i < value_len; i++)
        chain_id = (chain_id << 8) | value[i];
    /* 0 is also every value too wide for the facts, and every non-uint. */
    if (chain_id == 0) {
      facts->domain_present |= EIP712_DOMAIN_UNBINDABLE;
      return true;
    }
    facts->chain_id = chain_id;
    facts->has_chain_id = true;
    return true;
  }
  if (type != EthereumTypedDataStructAck_EthereumDataType_ADDRESS) {
    facts->domain_present |= EIP712_DOMAIN_UNBINDABLE;
    return true;
  }
  memcpy(facts->verifying_contract, value, sizeof(facts->verifying_contract));
  facts->has_verifying_contract = true;
  return true;
}

/* encodeType(S) = seg(S) || seg(D1) || ... with D1..Dn every struct S
 * transitively references, SORTED BY NAME (unsorted hashes a type string no
 * verifier reproduces). Segments stream into keccak; only names are held, each
 * once, and everything else refers to a struct by its index in the table. */

typedef struct {
  char names[EIP712_MAX_STRUCTS + 1][EIP712_MAX_STRUCT_NAME];
  uint8_t count;
} Eip712Names;

/* index[0] is the struct itself; the rest is its closure. */
typedef struct {
  uint8_t index[EIP712_MAX_STRUCTS];
  uint8_t count;
} Eip712Closure;

#define EIP712_NO_TYPE 0xFF

/* The index of `name`, added if new; EIP712_NO_TYPE if malformed or full. */
static uint8_t names_intern(Eip712Names* t, const char* name) {
  if (!eip712_type_identifier_ok(name)) return EIP712_NO_TYPE;
  for (uint8_t i = 0; i < t->count; i++) {
    if (strcmp(t->names[i], name) == 0) return i;
  }
  if (t->count >= EIP712_MAX_STRUCTS + 1) return EIP712_NO_TYPE;
  strlcpy(t->names[t->count], name, EIP712_MAX_STRUCT_NAME);
  return t->count++;
}

static bool closure_add(Eip712Closure* c, Eip712Names* t, const char* name) {
  const uint8_t index = names_intern(t, name);
  if (index == EIP712_NO_TYPE) return false;
  for (uint8_t i = 0; i < c->count; i++) {
    if (c->index[i] == index) return true;
  }
  if (c->count >= EIP712_MAX_STRUCTS) return false;
  c->index[c->count++] = index;
  return true;
}

/* Insertion sort index[start..count) by name; the one ordering rule for both
 * paths. */
static void sort_closure_tail(Eip712Closure* c, const Eip712Names* t,
                              uint8_t start) {
  for (uint8_t i = start + 1; i < c->count; i++) {
    const uint8_t key = c->index[i];
    int16_t j = (int16_t)i - 1;
    while (j >= (int16_t)start &&
           strcmp(t->names[c->index[j]], t->names[key]) > 0) {
      c->index[j + 1] = c->index[j];
      j--;
    }
    c->index[j + 1] = key;
  }
}

/* `name` followed by every struct it transitively references, sorted. Iterative
 * over the growing closure, so a cyclical schema terminates. */
static bool closure_collect(const char* name, Eip712StructLookup lookup,
                            void* ctx, Eip712Names* names, Eip712Closure* out) {
  memset(names, 0, sizeof(*names));
  memset(out, 0, sizeof(*out));
  if (!closure_add(out, names, name)) return false;

  for (uint8_t i = 0; i < out->count; i++) {
    const EthereumTypedDataStructAck* def =
        lookup(names->names[out->index[i]], ctx);
    if (!def) return false;
    for (size_t m = 0; m < def->members_count; m++) {
      const Eip712FieldType* ft = &def->members[m].type;
      if (ft->data_type != EthereumTypedDataStructAck_EthereumDataType_STRUCT)
        continue;
      if (!ft->has_struct_name) return false;
      if (!closure_add(out, names, ft->struct_name)) return false;
    }
  }

  /* The primary type leads and is not sorted with the rest. */
  sort_closure_tail(out, names, 1);
  return true;
}

/* Stream "Name(type1 name1,type2 name2,...)" into the hash. */
static bool hash_segment_from_ack(const char* name,
                                  const EthereumTypedDataStructAck* def,
                                  SHA3_CTX* hash) {
  if (!def || !eip712_type_identifier_ok(name)) return false;

  keccak_Update(hash, (const uint8_t*)name, strlen(name));
  keccak_Update(hash, (const uint8_t*)"(", 1);

  for (size_t m = 0; m < def->members_count; m++) {
    char type_name[EIP712_MAX_TYPE_NAME];
    if (!eip712_type_name(&def->members[m].type, type_name, sizeof(type_name)))
      return false;
    const char* member_name = def->members[m].name;
    if (!eip712_identifier_ok(member_name)) return false;
    for (size_t prior = 0; prior < m; prior++) {
      if (strcmp(member_name, def->members[prior].name) == 0) return false;
    }

    if (m > 0) keccak_Update(hash, (const uint8_t*)",", 1);
    keccak_Update(hash, (const uint8_t*)type_name, strlen(type_name));
    keccak_Update(hash, (const uint8_t*)" ", 1);
    keccak_Update(hash, (const uint8_t*)member_name, strlen(member_name));
  }

  keccak_Update(hash, (const uint8_t*)")", 1);
  return true;
}

static bool hash_type_segment(const char* name, Eip712StructLookup lookup,
                              void* ctx, SHA3_CTX* hash) {
  const EthereumTypedDataStructAck* def = lookup(name, ctx);
  return hash_segment_from_ack(name, def, hash);
}

bool eip712_type_hash(const char* name, Eip712StructLookup lookup, void* ctx,
                      uint8_t out[32]) {
  if (!name || !lookup || !out || !eip712_type_identifier_ok(name))
    return false;

  Eip712Names names;
  Eip712Closure closure;
  if (!closure_collect(name, lookup, ctx, &names, &closure)) return false;

  SHA3_CTX hash;
  keccak_256_Init(&hash);
  for (uint8_t i = 0; i < closure.count; i++) {
    if (!hash_type_segment(names.names[closure.index[i]], lookup, ctx, &hash))
      return false;
  }
  keccak_Final(&hash, out);
  return true;
}

/* Session state, all .bss: counts against the stack gap (_stack - _ebss must
 * stay >= 16,384 B). One SHA3_CTX: encodeType streams and frame folds never
 * overlap. */
typedef struct {
  /* Parent member name for review paths, at e712.labels + label_off; empty
   * for array elements. */
  uint8_t label_off;
  uint8_t slot_base;    /* first slot in the pool belonging to this frame */
  uint8_t member_count; /* members declared by the struct */
  bool is_array;
  /* Next member (or element) to absorb: a streamed array's length is uint16
   * on the wire. */
  uint16_t member_index;
  /* A struct frame never reads the array half and vice versa. */
  union {
    struct {
      uint8_t type_hash[32]; /* lives exactly as long as the frame */
      uint8_t type;          /* index into e712.types */
      bool have_type_hash;
      uint8_t safe_facts; /* a SafeTx's SAFE_*, read so far */
    } s;
    struct {
      uint32_t elem_size;
      uint32_t array_levels[4];
      uint16_t array_len;
      uint8_t elem_data_type;
      bool elem_has_size;
      uint8_t elem_type; /* index into e712.types, or EIP712_NO_TYPE */
      uint8_t levels_total;
      uint8_t level_index;
    } a;
  } u;
} Eip712Frame;

/* A `bytes` leaf calling multiSend(bytes), read a byte at a time so it spans
 * chunks: only the inner call in progress is kept. */
typedef struct {
  uint32_t left; /* packed bytes not yet read; the length word while read */
  uint32_t need; /* inner data bytes left; dataLength while read */
  uint16_t call; /* the inner call being read, from 1 */
  uint8_t phase; /* MS_* */
  uint8_t
      at; /* position in the word or header, or in the bounded data prefix */
  uint8_t seen;  /* MS_SEEN_* */
  uint8_t facts; /* MS_FACT_*, kept once the scan stops */
  uint8_t to[20];
} Eip712MultiSend;

enum { DOMAIN_RAW, DOMAIN_QUEUED, DOMAIN_PERMIT2 };

static struct {
  bool active;
  Eip712Wait waiting;

  uint32_t address_n[6];
  uint8_t address_n_count;
  char primary_type[EIP712_MAX_STRUCT_NAME];
  bool metamask_v4_compat;
  bool require_definition;
  bool definition_accepted;
  Eip712DomainFacts domain_facts;

  /* 0 = domain, 1 = message. */
  uint8_t root;
  uint8_t domain_separator[32];
  bool have_domain_separator;
  bool safe_message, binary;
  bool safe_schema; /* exact Safe domain and, once read, primary type */
  bool domain_value_confirmed;
  bool message_value_confirmed;

  Eip712Frame stack[EIP712_MAX_DEPTH];
  uint8_t depth;
  /* The labels of stack[1..depth), packed in stack order, each NUL-ended. */
  char labels[EIP712_MAX_PATH];

  uint8_t pool[EIP712_MAX_SLOTS][32];
  uint8_t slots_used;

  /* The outermost open array absorbs each element as it completes, so its
   * length costs no pool slots. A bare Keccak state: the bytes waiting for a
   * permutation are XORed in place, so no 136-byte block buffer is kept. */
  union {
    uint64_t array_sponge[25];
    /* SafeTx has ten atomic fields and no arrays. */
    struct {
      char body[1280], field[108], title[24];
      bool cancelled, invalid;
    } screen;
  };
  uint8_t array_sponge_bytes; /* absorbed since the last permutation */
  uint8_t array_owner;        /* 1 + stack index of that array, 0 = none */
  /* 1 + stack index of an array of fixed-size leaves nested inside it, whose
   * words go straight into the idle e712.hash: no slots either. */
  uint8_t hash_owner;

  /* 1 + the pool slot holding SafeTx.to, 0 = none: the token an embedded
   * approve() in SafeTx.data calls. Every pop clears it, so it never
   * outlives the frame that read it. */
  uint8_t safe_to_slot;

  SHA3_CTX hash;

  /* The one outstanding value request, stored compactly (not the wire
   * FieldType) to save .bss. */
  uint8_t pending_data_type;
  bool pending_has_size;
  uint32_t pending_size;
  char pending_name[EIP712_MAX_MEMBER_NAME];

  /* An array's LENGTH is in flight; its frame is not pushed yet. */
  bool want_array_len;
  uint32_t pending_declared_dim;

  /* A `bytes` or `string` value longer than EIP712_MAX_LEAF, arriving in
   * chunks hashed into e712.hash, idle while a value is read. A string is
   * read twice: counted and checked whole, then shown. */
  struct {
    uint32_t total;  /* 0 = none in flight */
    uint32_t offset; /* the next byte wanted */
    uint32_t parts;  /* screens of the whole value */
    uint32_t shown;  /* screens shown so far */
    bool showing;    /* false during a string's counting pass */
    ConfirmUtf8 utf8;
    uint8_t counted[32]; /* the counting pass's keccak */
  } chunk;

  uint8_t phase;
  /* Every struct named this session (the domain's and the message's), with
   * the schema first supplied for it: a repeated StructAck must match. */
  Eip712Names types;
  uint8_t schema_digest[EIP712_MAX_STRUCTS + 1][32];
  uint8_t schema_known; /* bit i: schema_digest[i] is set */

  /* Queue only a potential PermitSingle or an exact Safe domain. A
   * different primary type flushes every queued value before the message. */
  uint8_t domain_mode;
  uint8_t queued;
  union {
    struct {
      union {
        char queue[EIP712_QUEUE_SLOTS][EIP712_QUEUE_BODY];
        uint8_t approval_prefix[132];
      };
      Eip712MultiSend multisend;
      Eip712Permit2 p2;
    };
    /* Only live after the domain and primary type have both matched. */
    SafeReview safe;
  };

  /* EIP-2612 / DAI Permit with the canonical type hash (ERC20_PERMIT_*). An
   * unlimited one on a domain naming its token is signed after a warning
   * naming spender, token and deadline, on top of its UNLIMITED leaf. Its
   * spender and deadline are kept in p2.spender / p2.sig_deadline: a request
   * is a Permit or a PermitSingle, never both. */
  uint8_t erc20_permit;
  bool erc20_unlimited;
  uint8_t requested; /* types index of the outstanding StructRequest */
  Eip712Closure closure;
  uint8_t closure_index;

  /* SHOW_*: what this walk of the message shows. */
  uint8_t show_once;
  bool
      safe_data_covered; /* a signed embedded formatter must review this leaf */
  /* This walk's message values so far, leaves and array lengths in walk
   * order; the one being read is number leaf - 1. */
  uint16_t leaf;
  /* Bit i: message value i has been shown, by the first field walk or by a
   * definition field. The last walk shows every other one. */
  uint8_t leaf_shown[EIP712_SHOWN_LEAVES / 8];
  /* What the field walks hashed: the last walk must hash it too. */
  uint8_t reviewed_hash[32];
} e712;

/* A certified definition's walks of the message (one per field value, see
 * eip712_stream_resume_for_field) hash every leaf, but each message value is
 * shown once: a value a definition field shows, in that field's format; any
 * other, raw, in one last walk after the fields. Through 7.16 every walk
 * showed every leaf again (4.2x the screens of plain streaming). The first
 * field walk shows the walk's warnings, and any value too long for a field to
 * capture, which a raw field then points back to. */
#define SHOW_ALL 0   /* plain streaming, the domain, or no field walk */
#define SHOW_FIRST 1 /* the first field walk */
#define SHOW_NONE 2  /* every later field walk */
#define SHOW_REST 3  /* the last walk: the values no field showed */
#define SHOW_RAW 4   /* every value, after an inner call lowered the tier */

#define COUNT_SAFE 5 /* hash, validate containers and count leaves */
#define SHOW_SAFE 6  /* display and hash the same values again */

static bool native_safe(void) { return e712.show_once >= COUNT_SAFE; }

static bool leaf_bit(uint16_t i) {
  return e712.leaf_shown[i / 8] & (1u << (i % 8));
}

/* Whether this walk shows the message value being read. `first`: the first
 * field walk shows it (a warning, or a value too long to capture). Values
 * past EIP712_SHOWN_LEAVES are not tracked: the first field walk shows them
 * all, the last none. */
static bool leaf_shown_now(bool first) {
  const uint16_t i = (uint16_t)(e712.leaf - 1u);
  const bool tracked = e712.leaf != 0 && i < EIP712_SHOWN_LEAVES;
  switch (e712.show_once) {
    case SHOW_RAW:
    case SHOW_ALL:
      return true;
    case SHOW_FIRST:
      if (!tracked) return true;
      if (first) e712.leaf_shown[i / 8] |= (uint8_t)(1u << (i % 8));
      return first;
    case SHOW_REST:
      return tracked && !leaf_bit(i);
    default:
      return false;
  }
}

static bool value_shown(size_t len) {
  if (e712.safe_data_covered && e712.root == 1 && e712.depth == 1 &&
      strcmp(e712.pending_name, "data") == 0)
    return false;
  return leaf_shown_now(len > ERC7730_ABI_CAPTURE_MAX);
}

static bool warning_shown(void) {
  return e712.show_once == SHOW_ALL || e712.show_once == SHOW_FIRST ||
         e712.show_once == SHOW_SAFE;
}

#define ERC20_PERMIT_EIP2612 1
#define ERC20_PERMIT_DAI 2

_Static_assert(EIP712_MAX_STRUCTS + 1 <= 8, "schema_known is one byte");
_Static_assert(EIP712_MAX_STRUCTS + 1 < EIP712_NO_TYPE, "type index range");
_Static_assert(EIP712_MAX_PATH <= 256, "label_off is one byte");

static bool unbindable(void) {
  return (e712.domain_facts.domain_present & EIP712_DOMAIN_UNBINDABLE) != 0;
}

bool eip712_stream_domain_matches(uint8_t field, uint8_t literal_kind,
                                  const uint8_t* value, size_t length,
                                  bool require_absent) {
  if (!e712.have_domain_separator || unbindable() || field < 1 || field > 5 ||
      (!value && length != 0))
    return false;
  const Eip712DomainFacts* facts = &e712.domain_facts;
  if (field == 3) {
    if (require_absent) return !facts->has_chain_id;
    if (!facts->has_chain_id || literal_kind != 7 || length == 0 || length > 8)
      return false;
    uint64_t chain = 0;
    for (size_t i = 0; i < length; i++) chain = (chain << 8) | value[i];
    return chain == facts->chain_id;
  }
  if (field == 4) {
    if (require_absent) return !facts->has_verifying_contract;
    return facts->has_verifying_contract && literal_kind == 5 && length == 20 &&
           memcmp(value, facts->verifying_contract, 20) == 0;
  }
  const uint8_t index = field == 5 ? 2 : field - 1;
  const bool present = (facts->domain_present & (1u << index)) != 0;
  if (require_absent) return !present;
  if (!present || literal_kind != (field == 5 ? 3 : 4) ||
      (field == 5 && length != 32))
    return false;
  uint8_t digest[32];
  keccak_256(value, length, digest);
  const bool matches = memcmp(digest, facts->domain_hashes[index], 32) == 0;
  memzero(digest, sizeof(digest));
  return matches;
}

/* What the next StructAck is for. */
enum {
  PH_DISCOVER = 0, /* collecting the closure of the top frame's struct */
  PH_STREAM,       /* hashing encodeType segments in sorted order */
  PH_MEMBER,       /* fetching the top frame's current member type */
};

Eip712Wait eip712_stream_waiting(void) {
  return e712.active ? e712.waiting : EIP712_IDLE;
}

void eip712_stream_abort(void) { memzero(&e712, sizeof(e712)); }

/* Display: one review per leaf, from the SAME bytes about to be absorbed. The
 * body opens with the member's full path (the hashed names), so distinct
 * leaves never draw the same screen. Strings go through
 * erc7730_format_string(). An over-long value is shown in numbered parts, each
 * a required confirmation; confirm() never truncates. */
#define EIP712_BODY_MAX (BODY_CHAR_MAX - 1)

typedef enum {
  EIP712_LEAF_OK = 0,
  EIP712_LEAF_CANCELLED,
  EIP712_LEAF_INVALID,
} Eip712LeafResult;

typedef enum {
  EIP712_RENDER_TEXT,    /* already-rendered ASCII, split by character */
  EIP712_RENDER_HEX,     /* raw bytes as 0x hex */
  EIP712_RENDER_ESCAPED, /* raw string bytes through erc7730_format_string() */
} Eip712Render;

/* Render as much of value[offset..len) as fits `budget` characters. `first`:
 * value[0] is the value's first byte, which hex leads with "0x". */
static bool render_part(Eip712Render how, const uint8_t* value, size_t len,
                        size_t offset, bool first, char* out, size_t budget,
                        size_t* consumed) {
  const size_t left = len - offset;
  *consumed = 0;
  out[0] = '\0';
  if (how == EIP712_RENDER_HEX) {
    static const char digits[] = "0123456789abcdef";
    const size_t lead = first && offset == 0 ? 2 : 0;
    if (budget < lead + 2) return false;
    size_t n = (budget - lead) / 2;
    if (n > left) n = left;
    char* p = out;
    if (lead) {
      *p++ = '0';
      *p++ = 'x';
    }
    for (size_t i = 0; i < n; i++) {
      *p++ = digits[value[offset + i] >> 4];
      *p++ = digits[value[offset + i] & 0x0F];
    }
    *p = '\0';
    *consumed = n;
    return true;
  }
  if (left == 0) return true;
  if (how == EIP712_RENDER_TEXT) {
    const size_t n = left < budget ? left : budget;
    memcpy(out, value + offset, n);
    out[n] = '\0';
    *consumed = n;
    return true;
  }
  /* One byte escapes to <= 4 chars, so budget 4 always progresses. Bytes
   * escape independently, so this finds the longest fitting prefix. */
  if (budget < 4) return false;
  size_t lo = 1, hi = left < budget ? left : budget;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo + 1) / 2;
    if (erc7730_format_string(value + offset, mid, out, budget + 1)) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  if (!erc7730_format_string(value + offset, lo, out, budget + 1)) return false;
  *consumed = lo;
  return true;
}

/* Rendered whether or not `show`, so a hidden value is refused exactly when
 * a shown one would be. */
static Eip712LeafResult confirm_parts_if(bool show, const char* title,
                                         const char* path,
                                         const char* type_name,
                                         Eip712Render how, const uint8_t* value,
                                         size_t len) {
  char part[BODY_CHAR_MAX];
  size_t consumed = 0;
  const size_t fixed = strlen(path) + 1 + strlen(type_name) + 2;
  /* " (999/999)" is the widest part counter. */
  if (fixed + 10 + 8 > EIP712_BODY_MAX) return EIP712_LEAF_INVALID;

  if (!render_part(how, value, len, 0, true, part, EIP712_BODY_MAX - fixed,
                   &consumed))
    return EIP712_LEAF_INVALID;
  if (consumed == len)
    return !show || confirm(ButtonRequestType_ButtonRequest_Other, title,
                            "%s\n%s: %s", path, type_name, part)
               ? EIP712_LEAF_OK
               : EIP712_LEAF_CANCELLED;

  const size_t budget = EIP712_BODY_MAX - fixed - 10;
  size_t parts = 0;
  for (size_t offset = 0; offset < len; offset += consumed) {
    if (!render_part(how, value, len, offset, true, part, budget, &consumed) ||
        consumed == 0 || ++parts > 999)
      return EIP712_LEAF_INVALID;
  }
  size_t offset = 0;
  for (size_t i = 1; i <= parts; i++, offset += consumed) {
    if (!render_part(how, value, len, offset, true, part, budget, &consumed))
      return EIP712_LEAF_INVALID;
    if (show && !confirm(ButtonRequestType_ButtonRequest_Other, title,
                         "%s (%u/%u)\n%s: %s", path, (unsigned)i,
                         (unsigned)parts, type_name, part))
      return EIP712_LEAF_CANCELLED;
  }
  return EIP712_LEAF_OK;
}

static Eip712LeafResult confirm_parts(const char* title, const char* path,
                                      const char* type_name, Eip712Render how,
                                      const uint8_t* value, size_t len) {
  return confirm_parts_if(value_shown(len), title, path, type_name, how, value,
                          len);
}

/* The member's path from the root being walked: "amount", "from.wallet",
 * "to[1].wallet", "values[0][2]". */
static bool leaf_path(char* out, size_t out_size) {
  size_t used = 0;
  out[0] = '\0';
  for (uint8_t i = 1; i <= e712.depth; i++) {
    const bool leaf = i == e712.depth;
    const Eip712Frame* parent = &e712.stack[i - 1];
    const char* label =
        leaf ? e712.pending_name : e712.labels + e712.stack[i].label_off;
    int n;
    if (parent->is_array) {
      n = snprintf(out + used, out_size - used, "[%u]",
                   (unsigned)parent->member_index);
    } else {
      n = snprintf(out + used, out_size - used, "%s%s", used ? "." : "", label);
    }
    if (n < 0 || (size_t)n >= out_size - used) return false;
    used += (size_t)n;
  }
  return true;
}

bool eip712_render_integer(const Eip712FieldType* field, const uint8_t* value,
                           uint16_t len, char* out, size_t out_size) {
  uint8_t word[32];
  if (len == 0 || len > sizeof(word)) return false;
  memzero(word, sizeof(word));
  memcpy(word + sizeof(word) - len, value, len);
  const bool negative =
      field->data_type == EthereumTypedDataStructAck_EthereumDataType_INT &&
      (value[0] & 0x80);
  if (negative) {
    /* Two's-complement magnitude within the declared width. */
    for (size_t i = sizeof(word) - len; i < sizeof(word); i++)
      word[i] = (uint8_t)~word[i];
    for (size_t i = sizeof(word); i-- > sizeof(word) - len;)
      if (++word[i] != 0) break;
  }
  bignum256 amount;
  bn_read_be(word, &amount);
  const size_t written = bn_format(&amount, negative ? "-" : NULL, NULL, 0, 0,
                                   false, out, out_size);
  memzero(&amount, sizeof(amount));
  return written > 0;
}

/* The one-line text of a bool, address or integer leaf. */
static bool leaf_text(const Eip712FieldType* field, const uint8_t* value,
                      uint16_t len, char* text, size_t size) {
  switch (field->data_type) {
    case EthereumTypedDataStructAck_EthereumDataType_BOOL:
      strlcpy(text, value[0] ? "true" : "false", size);
      return true;
    case EthereumTypedDataStructAck_EthereumDataType_ADDRESS:
      text[0] = '0';
      text[1] = 'x';
      ethereum_address_checksum(value, text + 2, false, 0);
      return true;
    case EthereumTypedDataStructAck_EthereumDataType_UINT:
    case EthereumTypedDataStructAck_EthereumDataType_INT:
      return eip712_render_integer(field, value, len, text, size);
    default:
      return false;
  }
}

/* ERC-7730's threshold: a uint256 of 2^255 or more is UNLIMITED; a narrower
 * amount (Permit2's uint160) only at its maximum. */
bool eip712_amount_unlimited(const uint8_t* value, uint16_t len) {
  if (len == 32) return (value[0] & 0x80) != 0;
  for (uint16_t i = 0; i < len; i++)
    if (value[i] != 0xff) return false;
  return len > 0;
}

/* An unlimited permit (EIP-2612 or DAI on the domain's verifyingContract,
 * Permit2 on its token member) names that value on its own screen: the
 * type's maximum reads UNLIMITED, under a warning title. NULL otherwise. */
static const char* unlimited_permit_text(const Eip712FieldType* field,
                                         const uint8_t* value, uint16_t len) {
  if (e712.root != 1) return NULL;
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  if (f->is_array) return NULL;
  const char* name = e712.types.names[f->u.s.type];
  const char* member = e712.pending_name;
  if (field->data_type == EthereumTypedDataStructAck_EthereumDataType_BOOL)
    return strcmp(name, "Permit") == 0 && strcmp(member, "allowed") == 0 &&
                   value[0] == 1
               ? "UNLIMITED (allowed)"
               : NULL;
  if (field->data_type != EthereumTypedDataStructAck_EthereumDataType_UINT ||
      !((strcmp(name, "Permit") == 0 && strcmp(member, "value") == 0) ||
        ((strcmp(name, "PermitDetails") == 0 ||
          strcmp(name, "TokenPermissions") == 0) &&
         strcmp(member, "amount") == 0)))
    return NULL;
  return eip712_amount_unlimited(value, len) ? "UNLIMITED" : NULL;
}

/* Only a canonical EIP-2612 or DAI Permit on a domain naming its token
 * (verifyingContract) and chain can say whose allowance it is; any other
 * unlimited permit gets only its UNLIMITED leaf screen. */
static bool erc20_permit_reviewable(void) {
  return e712.erc20_permit != 0 && e712.depth == 1 &&
         e712.domain_facts.has_verifying_contract &&
         e712.domain_facts.has_chain_id;
}

/* The canonical type hash fixes every member and width. */
static void erc20_permit_capture(const uint8_t* v, uint16_t len) {
  const char* m = e712.pending_name;
  if (e712.depth != 1) return;
  if (strcmp(m, "spender") == 0 && len == 20) memcpy(e712.p2.spender, v, 20);
  if ((strcmp(m, "deadline") == 0 || strcmp(m, "expiry") == 0) && len == 32)
    memcpy(e712.p2.sig_deadline, v, 32);
}

/* Fixed and short: a wrapped title draws over the body, and a primary type
 * may fill a whole row. The final signing screen names the primary type. */
static const char* leaf_title(void) {
  return e712.root == 0 ? "EIP-712 Domain" : "EIP-712 Message";
}

/* ABI bytes needed to review a recognized allowance or operator call. */
static uint8_t embedded_approval_size(const uint8_t* data, size_t len) {
  if (len < 4) return 0;
  if (memcmp(data, "\x87\x51\x7c\x45", 4) == 0)
    return 132;                                   /* Permit2 approve */
  if (memcmp(data, "\x09\x5e\xa7\xb3", 4) == 0 || /* approve */
      memcmp(data, "\x39\x50\x93\x51", 4) == 0 || /* increaseAllowance */
      memcmp(data, "\xd7\x3d\xd6\x23", 4) == 0 || /* increaseApproval */
      memcmp(data, "\xa2\x2c\xb4\x65", 4) == 0)   /* setApprovalForAll */
    return 68;
  return 0;
}

/* The domain's chainId names addresses and tokens; 0 when it has none. */
static uint32_t domain_chain_id(void) {
  const uint64_t chain = e712.domain_facts.chain_id;
  return e712.domain_facts.has_chain_id && chain <= UINT32_MAX ? (uint32_t)chain
                                                               : 0;
}

/* True when the open frame is a SafeTx struct. */
static bool in_safe_tx(void) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  return !f->is_array && strcmp(e712.types.names[f->u.s.type], "SafeTx") == 0;
}

bool eip712_stream_cover_safe_data(void) {
  if (!e712.active || !e712.require_definition || !e712.definition_accepted ||
      e712.root != 1 || e712.depth != 1 || !in_safe_tx() ||
      strcmp(e712.pending_name, "data") != 0)
    return false;
  e712.safe_data_covered = true;
  return true;
}

bool eip712_stream_safe_data_covered(void) { return e712.safe_data_covered; }

#define EIP712_FIXED(name, text, digest) static const uint8_t name[32] = digest;
#include "keepkey/firmware/eip712_fixed.def"
#undef EIP712_FIXED

bool eip712_stream_safe_tx_type(const uint8_t hash[32]) {
  return memcmp(hash, k712_safe_tx_type, 32) == 0;
}

/* The open SafeTx's `to`, once read; NULL before then. */
static const uint8_t* safe_tx_to(void) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  const uint8_t to = e712.safe_to_slot;
  if (in_safe_tx() && to > f->slot_base && to <= f->slot_base + f->member_index)
    return e712.pool[to - 1] + 12;
  return NULL;
}

static uint64_t be_u64(const uint8_t* v, uint16_t len) {
  uint64_t out = 0;
  for (uint16_t i = 0; i < len; i++) out = (out << 8) | v[i];
  return out;
}

/* The same policy reads whole Safe data and the bounded prefix of each packed
 * call. A malformed approval is refused on every walk; its screen is drawn
 * once, on the walk that shows warnings. */
static Eip712LeafResult review_embedded_approval(const uint8_t* value,
                                                 size_t len,
                                                 const uint8_t* to) {
  const uint8_t size = embedded_approval_size(value, len);
  if (!size) return EIP712_LEAF_OK;
  static const uint8_t zero[32] = {0};
  if (len < size || memcmp(value + 4, zero, 12) != 0)
    return EIP712_LEAF_INVALID;
  const uint32_t cid = domain_chain_id();
  if (size == 132) {
    /* Permit2 approve(token, spender, uint160 amount, uint48 expiration). */
    if (memcmp(value + 36, zero, 12) || memcmp(value + 68, zero, 12) ||
        memcmp(value + 100, zero, 26))
      return EIP712_LEAF_INVALID;
    if (!warning_shown()) return EIP712_LEAF_OK;
    char token[43] = "0x", spender[43] = "0x", amount[60];
    ethereum_address_checksum(value + 16, token + 2, false, cid);
    ethereum_address_checksum(value + 48, spender + 2, false, cid);
    bignum256 number;
    bn_read_be(value + 68, &number);
    if (!bn_format(&number, NULL, NULL, 0, 0, false, amount, sizeof(amount)))
      return EIP712_LEAF_INVALID;
    const bool unlimited = eip712_amount_unlimited(value + 80, 20);
    /* Expiration 0 is stored as block.timestamp when this call runs, which
     * for a queued SafeTx may be long after it is signed. */
    char expires[40];
    const char* until = "the end of the block that executes it";
    uint64_t timestamp = be_u64(value + 126, 6);
    if (!to || memcmp(to, EIP712_PERMIT2_ADDRESS, 20))
      return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                     unlimited ? "UNLIMITED approve" : "approve",
                     "%s\n%s\n%s, %llu", token, spender, amount,
                     (unsigned long long)timestamp)
                 ? EIP712_LEAF_OK
                 : EIP712_LEAF_CANCELLED;
    if (timestamp) {
      eip712_format_utc(timestamp, expires, sizeof(expires));
      until = expires;
    }
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   unlimited ? "UNLIMITED approval" : "Permit2 approval",
                   "Token %s\nSpender %s\n%s%s until %s", token, spender,
                   unlimited ? "UNLIMITED" : amount,
                   unlimited ? "" : " base units", until)
               ? EIP712_LEAF_OK
               : EIP712_LEAF_CANCELLED;
  }
  if (value[0] == 0xa2) {
    if (memcmp(value + 36, zero, 31) || value[67] > 1)
      return EIP712_LEAF_INVALID;
    if (!warning_shown()) return EIP712_LEAF_OK;
    char operator_address[43] = "0x", collection[43] = "0x";
    ethereum_address_checksum(value + 16, operator_address + 2, false, cid);
    if (to) ethereum_address_checksum(to, collection + 2, false, cid);
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "Operator approval", "%s %s\nsetApprovalForAll %s",
                   value[67] ? "Authorize" : "Remove", operator_address,
                   to ? collection : "this contract")
               ? EIP712_LEAF_OK
               : EIP712_LEAF_CANCELLED;
  }
  if (!ethereum_allowanceAmountIsUnlimited(value + 36) || !warning_shown())
    return EIP712_LEAF_OK;
  /* `to` is e712.multisend.to itself (pointer identity) only for a call read
   * from inside a MultiSend batch, whose token is that call's own `to`. */
  if (to && to != e712.multisend.to)
    return ethereum_confirmUnlimitedApproval(cid, value + 16, to, true)
               ? EIP712_LEAF_OK
               : EIP712_LEAF_CANCELLED;
  char spender[43] = "0x";
  ethereum_address_checksum(value + 16, spender + 2, false, cid);
  if (to) { /* A CALL to MultiSendCallOnly spends the batch contract's funds. */
    char address[43] = "0x";
    const TokenType* token = tokenByChainAddress(cid, to);
    if (token == UnknownToken)
      ethereum_address_checksum(to, address + 2, false, cid);
    return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                   "UNLIMITED approval", "Allow %s to spend ALL %s", spender,
                   token == UnknownToken ? address : token->ticker + 1)
               ? EIP712_LEAF_OK
               : EIP712_LEAF_CANCELLED;
  }
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "UNLIMITED approval", "Allow %s to spend ALL %s tokens of %s",
                 spender, in_safe_tx() ? "the Safe's" : "your",
                 in_safe_tx() ? "the contract in 'to'" : "the contract called")
             ? EIP712_LEAF_OK
             : EIP712_LEAF_CANCELLED;
}

/* A delegatecall runs `target`'s code as the Safe: say so, naming it. */
static bool confirm_delegatecall(const char* title, const char* who,
                                 const uint8_t* target) {
  if (!warning_shown()) return true;
  char code[43] = "the contract in 'to'";
  if (target) {
    code[0] = '0';
    code[1] = 'x';
    ethereum_address_checksum(target, code + 2, false, domain_chain_id());
  }
  return confirm(ButtonRequestType_ButtonRequest_Other, title,
                 "%s gives %s your Safe's full authority. Not checked.", who,
                 code);
}

/* ... on the domain's chain. */
static uint8_t safe_contract(const uint8_t* address) {
  return safe_contract_on(address, domain_chain_id());
}

bool eip712_safe_setup_to_l2(uint64_t chain_id, const uint8_t to[20],
                             const uint8_t call[36]) {
  return to && call && safe_contract_on(to, chain_id) == SAFE_LIB_TO_L2_SETUP &&
         safe_library_call(chain_id, call, 36) == SAFE_LIB_TO_L2_SETUP;
}

/* A delegatecall to a Safe library the caller has cleared: say what it
 * does, calmly. False when declined, or when `lib` is no such library. */
static const char* library_action(uint8_t lib) {
  const char* what;
  switch (lib) {
    case SAFE_LIB_MIGRATION:
      what =
          "moves your Safe to Safe's standard contracts, with Safe's "
          "SafeMigration.";
      break;
    case SAFE_LIB_TO_L2_SETUP:
      what = "calls SafeToL2Setup: switches to SafeL2 only off Ethereum.";
      break;
    case SAFE_LIB_TO_L2_MIGRATION:
      what =
          "moves your Safe to Safe's SafeL2, with Safe's "
          "SafeToL2Migration.";
      break;
    default:
      return NULL;
  }
  return what;
}

static bool confirm_safe_library(uint8_t lib, const char* who) {
  const char* what = library_action(lib);
  return what &&
         (!warning_shown() || confirm(ButtonRequestType_ButtonRequest_Other,
                                      "Safe migration", "%s %s", who, what));
}

bool eip712_stream_safe_multisend(const uint8_t address[20],
                                  uint64_t chain_id) {
  return address && safe_contract_on(address, chain_id) == SAFE_LIB_MULTISEND;
}

/* ── Approves inside a MultiSend ──────────────────────────────────────
 * Safe's MultiSend and MultiSendCallOnly take multiSend(bytes transactions),
 * each call packed as operation(1) | to(20) | value(32) | dataLength(32) |
 * data. An approve(), increaseAllowance() or increaseApproval() of 2^255 or
 * more among them gets the top-level policy: a dirty spender word is
 * refused, and the UNLIMITED warning, naming the spender and the inner `to`
 * as the token, comes as soon as its 68 bytes are read. Matched by
 * selector, not address: the device cannot tell which contract SafeTx.to
 * is, and another contract with this selector costs at most an extra
 * warning.
 *
 * An inner delegatecall (operation 1) runs code the device does not read,
 * with the Safe's authority: it is warned about before its data. A
 * multiSend inside it is not scanned, since its target need not be
 * MultiSend.
 *
 * Only the canonical packing (MultiSend 1.1.1 on) is read: each operation
 * 0 or 1, each call inside `length`, `length` inside the value. Anything
 * else (v1.0.0's ABI words, a cut header, a call running past `length`, a
 * call to 0x0, which MultiSend 1.5.0 runs as the Safe itself) stops the scan
 * with the "Batch not checked" warning, before the bytes that follow; the bytes
 * themselves are then shown as any other value is. */
enum { MS_OFF, MS_SELECTOR, MS_OFFSET, MS_LENGTH, MS_HEADER, MS_DATA };
#define MS_HEADER_LEN 85
#define MS_SEEN_HUGE 1      /* dataLength exceeds 32 bits */
#define MS_SEEN_DELEGATE 2  /* this call's operation is 1 */
#define MS_SEEN_MIGRATION 4 /* four bytes of a pinned SafeMigration call */
#define MS_SEEN_TO 8        /* this call's `to` is not zero */
#define MS_FACT_CLEAN 1     /* read to its end, every call canonical */
#define MS_FACT_DELEGATE 2  /* some inner call is a delegatecall */

typedef enum {
  MS_SCAN_OK,
  MS_SCAN_CANCELLED,
  MS_SCAN_MALFORMED, /* an incomplete or noncanonical approval */
} MultisendScan;

/* Every leaf starts here, whole or chunked, before any of its bytes is fed. */
static bool domain_flush(void);

static bool safe_data(void) {
  return in_safe_tx() && !strcmp(e712.pending_name, "data");
}

static bool multisend_begin(const Eip712FieldType* field, const uint8_t* value,
                            size_t len) {
  memzero(&e712.multisend, sizeof(e712.multisend));
  if (field->data_type == EthereumTypedDataStructAck_EthereumDataType_BYTES &&
      !field->has_size && len >= 4 &&
      memcmp(value, "\x8d\x80\xff\x0a", 4) == 0) {
    if (e712.domain_mode == DOMAIN_QUEUED && !domain_flush()) return false;
    e712.multisend.phase = MS_SELECTOR;
  }
  return true;
}

static void multisend_phase(uint8_t phase) {
  e712.multisend.phase = phase;
  e712.multisend.at = 0;
}

/* The batch was read to its end. */
static MultisendScan multisend_done(void) {
  e712.multisend.facts |= MS_FACT_CLEAN;
  e712.multisend.phase = MS_OFF;
  return MS_SCAN_OK;
}

/* The scan stops here: said before any more of the bytes is shown. */
static MultisendScan multisend_unchecked(void) {
  e712.multisend.phase = MS_OFF;
  return !warning_shown() ||
                 confirm(ButtonRequestType_ButtonRequest_Other,
                         "Batch not checked",
                         "KeepKey could not read this batch's calls; approvals "
                         "inside it may not be shown.")
             ? MS_SCAN_OK
             : MS_SCAN_CANCELLED;
}

static MultisendScan confirm_batch_delegate(Eip712MultiSend* ms,
                                            bool migration) {
  char who[16];
  snprintf(who, sizeof(who), "Call #%u", (unsigned)ms->call);
  if (migration)
    return confirm_safe_library(SAFE_LIB_MIGRATION, who) ? MS_SCAN_OK
                                                         : MS_SCAN_CANCELLED;
  ms->facts |= MS_FACT_DELEGATE;
  return confirm_delegatecall("Delegatecall in batch", who, ms->to)
             ? MS_SCAN_OK
             : MS_SCAN_CANCELLED;
}

static MultisendScan multisend_byte(uint8_t b) {
  Eip712MultiSend* ms = &e712.multisend;
  const uint8_t at = ms->at++;
  switch (ms->phase) {
    case MS_SELECTOR:
      if (at == 3) multisend_phase(MS_OFFSET);
      return MS_SCAN_OK;
    case MS_OFFSET:
      if (b != (at == 31 ? 0x20 : 0)) return multisend_unchecked();
      if (at == 31) multisend_phase(MS_LENGTH);
      return MS_SCAN_OK;
    case MS_LENGTH:
      if (at < 28 && b != 0) return multisend_unchecked();
      ms->left = (ms->left << 8) | b;
      if (at == 31) {
        if (!ms->left) return multisend_done();
        multisend_phase(MS_HEADER);
      }
      return MS_SCAN_OK;
    case MS_HEADER:
      if (at == 0) {
        if (b > 1) return multisend_unchecked();
        ms->call++;
        ms->seen = b ? MS_SEEN_DELEGATE : 0;
      } else if (at <= 20) {
        ms->to[at - 1] = b;
        if (b) ms->seen |= MS_SEEN_TO;
      } else if (at >= 53 && at < 81) {
        if (b != 0) ms->seen |= MS_SEEN_HUGE;
      } else if (at >= 81) {
        ms->need = (ms->need << 8) | b;
      }
      ms->left--;
      if (at < MS_HEADER_LEN - 1)
        return ms->left ? MS_SCAN_OK : multisend_unchecked();
      /* A named `to`, and the call's data ending inside the batch. */
      if ((ms->seen & (MS_SEEN_HUGE | MS_SEEN_TO)) != MS_SEEN_TO ||
          ms->need > ms->left)
        return multisend_unchecked();
      if ((ms->seen & MS_SEEN_DELEGATE) && ms->need == 4 && e712.root == 1 &&
          e712.depth == 1 && e712.safe_schema &&
          safe_contract(safe_tx_to()) == SAFE_LIB_MULTISEND &&
          safe_contract(ms->to) == SAFE_LIB_MIGRATION) {
        ms->seen = MS_SEEN_MIGRATION;
      } else {
        if ((ms->seen & MS_SEEN_DELEGATE) &&
            confirm_batch_delegate(ms, false) != MS_SCAN_OK)
          return MS_SCAN_CANCELLED;
        ms->seen = 0;
      }
      multisend_phase(ms->need ? MS_DATA : MS_HEADER);
      return ms->left ? MS_SCAN_OK : multisend_done();
    default: { /* MS_DATA */
      MultisendScan result = MS_SCAN_OK;
      if (at < sizeof(e712.approval_prefix)) {
        e712.approval_prefix[at] = b;
        const size_t captured = at + 1u;
        if (at == 3 || at == 67 || at == 131) {
          const uint8_t size =
              embedded_approval_size(e712.approval_prefix, captured);
          if (at == 3 && size && ms->need < (uint32_t)size - 3u)
            return MS_SCAN_MALFORMED;
          if (captured == size) {
            const Eip712LeafResult approval = review_embedded_approval(
                e712.approval_prefix, captured, ms->to);
            if (approval == EIP712_LEAF_INVALID) return MS_SCAN_MALFORMED;
            if (approval == EIP712_LEAF_CANCELLED) return MS_SCAN_CANCELLED;
          }
          if (at == 3 && (ms->seen & MS_SEEN_MIGRATION))
            result = confirm_batch_delegate(
                ms, safe_migration_call(e712.approval_prefix, 4));
        }
      } else {
        ms->at = sizeof(e712.approval_prefix);
      }
      if (--ms->need == 0) multisend_phase(MS_HEADER);
      /* need <= left: the batch ends at a call's end. */
      if (--ms->left == 0) multisend_done();
      return result;
    }
  }
}

static MultisendScan multisend_feed(const uint8_t* bytes, size_t len) {
  for (size_t i = 0; i < len && e712.multisend.phase != MS_OFF; i++) {
    const MultisendScan step = multisend_byte(bytes[i]);
    if (step != MS_SCAN_OK) return step;
  }
  return MS_SCAN_OK;
}

/* ── A SafeTx delegatecall ────────────────────────────────────────────
 * operation 1 runs SafeTx.to's code as the Safe. In Safe's exact domain and
 * primary type, only Safe's own libraries,
 * at their deployed addresses on this chain, are read:
 *  - MultiSend: no screen when `data` is a multiSend the scan read to its
 *    end, with only identified migrations exempted in the batch;
 *  - SafeMigration: only one of its four migration selectors;
 *  - SafeToL2Setup, SafeToL2Migration: take the singleton (and fallback
 *    handler) from `data`, so the screen says what it does only when
 *    `data` is exactly that call with Safe's own deployments as arguments.
 * Anything else gets the full-authority warning, SignMessageLib too: the
 * message it signs is an opaque digest, which the Safe then accepts as its
 * EIP-1271 signature for any app. Decided when the last of
 * `to`, `operation` and `data` is read, in any order, or when the SafeTx
 * ends without one of them. */
#define SAFE_DELEGATE 1  /* operation is 1 */
#define SAFE_DATA 2      /* data has been read */
#define SAFE_UNCHECKED 4 /* data is not such a batch */
#define SAFE_TO 8        /* to has been read */
#define SAFE_DECIDED 128
/* Bits 4..6 hold the library identified by the data, independently of to. */
#define SAFE_LIBRARY_SHIFT 4

/* Decide once all three are read, or, `closing`, once the SafeTx ends.
 * False to stop. */
static bool safe_delegate_decide(uint8_t* facts, bool closing,
                                 const uint8_t* to) {
  const uint8_t read = SAFE_DELEGATE | SAFE_DATA | SAFE_TO;
  if (!(*facts & SAFE_DELEGATE) || (*facts & SAFE_DECIDED)) return true;
  if ((*facts & read) != read && !closing) return true;
  *facts |= SAFE_DECIDED;
  if ((*facts & read) == read && e712.safe_schema && e712.depth == 1) {
    const uint8_t lib = safe_contract(to);
    if (lib == SAFE_LIB_MULTISEND && !(*facts & SAFE_UNCHECKED)) return true;
    if (lib && lib == ((*facts & ~SAFE_DECIDED) >> SAFE_LIBRARY_SHIFT))
      return confirm_safe_library(lib, "SafeTx");
  }
  return confirm_delegatecall("Delegatecall", "SafeTx", to);
}

/* After this SafeTx leaf's own checks, before its screen. `whole` is false
 * for the last chunk of a longer value. False to stop. */
static bool safe_delegate_approved(const Eip712FieldType* field,
                                   const uint8_t* value, size_t len,
                                   bool whole) {
  if (e712.root != 1 || !in_safe_tx()) return true;
  uint8_t* facts = &e712.stack[e712.depth - 1].u.s.safe_facts;
  const uint8_t* to = safe_tx_to();
  if (field->data_type == EthereumTypedDataStructAck_EthereumDataType_BYTES &&
      strcmp(e712.pending_name, "data") == 0) {
    *facts |= SAFE_DATA;
    if ((e712.multisend.facts & (MS_FACT_CLEAN | MS_FACT_DELEGATE)) !=
        MS_FACT_CLEAN)
      *facts |= SAFE_UNCHECKED;
    if (whole && !field->has_size)
      *facts |= safe_library_call(domain_chain_id(), value, len)
                << SAFE_LIBRARY_SHIFT;
  } else if (field->data_type ==
                 EthereumTypedDataStructAck_EthereumDataType_ADDRESS &&
             strcmp(e712.pending_name, "to") == 0) {
    *facts |= SAFE_TO;
    to = value;
  } else if (field->data_type ==
                 EthereumTypedDataStructAck_EthereumDataType_UINT &&
             strcmp(e712.pending_name, "operation") == 0 && len > 0 &&
             value[len - 1] == 1) {
    for (size_t i = 0; i + 1 < len; i++)
      if (value[i] != 0) return true;
    *facts |= SAFE_DELEGATE;
  }
  return safe_delegate_decide(facts, false, to);
}

/* Safe's own SafeTx (its exact type) sends `value` of the chain's coin: shown
 * in that coin, or in wei where the chain's coin has no name here. */
static bool safe_tx_native_value(const Eip712FieldType* field,
                                 const uint8_t* value, uint16_t len, char* text,
                                 size_t size) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  if (e712.root != 1 || !in_safe_tx() || !f->u.s.have_type_hash ||
      field->data_type != EthereumTypedDataStructAck_EthereumDataType_UINT ||
      len != 32 || strcmp(e712.pending_name, "value") != 0 ||
      !eip712_stream_safe_tx_type(f->u.s.type_hash))
    return false;
  bignum256 amount;
  bn_read_be(value, &amount);
  return ethereumFormatNativeAmount(&amount, domain_chain_id(), text,
                                    (int)size);
}

static Eip712LeafResult eip712_confirm_leaf(const Eip712FieldType* field,
                                            const uint8_t* value,
                                            uint16_t len) {
  char type_name[EIP712_MAX_TYPE_NAME];
  char path[EIP712_MAX_PATH];
  char text[96]; /* A full uint256, decimal point and native asset suffix. */
  if (!eip712_type_name(field, type_name, sizeof(type_name)) ||
      !leaf_path(path, sizeof(path)))
    return EIP712_LEAF_INVALID;
  const char* title = leaf_title();
  const char* unlimited = unlimited_permit_text(field, value, len);
  if (unlimited && e712.show_once != SHOW_RAW) {
    /* Warn on the first walk. The raw walk still needs the signed value. */
    return confirm_parts_if(leaf_shown_now(true), "UNLIMITED approval", path,
                            type_name, EIP712_RENDER_TEXT,
                            (const uint8_t*)unlimited, strlen(unlimited));
  }

  switch (field->data_type) {
    case EthereumTypedDataStructAck_EthereumDataType_STRING:
      return confirm_parts(title, path, type_name, EIP712_RENDER_ESCAPED, value,
                           len);
    case EthereumTypedDataStructAck_EthereumDataType_BYTES:
      return confirm_parts(title, path, type_name, EIP712_RENDER_HEX, value,
                           len);
    default:
      if (!safe_tx_native_value(field, value, len, text, sizeof(text)) &&
          !leaf_text(field, value, len, text, sizeof(text)))
        return EIP712_LEAF_INVALID;
      return confirm_parts(title, path, type_name, EIP712_RENDER_TEXT,
                           (const uint8_t*)text, strlen(text));
  }
}

/* Leaf types omit array dimensions and enclosing struct names. Show each
 * declared container type before its values so schema substitutions cannot
 * produce identical approvals. `arr` is staged, so leaf_path ends at it. */
static Eip712LeafResult eip712_confirm_array(const Eip712Frame* arr,
                                             uint16_t count) {
  Eip712FieldType type;
  char type_name[EIP712_MAX_TYPE_NAME];
  char path[EIP712_MAX_PATH];
  memzero(&type, sizeof(type));
  type.data_type = (Eip712DataType)arr->u.a.elem_data_type;
  type.has_size = arr->u.a.elem_has_size;
  type.size = arr->u.a.elem_size;
  if (arr->u.a.elem_type != EIP712_NO_TYPE) {
    type.has_struct_name = true;
    strlcpy(type.struct_name, e712.types.names[arr->u.a.elem_type],
            sizeof(type.struct_name));
  }
  /* This level's type keeps its inner dimensions; the outermost is last. */
  type.array_levels_count = arr->u.a.levels_total - arr->u.a.level_index;
  memcpy(type.array_levels, arr->u.a.array_levels,
         type.array_levels_count * sizeof(type.array_levels[0]));
  if (!eip712_type_name(&type, type_name, sizeof(type_name)) ||
      !leaf_path(path, sizeof(path)))
    return EIP712_LEAF_INVALID;
  char count_text[20];
  snprintf(count_text, sizeof(count_text), "%u items", (unsigned)count);
  return confirm_parts(leaf_title(), path, type_name, EIP712_RENDER_TEXT,
                       (const uint8_t*)count_text, strlen(count_text));
}

static Eip712LeafResult eip712_confirm_struct(const Eip712FieldType* field) {
  char type_name[EIP712_MAX_TYPE_NAME];
  char path[EIP712_MAX_PATH];
  if (!eip712_type_name(field, type_name, sizeof(type_name)) ||
      !leaf_path(path, sizeof(path)))
    return EIP712_LEAF_INVALID;
  static const char structure[] = "struct";
  /* Only a trusted definition binds every struct type. A raw rewalk after
   * a downgrade must disclose nested type names just like plain streaming. */
  return confirm_parts_if(
      e712.show_once == SHOW_ALL || e712.show_once == SHOW_RAW, "EIP-712 type",
      path, type_name, EIP712_RENDER_TEXT, (const uint8_t*)structure,
      sizeof(structure) - 1);
}

/* The walk: each function emits one request and returns, or finishes; the
 * next Ack resumes the machine. */

static Eip712Next next_step;

const Eip712Next* eip712_stream_next(void) { return &next_step; }

static void fail(const char* why) {
  bool was_active = e712.active;
  eip712_stream_abort();
  (void)was_active;
  memzero(&next_step, sizeof(next_step));
  next_step.kind = EIP712_REQ_FAIL;
  next_step.error = why;
}

/* What a handler returns after a step that cannot report its own failure:
 * false once a failure or a cancel is staged, when the session is gone. */
static bool walk_continues(void) {
  return next_step.kind != EIP712_REQ_FAIL &&
         next_step.kind != EIP712_REQ_CANCELLED;
}

/* True when the user approved the screen; otherwise the walk has ended. */
static bool review_approved(Eip712LeafResult shown) {
  if (shown == EIP712_LEAF_INVALID) {
    fail("EIP-712 value cannot be displayed");
    return false;
  }
  if (shown != EIP712_LEAF_OK) {
    eip712_stream_abort();
    memzero(&next_step, sizeof(next_step));
    next_step.kind = EIP712_REQ_CANCELLED;
    return false;
  }
  if (e712.root == 1) {
    e712.message_value_confirmed = true;
  } else {
    e712.domain_value_confirmed = true;
  }
  return true;
}

/* ---- Permit2: described in words (SRS-7.16 §3.7) ---------------------- */

/* Show the queued domain screens in order. A decline cancels the walk. */
static bool domain_flush(void) {
  const uint8_t n = e712.queued;
  e712.domain_mode = DOMAIN_RAW;
  e712.queued = 0;
  for (uint8_t i = 0; i < n; i++) {
    if (!confirm(ButtonRequestType_ButtonRequest_Other, "EIP-712 Domain", "%s",
                 e712.queue[i]))
      return review_approved(EIP712_LEAF_CANCELLED);
    e712.domain_value_confirmed = true;
  }
  memzero(e712.queue, sizeof(e712.queue));
  return true;
}

/* Queue the exact one-screen body eip712_confirm_leaf() would show. False if
 * it does not fit a slot; the caller then flushes and shows it normally. */
static bool domain_queue_leaf(const Eip712FieldType* field,
                              const uint8_t* value, uint16_t len) {
  char type_name[EIP712_MAX_TYPE_NAME];
  char path[EIP712_MAX_PATH];
  char text[EIP712_QUEUE_BODY];
  if (e712.queued >= EIP712_QUEUE_SLOTS ||
      !eip712_type_name(field, type_name, sizeof(type_name)) ||
      !leaf_path(path, sizeof(path)))
    return false;
  if (field->data_type == EthereumTypedDataStructAck_EthereumDataType_STRING
          ? !erc7730_format_string(value, len, text, sizeof(text))
          : !leaf_text(field, value, len, text, sizeof(text)))
    return false;
  const int n = snprintf(e712.queue[e712.queued], EIP712_QUEUE_BODY,
                         "%s\n%s: %s", path, type_name, text);
  if (n < 0 || n >= EIP712_QUEUE_BODY) return false;
  e712.queued++;
  return true;
}

/* The domain Permit2 itself verifies against: name "Permit2", the chain, the
 * Permit2 contract, and nothing else. */
static bool permit2_domain_ok(const uint8_t domain_type_hash[32]) {
  const Eip712DomainFacts* f = &e712.domain_facts;
  return f->has_chain_id && f->has_verifying_contract &&
         memcmp(f->verifying_contract, EIP712_PERMIT2_ADDRESS, 20) == 0 &&
         f->domain_present == (0x01 | 0x08 | 0x10) &&
         memcmp(f->domain_hashes[0], k712_permit2_name, 32) == 0 &&
         memcmp(domain_type_hash, k712_permit2_domain, 32) == 0;
}

static bool permit2_type_ok(void) {
  return e712.domain_facts.has_primary_type_hash &&
         memcmp(e712.domain_facts.primary_type_hash, k712_permit2_single, 32) ==
             0;
}

/* The canonical type hash fixes every member and width, so each leaf lands
 * in exactly one field. */
static void permit2_capture(const uint8_t* v, uint16_t len) {
  const char* s = e712.types.names[e712.stack[e712.depth - 1].u.s.type];
  const char* m = e712.pending_name;
  Eip712Permit2* p = &e712.p2;
  if (strcmp(s, "PermitDetails") == 0) {
    if (strcmp(m, "token") == 0) memcpy(p->token, v, 20);
    if (strcmp(m, "amount") == 0) memcpy(p->amount + 20 - len, v, len);
    if (strcmp(m, "expiration") == 0) p->expiration = be_u64(v, len);
    if (strcmp(m, "nonce") == 0) p->nonce = be_u64(v, len);
  } else {
    if (strcmp(m, "spender") == 0) memcpy(p->spender, v, 20);
    if (strcmp(m, "sigDeadline") == 0)
      memcpy(p->sig_deadline + 32 - len, v, len);
  }
}

void eip712_format_utc(uint64_t t, char* out, size_t len) {
  if (t > 253402300799ULL) { /* past 9999-12-31 */
    snprintf(out, len, "Unix time %llu", (unsigned long long)t);
    return;
  }
  unsigned y, m, d;
  erc7730_civil_from_days(t / 86400, &y, &m, &d);
  const uint32_t rem = (uint32_t)(t % 86400);
  snprintf(out, len, "%04u-%02u-%02u %02u:%02u UTC", y, m, d,
           (unsigned)(rem / 3600), (unsigned)(rem % 3600 / 60));
}

typedef struct {
  const char* symbol;
  uint8_t decimals;
  bool certified; /* from the host's KeepKey-certified token identity */
} PermitToken;

/* The firmware table first, else the KeepKey-certified identity sent for
 * this request (the caller bound it to this chain), only if it names this
 * very token. Neither: no symbol and no decimals are ever guessed. */
static bool permit_token(uint64_t chain_id, const uint8_t token[20],
                         const MetadataToken* identity, PermitToken* out) {
  if (chain_id <= UINT32_MAX) {
    const TokenType* t = tokenByChainAddress((uint32_t)chain_id, token);
    if (t != UnknownToken) {
      out->symbol = t->ticker + 1;
      out->decimals = t->decimals;
      out->certified = false;
      return true;
    }
  }
  if (identity && memcmp(identity->address, token, 20) == 0) {
    out->symbol = identity->symbol;
    out->decimals = identity->decimals;
    out->certified = true;
    return true;
  }
  return false;
}

/* Exact, never rounded. A max uint160 is the unlimited allowance. */
static bool permit2_amount(const Eip712Permit2* p, const PermitToken* t,
                           char* out, size_t len) {
  if (eip712_amount_unlimited(p->amount, 20)) {
    snprintf(out, len, "UNLIMITED %s", t ? t->symbol : "of this token");
    return true;
  }
  uint8_t word[32] = {0};
  memcpy(word + 12, p->amount, 20);
  bignum256 amount;
  bn_read_be(word, &amount);
  char suffix[16] = "";
  if (t) snprintf(suffix, sizeof(suffix), " %s", t->symbol);
  const size_t n = bn_format(&amount, NULL, t ? suffix : " base units",
                             t ? t->decimals : 0, 0, false, out, len);
  memzero(&amount, sizeof(amount));
  return n > 0;
}

static void address_text(const uint8_t a[20], char* out, size_t len) {
  char full[43] = "0x";
  ethereum_address_checksum(a, full + 2, false, 0);
  strlcpy(out, full, len);
}

/* A signed uint256 deadline as a UTC date to the minute (seconds are not
 * shown), or its full number when it is past what a date can show, so a
 * huge value never reads as a near date. */
static bool deadline_text(const uint8_t v[32], char* out, size_t len) {
  bool huge = false;
  for (int i = 0; i < 24; i++)
    if (v[i]) huge = true;
  if (!huge) {
    eip712_format_utc(be_u64(v + 24, 8), out, len);
    return true;
  }
  bignum256 b;
  bn_read_be(v, &b);
  char n[80];
  const size_t ok = bn_format(&b, NULL, NULL, 0, 0, false, n, sizeof(n));
  memzero(&b, sizeof(b));
  if (!ok) return false;
  snprintf(out, len, "Unix time %s", n);
  return true;
}

bool eip712_permit2_review(const Eip712Permit2* p,
                           const MetadataToken* identity,
                           const char* spender_name, const char* alias,
                           const char* fp, ReviewEmit emit, void* ctx) {
  if (!p || !p->valid || !emit) return false;
  char amount[100], expires[32], deadline[96], spender[44], body[BODY_CHAR_MAX];
  PermitToken tok;
  const PermitToken* t =
      permit_token(p->chain_id, p->token, identity, &tok) ? &tok : NULL;
  if (!permit2_amount(p, t, amount, sizeof(amount))) return false;
  /* Permit2 stores expiration 0 as block.timestamp: the allowance is live,
   * but only in the block that uses this permit. Never a 1970 date. */
  const char* until = expires;
  if (p->expiration) {
    eip712_format_utc(p->expiration, expires, sizeof(expires));
  } else {
    until = "the end of the block that uses this permit";
  }
  if (!deadline_text(p->sig_deadline, deadline, sizeof(deadline))) return false;
  if (spender_name) {
    strlcpy(spender, spender_name, sizeof(spender));
  } else {
    address_text(p->spender, spender, sizeof(spender));
  }
  /* Summary: who may take what, until when. */
  snprintf(body, sizeof(body), "Allow %s to spend %s from this wallet until %s",
           spender, amount, until);
  if (!emit(ctx, "Permit2", body, NULL, 0)) return false;
  /* Limits: firmware wording, exact values. */
  snprintf(body, sizeof(body), "Spender may take\n%s", amount);
  if (!emit(ctx, "Limits", body, NULL, 0)) return false;
  snprintf(body, sizeof(body), "Allowance expires\n%s", until);
  if (!emit(ctx, "Limits", body, NULL, 0)) return false;
  snprintf(body, sizeof(body), "Signature valid until\n%s", deadline);
  if (!emit(ctx, "Limits", body, NULL, 0)) return false;
  /* Details: every value, every address in full. */
  char full[44];
  address_text(p->token, full, sizeof(full));
  snprintf(body, sizeof(body), "%s%s%s", t ? t->symbol : "Unknown token", "\n",
           full);
  if (!emit(ctx, "Token", body, NULL, 0)) return false;
  address_text(p->spender, full, sizeof(full));
  snprintf(body, sizeof(body), "%s\n%s",
           spender_name ? spender_name : "Not identified", full);
  if (!emit(ctx, "Spender", body, NULL, 0)) return false;
  snprintf(body, sizeof(body), "Nonce %llu", (unsigned long long)p->nonce);
  if (!emit(ctx, "Details", body, NULL, 0)) return false;
  snprintf(body, sizeof(body), "Permit2 contract on chain %llu",
           (unsigned long long)p->chain_id);
  if (!emit(ctx, "Details", body, NULL, 0)) return false;
  const bool token_vouched = t && t->certified;
  if (spender_name || token_vouched) {
    snprintf(body, sizeof(body), "%s named by %s %s\ncertified by KeepKey",
             !token_vouched ? "Spender"
             : spender_name ? "Spender and token"
                            : "Token",
             alias ? alias : "", fp ? fp : "");
    if (!emit(ctx, "KeepKey ClearSign", body, NULL, 0)) return false;
  }
  return true;
}

/* EIP-2612 / DAI: an unlimited allowance is signed only after this warning
 * (D-010, as approve()). Neither permit's allowance expires; its deadline
 * only bounds when the signature can be used (DAI: expiry 0 = never). */
static bool erc20_permit_warning(void) {
  char spender[44], token[44], deadline[96], body[BODY_CHAR_MAX];
  PermitToken tok;
  const PermitToken* t =
      permit_token(e712.domain_facts.chain_id,
                   e712.domain_facts.verifying_contract, NULL, &tok)
          ? &tok
          : NULL;
  address_text(e712.p2.spender, spender, sizeof(spender));
  address_text(e712.domain_facts.verifying_contract, token, sizeof(token));
  bool zero = true;
  for (int i = 0; i < 32; i++)
    if (e712.p2.sig_deadline[i]) zero = false;
  if (e712.erc20_permit == ERC20_PERMIT_DAI && zero) {
    strlcpy(deadline, "no deadline", sizeof(deadline));
  } else if (!deadline_text(e712.p2.sig_deadline, deadline, sizeof(deadline))) {
    return false;
  }
  if (!confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
               "UNLIMITED allowance",
               "Allow %s to spend an UNLIMITED amount of %s. It does not "
               "expire.",
               spender, t ? t->symbol : "this token"))
    return false;
  snprintf(body, sizeof(body), "%s\n%s\nSignature valid until\n%s",
           t ? t->symbol : "Unknown token", token, deadline);
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "UNLIMITED allowance", "%s", body);
}

/* Scan the next bytes of a multiSend leaf, before any screen of them; `last`
 * when they end the value. True to go on; otherwise the walk has ended. */
static bool multisend_reviewed(const uint8_t* bytes, size_t len, bool last) {
  MultisendScan scan = multisend_feed(bytes, len);
  /* The value ended before the batch did. */
  if (scan == MS_SCAN_OK && last && e712.multisend.phase != MS_OFF) {
    const Eip712MultiSend* ms = &e712.multisend;
    scan = ms->phase == MS_DATA &&
                   embedded_approval_size(e712.approval_prefix, ms->at) > ms->at
               ? MS_SCAN_MALFORMED
               : multisend_unchecked();
  }
  switch (scan) {
    case MS_SCAN_OK:
      return true;
    case MS_SCAN_CANCELLED:
      return review_approved(EIP712_LEAF_CANCELLED);
    default: /* MS_SCAN_MALFORMED */
      fail("Malformed ERC20 approval");
      return false;
  }
}

/* Native Safe review. */
static bool all_zero(const uint8_t* p, size_t len) {
  while (len--)
    if (*p++) return false;
  return true;
}

/* The screen scratch aliases the idle array sponge. A failed conversion
 * invalidates the entire confirmation, even if later fields fit. */
static void safe_add(const char* fmt, ...)
    __attribute__((format(printf, 1, 2)));
static void safe_add(const char* fmt, ...) {
  char* body = e712.screen.body;
  const size_t used = strlen(body);
  const size_t room = sizeof(e712.screen.body) - used;
  va_list ap;
  va_start(ap, fmt);
  const int n = vsnprintf(body + used, room, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= room) e712.screen.invalid = true;
}

static void safe_address(const char* label, const uint8_t* address) {
  if (!erc7730_format_address(address, false, e712.screen.field,
                              sizeof(e712.screen.field)))
    e712.screen.invalid = true;
  safe_add("%s%s", label, e712.screen.field);
}

static void safe_hex(const char* label, const uint8_t* bytes, size_t n) {
  safe_add("%s", label);
  size_t at = strlen(e712.screen.body);
  if (!erc7730_format_hex(bytes, n, e712.screen.body + at,
                          sizeof(e712.screen.body) - at))
    e712.screen.invalid = true;
}

static void safe_number(const char* label, const uint8_t* word,
                        uint8_t decimals, const char* suffix) {
  bignum256 amount;
  bn_read_be(word, &amount);
  if (!bn_format(&amount, NULL, NULL, decimals, 0, false, e712.screen.field,
                 sizeof(e712.screen.field)))
    e712.screen.invalid = true;
  safe_add("%s%s%s%s", label, e712.screen.field, suffix ? " " : "",
           suffix ? suffix : "");
}

static void safe_native(const char* label, const uint8_t* value) {
  if (!erc7730_format_native_amount(value, domain_chain_id(), e712.screen.field,
                                    sizeof(e712.screen.field)))
    e712.screen.invalid = true;
  safe_add("%s%s", label, e712.screen.field);
}

/* The preformatted pager measures every page before the first press,
 * bypassing the small printf scratch. Only the last page approves. */
static bool safe_confirm(const char* title) {
  if (e712.screen.invalid) return false;
  e712.screen.cancelled = !confirm_with_wide_title(
      ButtonRequestType_ButtonRequest_Other, title, e712.screen.body);
  e712.screen.body[0] = 0;
  return !e712.screen.cancelled;
}

static bool safe_gas(const uint8_t* safe, const uint8_t* words) {
  if (all_zero(words, 160)) return true;
  safe_address("Safe ", safe);
  if (!all_zero(words + 64, 32)) safe_add("\nSafe pays a refund");
  safe_number("\nsafeTxGas ", words, 0, NULL);
  safe_number("\nbaseGas ", words + 32, 0, NULL);
  safe_number("\ngasPrice ", words + 64, 0, NULL);
  safe_address("\ngasToken ", words + 108);
  safe_address("\nrefundReceiver ", words + 140);
  return safe_confirm("Gas and refund");
}

static void safe_network(void) {
  const uint64_t chain = e712.domain_facts.chain_id;
  const char* name = ethereum_network_name(chain);
  if (name)
    safe_add("\non %s", name);
  else if (chain)
    safe_add("\non chain %llu", (unsigned long long)chain);
}

static bool safe_intro(void) {
  const unsigned n = e712.safe.plan.count;
  const uint64_t chain = e712.domain_facts.chain_id;
  safe_address(e712.safe_message ? "Message for the whole Safe " : "",
               e712.domain_facts.verifying_contract);
  safe_network();
  if (e712.safe_message) {
    if (!chain) safe_add("\nSignature is not tied to a network.");
    return safe_confirm("Safe message");
  }
  safe_add("\n%u action%s  ", n, n == 1 ? "" : "s");
  safe_number("Nonce ", e712.pool[9], 0, NULL);
  return safe_confirm("Safe transaction") &&
         (chain || confirm(ButtonRequestType_ButtonRequest_Other, "No network",
                           "Signature is not tied to a network."));
}

/* A name record can describe a Permit2 approval, never a Safe token.
 * Prefer the device table, then a certified 0x81 identity for this pair. */
static bool safe_token(const uint8_t* to, PermitToken* token) {
  const uint64_t chain = e712.domain_facts.chain_id;
  return chain && memcmp(to, EthTestToken->address, 20) && !all_zero(to, 20) &&
         (permit_token(chain, to, NULL, token) ||
          signed_metadata_token_identity(chain, to, &token->decimals,
                                         &token->symbol));
}

static bool safe_known(void* ctx, const uint8_t* to) {
  (void)ctx;
  PermitToken token;
  return safe_token(to, &token);
}

static void safe_token_call(const SafeAction* a) {
  static const char* const names[] = {"Transfer",
                                      "Transfer from",
                                      "Approve",
                                      "Raise allowance by",
                                      "Lower allowance by",
                                      "Raise allowance by",
                                      "Permit2 approve",
                                      "Remove operator",
                                      "Send NFT",
                                      "Wrap",
                                      "Unwrap"};
  const SafeActionKind kind = a->kind;
  const uint8_t* p = a->data + 4;
  const bool permit = kind == SAFE_PERMIT2;
  const uint8_t* contract = permit ? p + 12 : a->to;
  const uint8_t* spender = permit ? p + 44 : p + 12;
  safe_add("%s", kind == SAFE_OPERATOR && p[63] ? "Allow operator for ALL NFTs"
                                                : names[kind - SAFE_TRANSFER]);
  if (kind == SAFE_OPERATOR) {
    safe_address("\n", p + 12);
    safe_address("\nCollection ", contract);
    return;
  }
  if (kind == SAFE_TRANSFER_FROM || kind == SAFE_NFT) {
    safe_address(kind == SAFE_NFT ? "\nFrom " : " ", p + 12);
    safe_address("\nTo ", p + 44);
    if (kind == SAFE_NFT) {
      safe_number("\nToken ID ", p + 64, 0, NULL);
      safe_address("\nCollection ", contract);
      return;
    }
  }
  const uint8_t* amount = kind == SAFE_DEPOSIT                     ? a->value
                          : kind == SAFE_WITHDRAW                  ? p
                          : (permit || kind == SAFE_TRANSFER_FROM) ? p + 64
                                                                   : p + 32;
  const bool allowance = kind >= SAFE_APPROVE && kind <= SAFE_PERMIT2;
  const bool unlimited = allowance && kind != SAFE_DECREASE &&
                         (permit ? eip712_amount_unlimited(amount + 12, 20)
                                 : ethereum_allowanceAmountIsUnlimited(amount));
  PermitToken token;
  const bool known = safe_token(contract, &token);
  if (unlimited) {
    safe_address("\nUNLIMITED approval\nAllow ", spender);
    safe_add(" to spend ALL the Safe's %s", known ? token.symbol : "tokens");
  } else if (allowance) {
    safe_address("\nSpender ", spender);
  }
  const char* label = !known && kind == SAFE_APPROVE ? "\namount or NFT ID "
                      : kind == SAFE_TRANSFER || kind >= SAFE_DEPOSIT ? " "
                                                                      : "\n";
  safe_number(label, amount, known ? token.decimals : 0,
              known ? token.symbol : "base units");
  if (kind == SAFE_TRANSFER) safe_address("\nTo ", p + 12);
  safe_address(known ? "\nToken " : "\nunknown token ", contract);
  if (permit) {
    safe_address("\nContract ", a->to);
    const uint64_t expires = be_u64(p + 122, 6);
    if (expires) {
      eip712_format_utc(expires, e712.screen.field, sizeof(e712.screen.field));
      safe_add("\nExpires %s", e712.screen.field);
    } else if (!memcmp(a->to, EIP712_PERMIT2_ADDRESS, 20))
      safe_add("\nUntil the end of the execution block");
    else
      safe_add("\nExpiration 0");
  }
}

/* Who acts, unless it is the account the first screen named. */
static void safe_through(const SafeAction* a) {
  if (memcmp(a->actor, e712.domain_facts.verifying_contract, 20))
    safe_address("\nThrough ", a->actor);
}

static void role_key(const char* label, const uint8_t* key) {
  safe_hex(label, key, 32);
  int n = 0;
  while (n < 32 && key[n] >= ' ' && key[n] <= '~') n++;
  if (n && all_zero(key + n, 32 - n)) safe_add(" (%.*s)", n, (const char*)key);
}

/* Outer CALL value, exec refunds and role arguments belong to the wrapper,
 * not to its children. Delegatecalls do not themselves transfer value. */
static bool safe_wrapper(const SafeAction* a) {
  const uint8_t* p = a->data + 4;
  const bool role = a->words == 6;
  const bool wallet = !e712.active && !a->depth;
  /* An exec may run through a module whose avatar is not known. Preserve
   * every intervening address, even in a chain of nested execs. */
  if (wallet || !all_zero(a->value, 32) || role ||
      (!a->operation &&
       memcmp(a->actor, e712.domain_facts.verifying_contract, 20))) {
    safe_address("Through ", a->actor);
    if (wallet) {
      safe_network();
      safe_add("\nThis wallet executes it and pays the gas.");
    } else {
      safe_address("\nTo ", a->to);
    }
    if (role) {
      role_key("\nRole ", p + 128);
      safe_add("\nRevert on failure %s", p[191] ? "yes" : "no");
    }
    if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
    if (!safe_confirm(wallet ? "Safe execution" : "Safe call")) return false;
  }
  return a->words != 10 || safe_gas(a->to, p + 128);
}

static void safe_admin(const SafeAction* a) {
  static const char* const names[] = {
      "Add owner",        "Remove owner",   "Swap owner", "Change threshold",
      "Enable module",    "Disable module", "guard",      "module guard",
      "fallback handler", "Approve hash"};
  const SafeActionKind k = a->kind;
  const uint8_t* p = a->data + 4;
  if (k >= SAFE_GUARD && k <= SAFE_FALLBACK)
    safe_add("%s ", all_zero(p, 32) ? "Remove" : "Set");
  safe_add("%s", names[k - SAFE_ADD_OWNER]);
  if (k == SAFE_REMOVE_OWNER || k == SAFE_SWAP_OWNER || k == SAFE_DISABLE) {
    safe_address("\nPrevious ", p + 12);
    p += 32;
  }
  if (k == SAFE_APPROVE_HASH) {
    safe_hex("\n", p, 32);
  } else {
    if (k != SAFE_THRESHOLD) {
      safe_address(k == SAFE_SWAP_OWNER                            ? "\nOld "
                   : (k == SAFE_REMOVE_OWNER || k == SAFE_DISABLE) ? "\nRemove "
                                                                   : "\n",
                   p + 12);
      p += 32;
    }
    if (k == SAFE_SWAP_OWNER)
      safe_address("\nNew ", p + 12);
    else if (k <= SAFE_THRESHOLD)
      safe_number("\nThreshold ", p, 0, NULL);
    if (k == SAFE_ENABLE) safe_add("\nModule can spend everything");
  }
  safe_address("\nSafe ", a->to);
}

static bool safe_creation(const SafeAction* a, bool wallet) {
  const uint8_t* p = a->data + 136; /* setup arguments */
  const uint8_t* item = a->data + SAFE_CREATION_HEAD;
  if (a->kind == SAFE_OWNER) {
    safe_add("Owner %lu of ", (unsigned long)a->number);
    safe_number("", p + 256, 0, NULL);
    safe_address("\n", item + 12);
    return safe_confirm("Safe owner");
  }
  if (a->kind == SAFE_CREATE) {
    if (!wallet) safe_add("Create Safe\n");
    if (a->data[0] == 0xec) safe_add("Chain-specific\n");
    safe_address("Factory ", a->to);
    const uint8_t* singleton = a->data + 16;
    safe_address("\nSafe version contract ", singleton);
    const uint8_t k = safe_contract(singleton);
    if (k != SAFE_ARG_SINGLETON && k != SAFE_ARG_L2_SINGLETON)
      safe_add("\nunknown Safe contract");
    safe_number("\nSalt nonce ", a->data + 68, 0, NULL);
    safe_number("\nThreshold ", p + 32, 0, NULL);
    safe_number(" of ", p + 256, 0, NULL);
    if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
    safe_through(a);
    return safe_confirm(wallet ? "Create Safe" : e712.screen.title);
  }
  const uint8_t* module = p + 76;
  if (!all_zero(module, 20)) {
    safe_address("Setup module ", module);
    if (a->number == 36 &&
        eip712_safe_setup_to_l2(domain_chain_id(), module, item)) {
      safe_address("\nSwitch to Safe L2 off Ethereum ", item + 16);
    } else {
      if (!confirm_delegatecall("Delegatecall", "Setup", module)) {
        e712.screen.cancelled = true;
        return false;
      }
      safe_add("\n%lu bytes", (unsigned long)a->number);
      safe_hex("\nKeccak256 ", a->hash, 32);
    }
    safe_add("\n");
  }
  safe_address(safe_contract(p + 140) == SAFE_ARG_HANDLER
                   ? "Compatibility fallback handler "
                   : "Fallback handler ",
               p + 140);
  if (!all_zero(p + 192, 32)) {
    if (all_zero(p + 160, 32))
      safe_native("\nPayment ", p + 192);
    else {
      safe_number("\nPayment ", p + 192, 0, "base units");
      safe_address("\nToken ", p + 172);
    }
    safe_address("\nReceiver ", p + 236);
  }
  return safe_confirm("Safe setup");
}

/* Zodiac Roles v2. The flat array is breadth-first, so each numbered
 * condition also identifies its parent. Never display a partial policy. */
static void safe_conditions(const SafeAction* a) {
  static const char* const ops[] = {[0] = "Pass",
                                    [1] = "And",
                                    [2] = "Or",
                                    [3] = "Nor",
                                    [5] = "Matches",
                                    [6] = "any item",
                                    [7] = "every item",
                                    [8] = "subset",
                                    [15] = "is the Safe",
                                    [16] = "equals",
                                    [17] = "greater than",
                                    [18] = "less than",
                                    [19] = "signed greater than",
                                    [20] = "signed less than",
                                    [21] = "bitmask",
                                    [22] = "custom",
                                    [28] = "within allowance",
                                    [29] = "ETH within allowance",
                                    [30] = "call within allowance"};
  static const char* const types[] = {
      "", "Word ", "Dynamic ", "Tuple ", "Array ", "Calldata ", "ABI "};
  safe_number("\n", a->data + 164, 0, "conditions");
  if (e712.screen.invalid) return;
  size_t at = strlen(e712.screen.body);
  const SafeRules* t = a->rules;
  if (t) {
    const uint8_t* value = t->values;
    for (unsigned i = 0; i < t->count; i++) {
      const SafeCondition* c = &t->nodes[i];
      safe_add("\n%u", i + 1);
      if (i) safe_add("(%u)", c->parent + 1u);
      safe_add(" %s", types[c->type]);
      if (c->op < sizeof(ops) / sizeof(*ops) && ops[c->op])
        safe_add("%s", ops[c->op]);
      else
        safe_add("operator %u", (unsigned)c->op);
      if (c->size == 32 && c->type <= 1) {
        /* The rule does not say whether its word is an address or a number.
         * Only "equals" can hold an address, and below 2^128 show both. */
        const bool address =
            c->op == 16 && all_zero(value, 12) && !all_zero(value + 12, 12);
        if (address) safe_address(" ", value + 12);
        if (!address || all_zero(value + 12, 4))
          safe_number(address ? " or number " : " ", value, 0, NULL);
      } else if (c->size) {
        safe_hex(" ", value, c->size);
      }
      value += c->size;
    }
    if (!e712.screen.invalid) return;
    e712.screen.body[at] = 0;
    e712.screen.invalid = false;
  }
  safe_hex(", not shown\nKeccak256 ", a->hash, 32);
}

static void safe_roles(const SafeAction* a) {
  static const char* const labels[] = {"Allow only listed functions on",
                                       "Allow EVERYTHING on",
                                       "Revoke target",
                                       "Allow function",
                                       "Revoke function",
                                       "Transaction unwrapper",
                                       "Default role",
                                       "Set allowance",
                                       "Limit function",
                                       "Limit function"};
  const uint8_t* p = a->data + 4;
  const SafeActionKind k = a->kind;
  safe_address("Module ", a->to);
  safe_through(a);
  if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
  if (k == SAFE_ASSIGN_ROLES) {
    const SafeRules* t = a->rules;
    safe_add("\nChange roles");
    safe_address("\nMember ", p + 12);
    for (size_t i = 0; i < t->count; i++)
      role_key(t->enabled[i] ? "\nAdd " : "\nRemove ", t->values + 32 * i);
    return;
  }
  safe_add("\n%s", labels[k - SAFE_SCOPE_TARGET]);
  if (k == SAFE_UNWRAPPER) {
    safe_address(" ", p + 76);
    safe_address("\nTarget ", p + 12);
    safe_hex("\nFunction ", p + 32, 4);
    return;
  }
  if (k == SAFE_DEFAULT_ROLE) {
    safe_address("\nMember ", p + 12);
    role_key("\nRole ", p + 32);
    return;
  }
  if (k == SAFE_ALLOWANCE) {
    static const char* const fields[] = {"\nBalance ", "\nMax refill ",
                                         "\nRefill ", "\nPeriod ",
                                         "\nTimestamp "};
    role_key("\nKey ", p);
    for (size_t i = 0; i < 5; ++i)
      safe_number(fields[i], p + 32 * (i + 1), 0, NULL);
    if (all_zero(p + 64, 32)) safe_add("\nMax refill is unlimited");
    return;
  }
  safe_address(" ", p + 44);
  if (k >= SAFE_ALLOW_FUNCTION) safe_hex("\nFunction ", p + 64, 4);
  role_key("\nRole ", p);
  if (k == SAFE_ALLOW_TARGET || k == SAFE_ALLOW_FUNCTION ||
      k >= SAFE_SCOPE_FUNCTION) {
    static const char* const options[] = {"none", "send ETH", "delegatecall",
                                          "both"};
    unsigned opt = p[k == SAFE_ALLOW_TARGET     ? 95
                     : k == SAFE_ALLOW_FUNCTION ? 127
                                                : 159];
    safe_add("\nOptions %s", options[opt]);
    if (opt & 2) safe_add("\nDelegatecall gives full authority");
  }
  if (k >= SAFE_SCOPE_FUNCTION) safe_conditions(a);
}

static bool safe_emit(void* ctx, const SafeAction* a) {
  (void)ctx;
  if (a->kind == SAFE_CONTAINER) return safe_wrapper(a);
  if (a->kind == SAFE_SIGNATURES) {
    if (!a->length && e712.active) return true;
    if (a->length % 65)
      safe_add("%lu signature bytes", (unsigned long)a->length);
    else
      safe_add("Signatures attached: %lu", (unsigned long)(a->length / 65));
    return safe_confirm("Exec signatures");
  }
  const bool wallet = !e712.active && !a->depth;
  if (wallet && a->kind == SAFE_APPROVE_HASH) {
    safe_address("Approve a Safe request by its hash\nSafe ", a->to);
    safe_hex("\n", a->data + 4, 32);
    safe_add("\nYou cannot see here what the request does.");
    if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
    return safe_confirm("Approve Safe hash");
  }
  const int n = snprintf(e712.screen.title, sizeof(e712.screen.title),
                         e712.safe.plan.count ? "Action %u of %u" : "Action %u",
                         (unsigned)a->index, (unsigned)e712.safe.plan.count);
  if (n < 0 || (size_t)n >= sizeof(e712.screen.title)) return false;
  if (a->kind >= SAFE_ASSIGN_ROLES && a->kind <= SAFE_LIMITS_HIDDEN) {
    safe_roles(a);
    return safe_confirm(e712.screen.title);
  }
  if (a->kind >= SAFE_CREATE && a->kind <= SAFE_CONFIGURATION)
    return safe_creation(a, wallet);
  if (a->kind == SAFE_UNKNOWN) {
    if (e712.safe.plan.too_many || a->too_deep) {
      safe_add("%s", a->too_deep ? "Nested too deeply to list"
                                 : "Too many actions to list");
      if (!safe_confirm("Cannot list")) return false;
    } else if (!a->index) {
      safe_add("This request is not well formed. Treat it as unknown.");
      if (!safe_confirm("Malformed request")) return false;
    }
    /* Even a dirty exec head can run as a delegatecall. */
    const bool unsafe_exec = a->length >= 132 && safe_exec_words(a->data) &&
                             !all_zero(a->data + 100, 32) &&
                             (a->index || !e712.safe.actions);
    if ((a->operation == 1 || unsafe_exec) &&
        !confirm_delegatecall("Delegatecall",
                              wallet     ? "Exec"
                              : a->depth ? e712.screen.title
                                         : "SafeTx",
                              a->operation == 1 ? a->to : a->data + 16)) {
      e712.screen.cancelled = true;
      return false;
    }
    safe_address(
        "KeepKey cannot read this action. It can take the Safe's funds."
        "\nContract ",
        a->to);
    if (a->length)
      safe_hex(a->length < 4 ? "\nData " : "\nSelector ", a->data,
               a->length < 4 ? a->length : 4);
    else
      safe_add("\nNo selector");
    safe_add("  %lu bytes\nOperation %u", (unsigned long)a->length,
             (unsigned)a->operation);
    safe_native("\nValue ", a->value);
    safe_through(a);
    if (!safe_confirm(wallet ? "Unknown action" : e712.screen.title))
      return false;
    safe_hex("Keccak256\n", a->hash, 32);
    return safe_confirm("Data hash");
  }
  if (a->kind == SAFE_SEND) {
    safe_native("Send ", a->value);
    safe_address("\nTo ", a->to);
  } else if (a->kind == SAFE_NEW_MODULE) {
    safe_address("Create a module (not enabled yet)\nTemplate ", a->data + 16);
    safe_address("\nOwner ", a->data + 212);
    safe_address("\nActs for ", a->data + 244);
    if (memcmp(a->data + 244, a->data + 276, 20))
      safe_address("\nCalls through ", a->data + 276);
    safe_address("\nFactory ", a->to);
    safe_hex("\nSalt ", a->data + 68, 32);
    if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
  } else if (a->kind == SAFE_CANCEL) {
    safe_number("Reject / cancel nonce ", e712.pool[9], 0, NULL);
  } else {
    if (a->kind >= SAFE_MIGRATION && a->kind <= SAFE_MIGRATE) {
      safe_add("SafeTx %s",
               library_action(a->kind - SAFE_MIGRATION + SAFE_LIB_MIGRATION));
      safe_address("\nLibrary ", a->to);
      safe_hex("\nSelector ", a->data, 4);
      if (a->length >= 36) safe_address("\nSingleton ", a->data + 16);
      if (a->length == 68) safe_address("\nHandler ", a->data + 48);
    } else if (a->kind >= SAFE_TRANSFER && a->kind <= SAFE_WITHDRAW) {
      safe_token_call(a);
    } else {
      safe_admin(a);
    }
    if (!all_zero(a->value, 32)) safe_native("\nValue ", a->value);
  }
  safe_through(a);
  return safe_confirm(e712.screen.title);
}

/* Walk one classifies the WHOLE message, even if only the last chunk
 * makes it binary. Its encodeData word is already the hash of the bytes.
 * Walk two must reproduce the same digest before the final sign screen. */
static bool message_bytes(const uint8_t* bytes, uint16_t len) {
  const uint32_t total = e712.chunk.total ? e712.chunk.total : len;
  if (e712.show_once == COUNT_SAFE) {
    ConfirmUtf8* st = &e712.chunk.utf8;
    if (!len || !confirm_utf8_feed(st, bytes, len) || st->control ||
        (e712.chunk.offset + len == total && st->need))
      e712.binary = true;
    return true;
  }
  if (e712.binary) {
    if (e712.chunk.offset) return true;
    if (total == 32) {
      safe_hex("a 32-byte hash. You cannot see here what it approves\n", bytes,
               32);
    } else {
      safe_add("%lu bytes", (unsigned long)total);
      safe_hex("\nKeccak256\n", e712.pool[0], 32);
    }
    return safe_confirm("Message hash");
  }
  while (len) {
    size_t n = len;
    while (!erc7730_format_string(bytes, n, e712.screen.body,
                                  sizeof(e712.screen.body))) {
      n /= 2;
      if (!n) return false;
    }
    if (!safe_confirm("Message")) return false;
    bytes += n;
    len -= n;
  }
  return true;
}

static const SafeReviewCallbacks safe_callbacks = {safe_emit, safe_known, NULL};

bool eip712_safe_call_begin(const EthereumSignTx* msg) {
  eip712_stream_abort();
  e712.domain_facts.chain_id = msg->chain_id;
  e712.domain_facts.has_chain_id = true;
  uint8_t* to = e712.domain_facts.verifying_contract;
  memcpy(to, msg->to.bytes, 20);
  if (msg->value.size > 32) return false;
  memcpy(e712.pool[0] + 32 - msg->value.size, msg->value.bytes,
         msg->value.size);
  return safe_review_call_begin(&e712.safe, &safe_callbacks, msg->chain_id, to,
                                e712.pool[0], msg->data_length,
                                msg->data_initial_chunk.bytes,
                                msg->data_initial_chunk.size, &e712.hash);
}

bool eip712_safe_call_feed(const uint8_t* data, size_t size, bool last) {
  return safe_review_feed(&e712.safe, data, size) &&
         (!last || safe_review_finish(&e712.safe, 0));
}

static bool safe_bytes(const uint8_t* bytes, uint16_t len) {
  if (e712.safe_message)
    return message_bytes(bytes, len) || review_approved(EIP712_LEAF_CANCELLED);
  if ((!e712.chunk.offset &&
       !safe_review_begin(
           &e712.safe, e712.show_once == SHOW_SAFE ? &safe_callbacks : NULL,
           e712.domain_facts.chain_id, e712.domain_facts.verifying_contract,
           e712.pool[0] + 12, e712.pool[1],
           e712.chunk.total ? e712.chunk.total : len)) ||
      !safe_review_feed(&e712.safe, bytes, len))
    return review_approved(e712.screen.cancelled ? EIP712_LEAF_CANCELLED
                                                 : EIP712_LEAF_INVALID);
  return true;
}

static void request_struct(uint8_t type) {
  memzero(&next_step, sizeof(next_step));
  next_step.kind = EIP712_REQ_STRUCT;
  strlcpy(next_step.struct_name, e712.types.names[type],
          sizeof(next_step.struct_name));
  e712.requested = type;
  e712.waiting = EIP712_WANT_STRUCT;
}

/* The path is rebuilt from the frame stack, so they cannot drift. */
static void request_value(void) {
  memzero(&next_step, sizeof(next_step));
  next_step.kind = EIP712_REQ_VALUE;
  next_step.member_path_len = 1 + e712.depth;
  next_step.member_path[0] = e712.root;
  for (uint8_t i = 0; i < e712.depth; i++) {
    next_step.member_path[1 + i] = e712.stack[i].member_index;
  }
  e712.waiting = EIP712_WANT_VALUE;
}

/* Give `staged` (stack[depth], not pushed yet) its label, after the labels of
 * the open frames. Each label costs its length + 1 here and at least that in
 * the review path, which also holds the leaf, so a document this refuses has
 * a path leaf_path() could not render either. */
static bool stage_label(Eip712Frame* staged, const char* name) {
  size_t off = 0;
  if (e712.depth > 1) {
    const Eip712Frame* top = &e712.stack[e712.depth - 1];
    off = top->label_off + strlen(e712.labels + top->label_off) + 1;
  }
  const size_t len = strlen(name);
  if (off + len + 1 > sizeof(e712.labels)) return false;
  memcpy(e712.labels + off, name, len + 1);
  staged->label_off = (uint8_t)off;
  return true;
}

/* typeHash for the top frame's struct; recomputed per use to save .bss. */
static void begin_type_hash(void) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  memzero(&e712.closure, sizeof(e712.closure));
  e712.closure.index[0] = f->u.s.type;
  e712.closure.count = 1;
  e712.closure_index = 0;
  e712.phase = PH_DISCOVER;
  request_struct(f->u.s.type);
}

/* Make stack[0] the struct `name` and start its walk. */
static bool begin_root(const char* name) {
  memzero(&e712.stack[0], sizeof(e712.stack[0]));
  e712.stack[0].u.s.type = names_intern(&e712.types, name);
  if (e712.stack[0].u.s.type == EIP712_NO_TYPE) {
    fail("EIP-712 type graph too large or malformed");
    return false;
  }
  e712.depth = 1;
  e712.slots_used = 0;
  e712.array_owner = 0;
  e712.hash_owner = 0;
  e712.safe_to_slot = 0;
  begin_type_hash();
  return true;
}

/* Walk the message again from its root, under the same reviewed domain. */
static bool rewalk(uint8_t show) {
  if (show != SHOW_SAFE &&
      (e712.active || next_step.kind != EIP712_REQ_DONE ||
       !e712.require_definition || !e712.definition_accepted ||
       !e712.have_domain_separator))
    return false;
  e712.show_once = show;
  e712.leaf = 0;
  e712.active = true;
  e712.root = 1;
  memzero(e712.stack, sizeof(e712.stack));
  /* The Safe header and a possible nonce cancellation need the first
   * walk's nonce. All ten slots are replaced in order before the fold. */
  if (show != SHOW_SAFE) memzero(e712.pool, sizeof(e712.pool));
  return begin_root(e712.primary_type);
}

static bool array_streams(const Eip712Frame* f) {
  return e712.array_owner != 0 && f == &e712.stack[e712.array_owner - 1];
}

static bool array_hashes(const Eip712Frame* f) {
  return e712.hash_owner != 0 && f == &e712.stack[e712.hash_owner - 1];
}

/* Its elements are leaves of a fixed width, never chunked: nothing else uses
 * e712.hash until the array closes. */
static bool array_of_fixed_leaves(const Eip712Frame* arr) {
  const uint8_t type = arr->u.a.elem_data_type;
  return arr->u.a.level_index + 1 == arr->u.a.levels_total &&
         type != EthereumTypedDataStructAck_EthereumDataType_STRUCT &&
         type != EthereumTypedDataStructAck_EthereumDataType_STRING &&
         (type != EthereumTypedDataStructAck_EthereumDataType_BYTES ||
          arr->u.a.elem_has_size);
}

/* Width of a frame's own region in the pool: a streamed array has none. */
static uint8_t array_slots(const Eip712Frame* arr) {
  return array_streams(arr) || array_hashes(arr) ? 0
                                                 : (uint8_t)arr->u.a.array_len;
}

/* Keccak-f on the bare state. Absorbing a zero block XORs nothing in, so
 * the library's block step is exactly the permutation. Runs only between
 * folds, while e712.hash is idle. */
static void array_sponge_permute(void) {
  static const uint8_t zero_block[SHA3_256_BLOCK_LENGTH];
  keccak_256_Init(&e712.hash);
  memcpy(e712.hash.hash, e712.array_sponge, sizeof(e712.array_sponge));
  keccak_Update(&e712.hash, zero_block, sizeof(zero_block));
  memcpy(e712.array_sponge, e712.hash.hash, sizeof(e712.array_sponge));
  memzero(&e712.hash, sizeof(e712.hash));
  e712.array_sponge_bytes = 0;
}

/* Lanes are little-endian, as in sha3_process_block(). */
static void array_sponge_xor(uint8_t at, uint8_t byte) {
  e712.array_sponge[at / 8] ^= (uint64_t)byte << (8 * (at % 8));
}

static void array_sponge_absorb(const uint8_t word[32]) {
  for (uint8_t i = 0; i < 32; i++) {
    array_sponge_xor(e712.array_sponge_bytes++, word[i]);
    if (e712.array_sponge_bytes == SHA3_256_BLOCK_LENGTH)
      array_sponge_permute();
  }
}

/* keccak_Final()'s padding: 0x01 after the data, 0x80 in the last byte. */
static void array_sponge_final(uint8_t out[32]) {
  array_sponge_xor(e712.array_sponge_bytes, 0x01);
  array_sponge_xor(SHA3_256_BLOCK_LENGTH - 1, 0x80);
  array_sponge_permute();
  for (uint8_t i = 0; i < 32; i++)
    out[i] = (uint8_t)(e712.array_sponge[i / 8] >> (8 * (i % 8)));
  memzero(e712.array_sponge, sizeof(e712.array_sponge));
  e712.array_owner = 0;
}

/* struct: keccak(typeHash || enc(m1..mn)); array: keccak(enc(e1..en)). */
static bool fold_frame(uint8_t out[32]) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  /* A later frame may reuse this one's slots: its `to` is gone with it. */
  e712.safe_to_slot = 0;
  if (array_streams(f) || array_hashes(f)) {
    if (array_hashes(f)) {
      keccak_Final(&e712.hash, out);
      e712.hash_owner = 0;
    } else {
      array_sponge_final(out);
    }
    e712.slots_used = f->slot_base;
    e712.depth--;
    return true;
  }
  keccak_256_Init(&e712.hash);
  if (!f->is_array) {
    if (!f->u.s.have_type_hash) return false;
    keccak_Update(&e712.hash, f->u.s.type_hash, 32);
  }
  for (uint16_t i = 0; i < f->member_index; i++) {
    keccak_Update(&e712.hash, e712.pool[f->slot_base + i], 32);
  }
  keccak_Final(&e712.hash, out);
  e712.slots_used = f->slot_base;
  e712.depth--;
  return true;
}

static void advance_after_slot(void);

/* A container finished. Give its digest to the parent, or finish the root. */
static void complete_frame(void) {
  uint8_t digest[32];
  /* A SafeTx with operation 1 but no `to` or `data` is warned about now. */
  if (e712.root == 1 && !native_safe() && in_safe_tx() &&
      !safe_delegate_decide(&e712.stack[e712.depth - 1].u.s.safe_facts, true,
                            safe_tx_to())) {
    review_approved(EIP712_LEAF_CANCELLED);
    return;
  }
  if (!fold_frame(digest)) {
    fail("EIP-712 internal hash state lost");
    return;
  }

  if (e712.depth > 0) {
    Eip712Frame* parent = &e712.stack[e712.depth - 1];
    if (array_streams(parent)) {
      array_sponge_absorb(digest);
    } else {
      memcpy(e712.pool[parent->slot_base + parent->member_index], digest, 32);
    }
    parent->member_index++;
    advance_after_slot();
    return;
  }

  const bool domain_only = strcmp(e712.primary_type, "EIP712Domain") == 0;
  if (e712.root == 0) {
    memcpy(e712.domain_separator, digest, 32);
    e712.have_domain_separator = true;
    e712.safe_schema =
        memcmp(e712.stack[0].u.s.type_hash, k712_safe_domain, 32) == 0;
  }
  if (!e712.root && e712.domain_mode == DOMAIN_QUEUED) {
    const bool valid =
        strcmp(e712.primary_type, "PermitSingle")
            ? !unbindable() && e712.domain_facts.has_verifying_contract
            : permit2_domain_ok(e712.stack[0].u.s.type_hash);
    if (!valid && !domain_flush()) return;
  }
  if (e712.root == 0 && !domain_only) {
    /* The domain is hashed. Now the message, under the same session. */
    e712.root = 1;
    begin_root(e712.primary_type);
    return;
  }

  if (native_safe()) {
    if (!e712.safe_message &&
        !safe_review_finish(&e712.safe, e712.pool[3][31])) {
      fail("Safe transaction changed");
      return;
    }
    if (e712.show_once == COUNT_SAFE) {
      memcpy(e712.reviewed_hash, digest, 32);
      rewalk(SHOW_SAFE);
      return;
    }
  }
  if ((e712.show_once == SHOW_REST || e712.show_once == SHOW_RAW ||
       e712.show_once == SHOW_SAFE) &&
      memcmp(digest, e712.reviewed_hash, 32) != 0) {
    fail("Certified EIP-712 value was not found");
    return;
  }

  if (native_safe() && !e712.safe_message &&
      !safe_gas(e712.domain_facts.verifying_contract,
                (const uint8_t*)(e712.pool + 4))) {
    review_approved(EIP712_LEAF_CANCELLED);
    return;
  }

  if (e712.erc20_unlimited && warning_shown() && !erc20_permit_warning()) {
    review_approved(EIP712_LEAF_CANCELLED);
    return;
  }

  /* The FSM derives the key and signs; no key material in this unit. */
  memzero(&next_step, sizeof(next_step));
  next_step.kind = EIP712_REQ_DONE;
  memcpy(next_step.domain_separator, e712.domain_separator, 32);
  /* MetaMask v4 / eth-sig-util sign keccak(0x1901 || domainSeparator) when the
   * primary type is the domain itself: there is no message hash. */
  next_step.domain_only = domain_only;
  next_step.message_empty = domain_only || !e712.message_value_confirmed;
  next_step.domain_empty = !e712.domain_value_confirmed;
  if (e712.domain_mode == DOMAIN_PERMIT2) {
    next_step.permit2 = e712.p2;
    next_step.permit2.valid = true;
    next_step.permit2.chain_id = e712.domain_facts.chain_id;
  }
  if (!domain_only) memcpy(next_step.message_hash, digest, 32);
  strlcpy(next_step.primary_type, e712.primary_type,
          sizeof(next_step.primary_type));
  memcpy(next_step.address_n, e712.address_n,
         e712.address_n_count * sizeof(uint32_t));
  next_step.address_n_count = e712.address_n_count;
  if (e712.require_definition) {
    e712.active = false;
    e712.waiting = EIP712_IDLE;
    memzero(e712.stack, sizeof(e712.stack));
    memzero(e712.pool, sizeof(e712.pool));
  } else {
    eip712_stream_abort();
  }
}

/* An element's kind (array, struct, leaf) is fixed by the TYPE, never by the
 * host. */
static void drive_array_element(void) {
  Eip712Frame* arr = &e712.stack[e712.depth - 1];

  if (arr->u.a.level_index + 1 < arr->u.a.levels_total) {
    if (e712.depth >= EIP712_MAX_DEPTH) {
      fail("EIP-712 array nests too deeply for this device");
      return;
    }
    Eip712Frame* inner = &e712.stack[e712.depth];
    memzero(inner, sizeof(*inner));
    if (!stage_label(inner, "")) {
      fail("EIP-712 member path too long for this device");
      return;
    }
    inner->is_array = true;
    inner->slot_base = arr->slot_base + array_slots(arr);
    inner->u.a = arr->u.a;
    inner->u.a.array_len = 0;
    inner->u.a.level_index = arr->u.a.level_index + 1;
    e712.pending_declared_dim =
        inner->u.a.array_levels[inner->u.a.levels_total - 1u -
                                inner->u.a.level_index];
    e712.want_array_len = true;
    request_value();
    return;
  }

  if (arr->u.a.elem_data_type ==
      EthereumTypedDataStructAck_EthereumDataType_STRUCT) {
    if (e712.depth >= EIP712_MAX_DEPTH) {
      fail("EIP-712 document nests too deeply for this device");
      return;
    }
    if (arr->u.a.elem_type == EIP712_NO_TYPE) {
      fail("EIP-712 array of structs has no type name");
      return;
    }
    Eip712Frame* child = &e712.stack[e712.depth];
    memzero(child, sizeof(*child));
    if (!stage_label(child, "")) {
      fail("EIP-712 member path too long for this device");
      return;
    }
    child->u.s.type = arr->u.a.elem_type;
    child->slot_base = arr->slot_base + array_slots(arr);
    e712.depth++;
    begin_type_hash();
    return;
  }

  e712.pending_data_type = arr->u.a.elem_data_type;
  e712.pending_has_size = arr->u.a.elem_has_size;
  e712.pending_size = arr->u.a.elem_size;
  strlcpy(e712.pending_name, "item", sizeof(e712.pending_name));
  request_value();
}

/* A slot was just filled. Either the frame is done, or fetch the next member.
 */
static void advance_after_slot(void) {
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  if (f->is_array) {
    if (f->member_index >= f->u.a.array_len) {
      complete_frame();
      return;
    }
    drive_array_element();
    return;
  }
  if (f->member_index >= f->member_count) {
    complete_frame();
    return;
  }
  e712.phase = PH_MEMBER;
  request_struct(f->u.s.type);
}

bool eip712_stream_begin(const EthereumSignTypedData* msg,
                         bool require_definition) {
  eip712_stream_abort();

  if (msg->address_n_count > 6) {
    fail("EIP-712 path too deep");
    return false;
  }
  /* primary_type is `required` on the wire, so nanopb emits no has_ flag --
   * an absent one cannot decode at all. Empty and over-long still can. */
  if (!eip712_type_identifier_ok(msg->primary_type)) {
    fail("EIP-712 primary type missing or too long");
    return false;
  }
  /* v4 only: never sign a v3 document under v4 rules. */
  if (msg->has_metamask_v4_compat && !msg->metamask_v4_compat) {
    fail("Only MetaMask v4 array hashing is supported");
    return false;
  }
  if (require_definition && strcmp(msg->primary_type, "EIP712Domain") == 0) {
    fail("ERC-7730 cannot describe a domain-only signature");
    return false;
  }

  e712.active = true;
  e712.metamask_v4_compat = true;
  e712.require_definition = require_definition;
  if (!require_definition && !strcmp(msg->primary_type, "PermitSingle"))
    e712.domain_mode = DOMAIN_QUEUED;
  e712.address_n_count = (uint8_t)msg->address_n_count;
  memcpy(e712.address_n, msg->address_n,
         msg->address_n_count * sizeof(uint32_t));
  strlcpy(e712.primary_type, msg->primary_type, EIP712_MAX_STRUCT_NAME);

  /* The domain is hashed first, under the same session, so the message can
   * never be signed against a domain the user did not see. */
  e712.root = 0;
  return begin_root("EIP712Domain");
}

bool eip712_stream_resume_for_field(void) {
  if (next_step.kind == EIP712_REQ_DEFINITION) {
    if (!eip712_stream_definition_accepted()) return false;
    e712.show_once = SHOW_FIRST;
    return true;
  }
  return rewalk(SHOW_NONE);
}

void eip712_stream_leaf_covered(void) {
  if ((e712.show_once == SHOW_FIRST || e712.show_once == SHOW_NONE) &&
      e712.leaf != 0 && e712.leaf <= EIP712_SHOWN_LEAVES)
    e712.leaf_shown[(e712.leaf - 1u) / 8] |=
        (uint8_t)(1u << ((e712.leaf - 1u) % 8));
}

/* An inner call can lower the tier after earlier fields were captured.
 * Recheck the digest and show every message value, including Safe data. */
bool eip712_stream_show_raw(void) {
  if (e712.show_once != SHOW_FIRST && e712.show_once != SHOW_NONE) return false;
  if (next_step.kind != EIP712_REQ_DONE) return false;
  e712.safe_data_covered = false;
  memcpy(e712.reviewed_hash, next_step.message_hash, 32);
  return rewalk(SHOW_RAW);
}

bool eip712_stream_show_rest(void) {
  if (e712.show_once != SHOW_FIRST && e712.show_once != SHOW_NONE) return false;
  if (next_step.kind != EIP712_REQ_DONE) return false;
  const uint16_t n =
      e712.leaf < EIP712_SHOWN_LEAVES ? e712.leaf : EIP712_SHOWN_LEAVES;
  bool rest = false;
  for (uint16_t i = 0; i < n && !rest; i++) rest = !leaf_bit(i);
  if (!rest) return true;
  memcpy(e712.reviewed_hash, next_step.message_hash, 32);
  return rewalk(SHOW_REST);
}

/* Seaport's BulkOrder and LooksRare's BatchOrder sign a Merkle tree of 2^h
 * orders with one signature. The device cannot review 2^h orders, so the
 * shape is refused before any of it is shown. Narrow on purpose: the primary
 * type's name, its `tree` member, the order struct and every dimension 2. */
static bool is_bulk_order_tree(const EthereumTypedDataStructAck* ack) {
  const char* order;
  if (strcmp(e712.primary_type, "BulkOrder") == 0) {
    order = "OrderComponents"; /* Seaport */
  } else if (strcmp(e712.primary_type, "BatchOrder") == 0) {
    order = "Maker"; /* LooksRare v2 */
  } else {
    return false;
  }
  for (size_t m = 0; m < ack->members_count; m++) {
    const Eip712FieldType* ft = &ack->members[m].type;
    if (strcmp(ack->members[m].name, "tree") != 0) continue;
    if (ft->data_type != EthereumTypedDataStructAck_EthereumDataType_STRUCT ||
        !ft->has_struct_name || strcmp(ft->struct_name, order) != 0 ||
        ft->array_levels_count == 0)
      return false;
    for (size_t i = 0; i < ft->array_levels_count; i++) {
      if (ft->array_levels[i] != 2) return false;
    }
    return true;
  }
  return false;
}

bool eip712_stream_on_struct(const EthereumTypedDataStructAck* ack) {
  if (!e712.active || e712.waiting != EIP712_WANT_STRUCT) {
    fail("Unexpected EIP-712 struct");
    return false;
  }
  e712.waiting = EIP712_IDLE;

  if (ack->members_count > EIP712_MAX_SLOTS) {
    fail("EIP-712 struct has too many members for this device");
    return false;
  }

  /* Names are hashed and displayed: ASCII identifiers only (no controls,
   * lookalikes or truncation); no duplicate members. */
  for (size_t i = 0; i < ack->members_count; i++) {
    const char* member_name = ack->members[i].name;
    char type_name[EIP712_MAX_TYPE_NAME];
    if (!eip712_identifier_ok(member_name) ||
        !eip712_type_name(&ack->members[i].type, type_name,
                          sizeof(type_name))) {
      fail("EIP-712 struct member is malformed");
      return false;
    }
    for (size_t j = 0; j < i; j++) {
      if (strcmp(member_name, ack->members[j].name) == 0) {
        fail("EIP-712 struct has duplicate members");
        return false;
      }
    }
  }

  /* A repeated schema supplies display names and value types as well as
   * encodeType bytes. Bind all three uses to the first canonical segment. */
  SHA3_CTX schema_hash;
  uint8_t schema_digest[32];
  keccak_256_Init(&schema_hash);
  const uint8_t requested = e712.requested;
  if (!hash_segment_from_ack(e712.types.names[requested], ack, &schema_hash)) {
    fail("Invalid EIP-712 schema");
    return false;
  }
  /* The spelling alone does not fix a member's kind: a struct may be named
   * "uint256". Bind each data_type too; encodeType bytes are unchanged. */
  for (size_t i = 0; i < ack->members_count; i++) {
    const uint8_t kind = (uint8_t)ack->members[i].type.data_type;
    keccak_Update(&schema_hash, &kind, 1);
  }
  keccak_Final(&schema_hash, schema_digest);
  const uint8_t known = (uint8_t)(1u << requested);
  if (!(e712.schema_known & known)) {
    memcpy(e712.schema_digest[requested], schema_digest, 32);
    e712.schema_known |= known;
  } else if (memcmp(e712.schema_digest[requested], schema_digest, 32) != 0) {
    fail("EIP-712 schema changed during signing");
    return false;
  }

  switch (e712.phase) {
    case PH_DISCOVER: {
      if (e712.root == 1 && e712.depth == 1 && e712.closure_index == 0 &&
          is_bulk_order_tree(ack)) {
        fail("Bulk order: sign listings individually");
        return false;
      }
      /* Grow the closure; the already-present check terminates cycles. */
      for (size_t m = 0; m < ack->members_count; m++) {
        const Eip712FieldType* ft = &ack->members[m].type;
        if (ft->data_type != EthereumTypedDataStructAck_EthereumDataType_STRUCT)
          continue;
        if (!ft->has_struct_name ||
            !closure_add(&e712.closure, &e712.types, ft->struct_name)) {
          fail("EIP-712 type graph too large or malformed");
          return false;
        }
      }
      e712.closure_index++;
      if (e712.closure_index < e712.closure.count) {
        request_struct(e712.closure.index[e712.closure_index]);
        return true;
      }
      /* Sort everything after the primary segment, which leads. */
      sort_closure_tail(&e712.closure, &e712.types, 1);
      e712.closure_index = 0;
      e712.phase = PH_STREAM;
      keccak_256_Init(&e712.hash);
      request_struct(e712.closure.index[0]);
      return true;
    }

    case PH_STREAM: {
      if (!hash_segment_from_ack(e712.types.names[requested], ack,
                                 &e712.hash)) {
        fail("EIP-712 type could not be spelled");
        return false;
      }
      e712.closure_index++;
      if (e712.closure_index < e712.closure.count) {
        request_struct(e712.closure.index[e712.closure_index]);
        return true;
      }
      Eip712Frame* tf = &e712.stack[e712.depth - 1];
      keccak_Final(&e712.hash, tf->u.s.type_hash);
      tf->u.s.have_type_hash = true;
      if (!e712.root && e712.depth == 1 && !e712.require_definition &&
          (!strcmp(e712.primary_type, "SafeTx") ||
           !strcmp(e712.primary_type, "SafeMessage")) &&
          (!memcmp(tf->u.s.type_hash, k712_safe_domain, 32) ||
           !memcmp(tf->u.s.type_hash, k712_safe_legacy_domain, 32)))
        e712.domain_mode = DOMAIN_QUEUED;
      if (e712.root == 1 && e712.depth == 1) {
        e712.safe_schema =
            e712.safe_schema && eip712_stream_safe_tx_type(tf->u.s.type_hash);
        memcpy(e712.domain_facts.primary_type_hash, tf->u.s.type_hash, 32);
        e712.domain_facts.has_primary_type_hash = true;
        if (memcmp(tf->u.s.type_hash, k712_permit_eip2612, 32) == 0) {
          e712.erc20_permit = ERC20_PERMIT_EIP2612;
        } else if (memcmp(tf->u.s.type_hash, k712_permit_dai, 32) == 0) {
          e712.erc20_permit = ERC20_PERMIT_DAI;
        }
        if (e712.domain_mode == DOMAIN_QUEUED) {
          /* Both type hashes include the exact primary name. */
          e712.safe_message =
              !memcmp(tf->u.s.type_hash, k712_safe_message_type, 32);
          if (e712.safe_message ||
              eip712_stream_safe_tx_type(tf->u.s.type_hash)) {
            e712.domain_mode = DOMAIN_RAW;
            e712.queued = 0;
            e712.show_once = COUNT_SAFE;
          } else if (permit2_type_ok()) {
            /* The review replaces the queued screens; it names the Permit2
             * contract and chain, which is the whole proven domain. */
            e712.domain_mode = DOMAIN_PERMIT2;
            e712.domain_value_confirmed = true;
            e712.queued = 0;
            memzero(e712.queue, sizeof(e712.queue));
          } else if (!domain_flush()) {
            return false;
          }
        }
        if (e712.show_once == SHOW_SAFE) {
          if (!review_approved(safe_intro() ? EIP712_LEAF_OK
                                            : EIP712_LEAF_CANCELLED))
            return false;
          e712.domain_value_confirmed = true;
        }
        if (e712.require_definition && !e712.definition_accepted) {
          memzero(&next_step, sizeof(next_step));
          next_step.kind = EIP712_REQ_DEFINITION;
          e712.waiting = EIP712_IDLE;
          return true;
        }
      }
      e712.phase = PH_MEMBER;
      request_struct(e712.stack[e712.depth - 1].u.s.type);
      return true;
    }

    case PH_MEMBER: {
      Eip712Frame* f = &e712.stack[e712.depth - 1];
      f->member_count = (uint8_t)ack->members_count;
      /* A nested member-less struct has no leaf to show, so its presence, or
       * an array's element count of it, would be signed unseen. An empty
       * root is named on the final screen and flagged there as empty. */
      if (f->member_count == 0 && e712.depth > 1) {
        fail("EIP-712 struct has no members");
        return false;
      }
      if (f->member_index >= f->member_count) {
        complete_frame();
        return walk_continues();
      }
      if (f->slot_base + f->member_count > EIP712_MAX_SLOTS) {
        fail("EIP-712 document too wide for this device");
        return false;
      }

      const EthereumTypedDataStructAck_EthereumStructMember* m =
          &ack->members[f->member_index];
      e712.pending_data_type = (uint8_t)m->type.data_type;
      e712.pending_has_size = m->type.has_size;
      e712.pending_size = m->type.size;
      strlcpy(e712.pending_name, m->name, sizeof(e712.pending_name));

      /* The facts hold one leaf per domain member. An array or a struct
       * under one of their names is shown and hashed like any other, but
       * nothing may bind to that domain. */
      if (e712.root == 0 && e712.depth == 1 &&
          (m->type.array_levels_count > 0 ||
           m->type.data_type ==
               EthereumTypedDataStructAck_EthereumDataType_STRUCT)) {
        const int index = domain_member_index(m->name);
        if (index < 5)
          e712.domain_facts.domain_present |=
              (uint8_t)(1u << index) | EIP712_DOMAIN_UNBINDABLE;
      }

      if (m->type.array_levels_count > 0) {
        if (e712.depth >= EIP712_MAX_DEPTH || m->type.array_levels_count > 4) {
          fail("EIP-712 array nests too deeply for this device");
          return false;
        }
        /* Stage the frame without pushing it, so member_path points AT the
         * array while its length is requested. */
        Eip712Frame* arr = &e712.stack[e712.depth];
        memzero(arr, sizeof(*arr));
        arr->is_array = true;
        arr->slot_base = f->slot_base + f->member_count;
        if (!stage_label(arr, m->name)) {
          fail("EIP-712 member path too long for this device");
          return false;
        }
        arr->u.a.elem_data_type = (uint8_t)m->type.data_type;
        arr->u.a.elem_has_size = m->type.has_size;
        arr->u.a.elem_size = m->type.size;
        arr->u.a.elem_type = EIP712_NO_TYPE;
        if (m->type.data_type ==
                EthereumTypedDataStructAck_EthereumDataType_STRUCT &&
            m->type.has_struct_name) {
          arr->u.a.elem_type = names_intern(&e712.types, m->type.struct_name);
          if (arr->u.a.elem_type == EIP712_NO_TYPE) {
            fail("EIP-712 type graph too large or malformed");
            return false;
          }
        }
        arr->u.a.levels_total = (uint8_t)m->type.array_levels_count;
        arr->u.a.level_index = 0;
        memcpy(arr->u.a.array_levels, m->type.array_levels,
               sizeof(arr->u.a.array_levels));
        /* Solidity writes the outermost dimension last: T[2][3] is three
         * arrays of two T values. */
        e712.pending_declared_dim =
            arr->u.a.array_levels[arr->u.a.levels_total - 1u];
        e712.want_array_len = true;
        request_value();
        return true;
      }

      if (m->type.data_type ==
          EthereumTypedDataStructAck_EthereumDataType_STRUCT) {
        if (e712.depth >= EIP712_MAX_DEPTH) {
          fail("EIP-712 document nests too deeply for this device");
          return false;
        }
        if (!m->type.has_struct_name) {
          fail("EIP-712 struct member has no type name");
          return false;
        }
        Eip712Frame* child = &e712.stack[e712.depth];
        memzero(child, sizeof(*child));
        child->u.s.type = names_intern(&e712.types, m->type.struct_name);
        if (child->u.s.type == EIP712_NO_TYPE) {
          fail("EIP-712 type graph too large or malformed");
          return false;
        }
        if (!stage_label(child, m->name)) {
          fail("EIP-712 member path too long for this device");
          return false;
        }
        /* Canonical Permit2 is described in words (SRS-7.16 §3.7); its type
         * hash fixes this member's struct type, so it has no screen here. */
        if (e712.domain_mode != DOMAIN_PERMIT2 &&
            !review_approved(eip712_confirm_struct(&m->type)))
          return false;
        child->slot_base = f->slot_base + f->member_count;
        e712.depth++;
        begin_type_hash();
        return true;
      }

      request_value();
      return true;
    }
    default:
      fail("EIP-712 internal state");
      return false;
  }
}

/* The pending leaf's type, as the walk recorded it. */
static void pending_field(Eip712FieldType* field) {
  memzero(field, sizeof(*field));
  field->data_type = (Eip712DataType)e712.pending_data_type;
  field->has_size = e712.pending_has_size;
  field->size = e712.pending_size;
}

/* The leaf's encodeData word: into its slot, or the streamed array. */
static void finish_leaf(const uint8_t word[32]) {
  Eip712Frame* f = &e712.stack[e712.depth - 1];
  if (array_streams(f)) {
    array_sponge_absorb(word);
  } else if (array_hashes(f)) {
    keccak_Update(&e712.hash, word, 32);
  } else {
    memcpy(e712.pool[f->slot_base + f->member_index], word, 32);
  }
  f->member_index++;
  advance_after_slot();
}

/* ── Chunked values ──────────────────────────────────────────────────
 * A dynamic `bytes` or `string` leaf over EIP712_MAX_LEAF arrives in chunks
 * of that size. Each is hashed as it arrives (the leaf is keccak(value), so
 * streaming is exact) and shown in numbered parts counted over the WHOLE
 * value. Hex parts follow from the length alone. A string's do not (one byte
 * draws as one to four characters), so a string is read twice: the first
 * pass checks its UTF-8 and counts its parts before anything is shown, the
 * second shows them, and the two passes must hash alike. */

/* " (99999/99999)": the widest counter of a chunked value. */
#define EIP712_CHUNK_COUNTER 14
#define EIP712_MAX_PARTS 99999u

/* The pending leaf's labels, and the characters left for each part. */
static bool chunk_labels(const Eip712FieldType* field, char* type_name,
                         char* path, size_t* budget) {
  if (!eip712_type_name(field, type_name, EIP712_MAX_TYPE_NAME) ||
      !leaf_path(path, EIP712_MAX_PATH))
    return false;
  const size_t fixed =
      strlen(path) + 1 + strlen(type_name) + 2 + EIP712_CHUNK_COUNTER;
  if (fixed + 8 > EIP712_BODY_MAX) return false;
  *budget = EIP712_BODY_MAX - fixed;
  return true;
}

/* How many parts render_part() splits `len` bytes of hex into. */
static uint32_t hex_parts(uint32_t len, bool first, size_t budget) {
  uint32_t parts = 0;
  if (first) {
    const size_t lead = (budget - 2) / 2;
    parts = 1;
    len = len > lead ? len - (uint32_t)lead : 0;
  }
  const size_t per = budget / 2;
  return parts + (uint32_t)((len + per - 1) / per);
}

/* One chunk's parts: counted (string pass one) or shown. */
static Eip712LeafResult chunk_parts(const char* path, const char* type_name,
                                    Eip712Render how, const uint8_t* value,
                                    size_t len, bool first, size_t budget) {
  char part[BODY_CHAR_MAX];
  size_t consumed = 0;
  for (size_t offset = 0; offset < len; offset += consumed) {
    if (!render_part(how, value, len, offset, first, part, budget, &consumed) ||
        consumed == 0)
      return EIP712_LEAF_INVALID;
    if (!e712.chunk.showing) {
      if (++e712.chunk.parts > EIP712_MAX_PARTS) return EIP712_LEAF_INVALID;
      continue;
    }
    if (e712.chunk.shown >= e712.chunk.parts) return EIP712_LEAF_INVALID;
    e712.chunk.shown++;
    if (value_shown(e712.chunk.total) &&
        !confirm(ButtonRequestType_ButtonRequest_Other, leaf_title(),
                 "%s (%u/%u)\n%s: %s", path, (unsigned)e712.chunk.shown,
                 (unsigned)e712.chunk.parts, type_name, part))
      return EIP712_LEAF_CANCELLED;
  }
  return EIP712_LEAF_OK;
}

static void request_chunk(void) {
  request_value();
  next_step.has_value_offset = true;
  next_step.value_offset = e712.chunk.offset;
}

/* Count or show one chunk, absorb it, and ask for the next. */
static bool chunk_absorb(const Eip712FieldType* field, const uint8_t* bytes,
                         uint16_t len) {
  const bool text =
      field->data_type == EthereumTypedDataStructAck_EthereumDataType_STRING;
  if (native_safe()) {
    if (!safe_bytes(bytes, len)) return false;
  } else {
    char type_name[EIP712_MAX_TYPE_NAME];
    char path[EIP712_MAX_PATH];
    size_t budget;
    if (!chunk_labels(field, type_name, path, &budget)) {
      fail("EIP-712 value cannot be displayed");
      return false;
    }
    if (!e712.chunk.showing &&
        !confirm_utf8_feed(&e712.chunk.utf8, bytes, len)) {
      fail("EIP-712 value does not match its declared type");
      return false;
    }
    if (e712.chunk.showing) {
      const bool last = e712.chunk.offset + len == e712.chunk.total;
      if (!multisend_reviewed(bytes, len, last)) return false;
      if (last &&
          !review_approved(
              safe_delegate_approved(field, bytes, len, e712.chunk.offset == 0)
                  ? EIP712_LEAF_OK
                  : EIP712_LEAF_CANCELLED))
        return false;
    }
    const Eip712LeafResult parts = chunk_parts(
        path, type_name, text ? EIP712_RENDER_ESCAPED : EIP712_RENDER_HEX,
        bytes, len, e712.chunk.offset == 0, budget);
    if (!e712.chunk.showing && parts != EIP712_LEAF_OK) {
      fail("EIP-712 value cannot be displayed");
      return false;
    }
    if (e712.chunk.showing && !review_approved(parts)) return false;
  }
  keccak_Update(&e712.hash, bytes, len);
  e712.chunk.offset += len;
  if (e712.chunk.offset < e712.chunk.total) {
    request_chunk();
    return true;
  }

  uint8_t word[32];
  keccak_Final(&e712.hash, word);
  if (!e712.chunk.showing) {
    if (e712.chunk.utf8.need != 0) {
      fail("EIP-712 value does not match its declared type");
      return false;
    }
    /* Counted and checked whole: now show it, from the start. */
    memcpy(e712.chunk.counted, word, 32);
    e712.chunk.showing = true;
    e712.chunk.offset = 0;
    keccak_256_Init(&e712.hash);
    request_chunk();
    return true;
  }
  if (text && memcmp(word, e712.chunk.counted, 32) != 0) {
    fail("EIP-712 value changed while it was shown");
    return false;
  }
  if (e712.chunk.shown != e712.chunk.parts) {
    fail("EIP-712 value cannot be displayed");
    return false;
  }
  memzero(&e712.chunk, sizeof(e712.chunk));
  finish_leaf(word);
  return walk_continues();
}

static bool review_leaf_approval(const Eip712FieldType* field,
                                 const uint8_t* value, uint16_t len) {
  if (field->data_type != EthereumTypedDataStructAck_EthereumDataType_BYTES ||
      field->has_size)
    return true;
  /* Ordinary bytes keep develop's approve/increaseAllowance policy;
   * increaseApproval is read only in SafeTx data. */
  if (!safe_data() && (len < 68 || (memcmp(value, "\x09\x5e\xa7\xb3", 4) &&
                                    memcmp(value, "\x39\x50\x93\x51", 4))))
    return true;
  const Eip712LeafResult result =
      review_embedded_approval(value, len, safe_tx_to());
  if (result == EIP712_LEAF_INVALID) {
    fail("Malformed ERC20 approval");
    return false;
  }
  return result == EIP712_LEAF_OK || review_approved(result);
}

/* The first chunk: value_total_length names the whole value's length. */
static bool chunk_begin(const Eip712FieldType* field,
                        const EthereumTypedDataValueAck* ack) {
  const bool text =
      field->data_type == EthereumTypedDataStructAck_EthereumDataType_STRING;
  if (!text &&
      !(field->data_type == EthereumTypedDataStructAck_EthereumDataType_BYTES &&
        !field->has_size)) {
    fail("EIP-712 value cannot be chunked");
    return false;
  }
  /* The domain's facts are read from whole values; none is ever this long. */
  if (e712.root == 0) {
    fail("EIP-712 domain value too long");
    return false;
  }
  if (ack->value_total_length <= EIP712_MAX_LEAF) {
    fail("EIP-712 value chunk has the wrong length");
    return false;
  }
  if (ack->value_total_length > EIP712_MAX_VALUE) {
    fail("EIP-712 value too long for this device");
    return false;
  }
  if (ack->value.size != EIP712_MAX_LEAF) {
    fail("EIP-712 value chunk has the wrong length");
    return false;
  }
  memzero(&e712.chunk, sizeof(e712.chunk));
  e712.chunk.total = ack->value_total_length;
  e712.chunk.showing = !text;
  if (!text && !native_safe()) {
    char type_name[EIP712_MAX_TYPE_NAME];
    char path[EIP712_MAX_PATH];
    size_t budget;
    if (!chunk_labels(field, type_name, path, &budget)) {
      fail("EIP-712 value cannot be displayed");
      return false;
    }
    for (uint32_t at = 0; at < e712.chunk.total; at += EIP712_MAX_LEAF) {
      const uint32_t left = e712.chunk.total - at;
      e712.chunk.parts += hex_parts(
          left < EIP712_MAX_LEAF ? left : EIP712_MAX_LEAF, at == 0, budget);
    }
    if (e712.chunk.parts > EIP712_MAX_PARTS) {
      fail("EIP-712 value cannot be displayed");
      return false;
    }
    if (!review_leaf_approval(field, ack->value.bytes, ack->value.size))
      return false;
  }
  if (!native_safe() &&
      !multisend_begin(field, ack->value.bytes, ack->value.size))
    return false;
  keccak_256_Init(&e712.hash);
  return chunk_absorb(field, ack->value.bytes, ack->value.size);
}

/* A later chunk: exactly the bytes at the offset asked for. */
static bool chunk_next(const EthereumTypedDataValueAck* ack) {
  if (!ack->has_value_offset || ack->value_offset != e712.chunk.offset ||
      ack->has_value_total_length) {
    fail("EIP-712 value chunk out of order");
    return false;
  }
  const uint32_t left = e712.chunk.total - e712.chunk.offset;
  if (ack->value.size != (left < EIP712_MAX_LEAF ? left : EIP712_MAX_LEAF)) {
    fail("EIP-712 value chunk has the wrong length");
    return false;
  }
  Eip712FieldType field;
  pending_field(&field);
  return chunk_absorb(&field, ack->value.bytes, ack->value.size);
}

bool eip712_stream_on_value(const EthereumTypedDataValueAck* ack) {
  if (!e712.active || e712.waiting != EIP712_WANT_VALUE) {
    fail("Unexpected EIP-712 value");
    return false;
  }
  e712.waiting = EIP712_IDLE;

  if (e712.chunk.total != 0) return chunk_next(ack);
  /* Only a request that names an offset may be answered with one. */
  if (ack->has_value_offset) {
    fail("EIP-712 value chunk out of order");
    return false;
  }
  if (e712.root == 1 && e712.leaf != UINT16_MAX) e712.leaf++;

  if (e712.want_array_len) {
    /* Big-endian uint16. Anything else is a host not speaking this protocol. */
    if (ack->value.size != 2 || ack->has_value_total_length) {
      fail("EIP-712 array length must be two bytes");
      return false;
    }
    uint16_t len = (uint16_t)((ack->value.bytes[0] << 8) | ack->value.bytes[1]);
    Eip712Frame* arr = &e712.stack[e712.depth];

    /* A fixed dimension is in typeHash; any other count signs another type. */
    if (e712.pending_declared_dim != 0 && len != e712.pending_declared_dim) {
      fail("EIP-712 array length does not match its declared size");
      return false;
    }
    if (e712.array_owner == 0) {
      /* Only arrays nested inside this one keep their elements in slots. */
      memzero(e712.array_sponge, sizeof(e712.array_sponge));
      e712.array_sponge_bytes = 0;
      e712.array_owner = (uint8_t)(e712.depth + 1);
    } else if (e712.hash_owner == 0 && array_of_fixed_leaves(arr)) {
      /* UniswapX V3 curve points: relativeAmounts inside baseOutputs[]. */
      keccak_256_Init(&e712.hash);
      e712.hash_owner = (uint8_t)(e712.depth + 1);
    } else if ((uint32_t)arr->slot_base + len > EIP712_MAX_SLOTS) {
      fail("EIP-712 array is too long for this device");
      return false;
    }
    /* The outer array screen includes every declared dimension. Empty inner
     * arrays still need their own screen because they have no leaf values.
     * Any other inner count has no screen, so no walk has it left to show. */
    if (e712.domain_mode == DOMAIN_QUEUED && !domain_flush()) return false;
    if (len == 0 || arr->u.a.level_index == 0) {
      if (!review_approved(eip712_confirm_array(arr, len))) return false;
    } else {
      eip712_stream_leaf_covered();
    }

    arr->u.a.array_len = len;
    arr->member_index = 0;
    e712.depth++;
    e712.want_array_len = false;

    if (len == 0) {
      /* An empty array still hashes -- keccak of no bytes at all. */
      complete_frame();
      return walk_continues();
    }
    drive_array_element();
    return walk_continues();
  }

  Eip712FieldType rebuilt;
  pending_field(&rebuilt);
  const Eip712FieldType* field = &rebuilt;
  const uint8_t* bytes = ack->value.bytes;
  uint16_t len = ack->value.size;
  if (e712.domain_mode == DOMAIN_QUEUED && ack->has_value_total_length &&
      !domain_flush())
    return false;
  if (ack->has_value_total_length) return chunk_begin(field, ack);

  /* Validate before drawing and before absorbing. */
  if (!eip712_validate_leaf(field, bytes, len)) {
    fail("EIP-712 value does not match its declared type");
    return false;
  }
  if (native_safe()) {
    if ((e712.safe_message || e712.stack[0].member_index == 2) &&
        !safe_bytes(bytes, len))
      return false;
  } else {
    if (!review_leaf_approval(field, bytes, len)) return false;
    if (e712.root == 0 && e712.depth == 1 &&
        !eip712_domain_facts_observe(&e712.domain_facts, e712.pending_name,
                                     field, bytes, len)) {
      fail("EIP-712 domain binding is invalid");
      return false;
    }

    if (!multisend_begin(field, bytes, len)) return false;
    if (!multisend_reviewed(bytes, len, true)) return false;
    if (!review_approved(safe_delegate_approved(field, bytes, len, true)
                             ? EIP712_LEAF_OK
                             : EIP712_LEAF_CANCELLED))
      return false;

    if (e712.domain_mode == DOMAIN_PERMIT2 && e712.root == 1) {
      /* Canonical Permit2: captured from these bytes and described in words,
       * every value, before signing; an unlimited allowance is stated there. */
      permit2_capture(bytes, len);
      e712.message_value_confirmed = true;
    } else if (e712.domain_mode == DOMAIN_QUEUED && e712.root == 0 &&
               domain_queue_leaf(field, bytes, len)) {
      /* Queued; shown in order if this does not prove to be Permit2. */
    } else {
      if (e712.domain_mode == DOMAIN_QUEUED && !domain_flush()) return false;
      /* Display and absorb from the SAME buffer: no second read can differ. */
      if (!review_approved(eip712_confirm_leaf(field, bytes, len)))
        return false;
      if (e712.root == 1 && erc20_permit_reviewable()) {
        erc20_permit_capture(bytes, len);
        if (unlimited_permit_text(field, bytes, len))
          e712.erc20_unlimited = true;
      }
    }
  }
  const Eip712Frame* f = &e712.stack[e712.depth - 1];
  uint8_t word[32];
  if (!eip712_encode_leaf(field, bytes, len, word)) {
    fail("EIP-712 value could not be encoded");
    return false;
  }
  if (!native_safe() && e712.root == 1 && !f->is_array &&
      field->data_type == EthereumTypedDataStructAck_EthereumDataType_ADDRESS &&
      strcmp(e712.pending_name, "to") == 0 &&
      strcmp(e712.types.names[f->u.s.type], "SafeTx") == 0)
    e712.safe_to_slot = (uint8_t)(f->slot_base + f->member_index + 1);
  finish_leaf(word);
  return walk_continues();
}

bool eip712_stream_domain_facts(Eip712DomainFacts* facts) {
  /* Unbindable facts bind nothing: every ERC-7730 consumer fails closed. */
  if (!facts || unbindable() ||
      (!e712.active &&
       !(next_step.kind == EIP712_REQ_DONE && e712.require_definition &&
         e712.definition_accepted && e712.have_domain_separator)))
    return false;
  memcpy(facts, &e712.domain_facts, sizeof(*facts));
  return true;
}

bool eip712_stream_container_hash(uint16_t source_index, uint8_t value[32]) {
  if (!value || !e712.active || unbindable()) return false;
  if (source_index == 5 && e712.have_domain_separator) {
    memcpy(value, e712.domain_separator, 32);
    return true;
  }
  if (source_index == 6 && e712.domain_facts.has_primary_type_hash) {
    memcpy(value, e712.domain_facts.primary_type_hash, 32);
    return true;
  }
  return false;
}

bool eip712_stream_signer_path(uint32_t address_n[6], size_t* count) {
  /* An empty path is the root key, exactly as signing derives it. */
  if (!address_n || !count || !e712.require_definition ||
      e712.address_n_count > 6)
    return false;
  memcpy(address_n, e712.address_n, e712.address_n_count * sizeof(uint32_t));
  *count = e712.address_n_count;
  return true;
}

bool eip712_stream_definition_accepted(void) {
  if (!e712.active || !e712.require_definition ||
      !e712.domain_facts.has_primary_type_hash || unbindable() ||
      e712.definition_accepted || next_step.kind != EIP712_REQ_DEFINITION)
    return false;
  e712.definition_accepted = true;
  e712.phase = PH_MEMBER;
  request_struct(e712.stack[e712.depth - 1].u.s.type);
  return true;
}
