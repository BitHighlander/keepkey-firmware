
/*
 * Copyright (c) 2022 markrypto  (cryptoakorn@gmail.com)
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

/*
    Produces hashes based on the metamask v4 rules. This is different from the
   EIP-712 spec in how arrays of structs are hashed but is compatable with
   metamask. See https://github.com/MetaMask/eth-sig-util/pull/107

    eip712 data rules:
    Parser wants to see C strings, not javascript strings:
        requires all complete json message strings to be enclosed by braces,
   i.e., { ... } Cannot have entire json string quoted, i.e., "{ ... }" will not
   work. Remove all quote escape chars, e.g., {"types":  not  {\"types\": ints:
   Strings representing ints must fit into a long size (64-bits). Note: Do not
   prefix ints or uints with 0x All hex and byte strings must be big-endian Byte
   strings and address should be prefixed by 0x
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keepkey/board/confirm_sm.h"
#include "keepkey/board/memory.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/eip712.h"
#include "keepkey/firmware/tiny-json.h"
#include "trezor/crypto/sha3.h"
#include "trezor/crypto/memzero.h"

static const char* udefList[MAX_USERDEF_TYPES] = {0};
static dm confirmProp;

static const char* nameForValue;

static bool append_type_string(char* dest, const char* value) {
  if (!dest || !value) return false;
  const size_t used = strnlen(dest, STRBUFSIZE + 1);
  const size_t added = strlen(value);
  if (used > STRBUFSIZE || added > STRBUFSIZE - used) return false;
  memcpy(dest + used, value, added + 1);
  return true;
}

static bool parse_bounded_decimal(const char** cursor, size_t limit,
                                  size_t* value) {
  const char* p = *cursor;
  if (*p < '0' || *p > '9') return false;

  size_t parsed = 0;
  while (*p >= '0' && *p <= '9') {
    const size_t digit = (size_t)(*p - '0');
    if (parsed > (limit - digit) / 10) return false;
    parsed = parsed * 10 + digit;
    p++;
  }
  *cursor = p;
  *value = parsed;
  return true;
}

static bool parse_array_suffix(const char* suffix, bool* fixed,
                               size_t* expected) {
  *fixed = false;
  *expected = 0;
  if (*suffix == '\0') return true;
  if (*suffix++ != '[') return false;
  if (*suffix == ']') return suffix[1] == '\0';

  size_t count = 0;
  if (!parse_bounded_decimal(&suffix, (size_t)-1, &count) || count == 0 ||
      suffix[0] != ']' || suffix[1] != '\0') {
    return false;
  }
  *fixed = true;
  *expected = count;
  return true;
}

static bool type_array_suffix_is_valid(const char* suffix) {
  bool fixed = false;
  size_t expected = 0;
  return parse_array_suffix(suffix, &fixed, &expected);
}

static bool fixed_array_cardinality_matches(const char* type,
                                            const json_t* value) {
  const char* suffix = strchr(type, '[');
  if (!suffix) return true;

  bool fixed = false;
  size_t expected = 0;
  if (!parse_array_suffix(suffix, &fixed, &expected)) return false;
  if (!fixed) return true;
  if (json_getType(value) != JSON_ARRAY) return false;

  size_t actual = 0;
  for (const json_t* element = json_getChild(value); element;
       element = json_getSibling(element)) {
    if (++actual > expected) return false;
  }
  return actual == expected;
}

static bool type_matches(const char* type, const char* base) {
  const size_t len = strlen(base);
  return strncmp(type, base, len) == 0 &&
         type_array_suffix_is_valid(type + len);
}

static bool type_is_integer(const char* type, const char* prefix) {
  const size_t prefix_len = strlen(prefix);
  if (strncmp(type, prefix, prefix_len) != 0) return false;
  const char* p = type + prefix_len;
  size_t bits = 0;
  /* EIP-712 only defines uint8..uint256 / int8..int256. A bare "int"/"uint"
   * or a width with a leading zero ("int08") is not a canonical type name and
   * would hash to a different typehash than the canonical spelling. */
  if (*p < '1' || *p > '9') return false;
  if (!parse_bounded_decimal(&p, 256, &bits)) return false;
  if (bits < 8 || bits > 256 || (bits % 8) != 0) return false;
  return type_array_suffix_is_valid(p);
}

static unsigned integer_type_width(const char* type, const char* prefix) {
  const char* p = type + strlen(prefix);
  if (*p < '0' || *p > '9') return 256;
  size_t bits = 0;
  if (!parse_bounded_decimal(&p, 256, &bits)) return 256;
  return (unsigned)bits;
}

static bool type_is_bytes(const char* type, unsigned* byte_size,
                          bool* dynamic) {
  if (strncmp(type, "bytes", 5) != 0) return false;
  const char* p = type + 5;
  if (*p == '\0' || *p == '[') {
    if (!type_array_suffix_is_valid(p)) return false;
    *byte_size = 0;
    *dynamic = true;
    return true;
  }
  size_t size = 0;
  if (*p < '1' || *p > '9') return false; /* no bytes0, no bytes01 */
  if (!parse_bounded_decimal(&p, 32, &size) || size == 0 ||
      !type_array_suffix_is_valid(p))
    return false;
  *byte_size = (unsigned)size;
  *dynamic = false;
  return true;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool hex_string_is_valid(const char* string, size_t expected_bytes,
                                bool exact_size) {
  if (!string || strlen(string) < 2 || string[0] != '0' || string[1] != 'x')
    return false;
  const size_t chars = strlen(string + 2);
  if ((chars & 1) != 0 || (exact_size && chars != 2 * expected_bytes))
    return false;
  for (size_t i = 0; i < chars; i++) {
    if (hex_nibble(string[i + 2]) < 0) return false;
  }
  return true;
}

/* Encode canonical decimal integers directly into a 256-bit ABI word.
 * strtoll rejects valid uint64..uint256 values above INT64_MAX. */
static bool encode_canonical_integer(const char* type, const char* text,
                                     bool is_uint, uint8_t encoded[32]) {
  if (!text) return false;
  const bool negative = text[0] == '-';
  if (negative && is_uint) return false;
  const char* digits = text + (negative ? 1 : 0);
  if (*digits == '\0' || (digits[0] == '0' && (digits[1] != '\0' || negative)))
    return false;

  uint8_t magnitude[32] = {0};
  for (const char* p = digits; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
    uint16_t carry = (uint16_t)(*p - '0');
    for (size_t i = sizeof(magnitude); i-- > 0;) {
      carry += (uint16_t)magnitude[i] * 10;
      magnitude[i] = (uint8_t)carry;
      carry >>= 8;
    }
    if (carry != 0) return false;
  }

  const unsigned bits = integer_type_width(type, is_uint ? "uint" : "int");
  uint8_t limit[32] = {0};
  if (is_uint) {
    memset(limit + sizeof(limit) - bits / 8, 0xff, bits / 8);
  } else {
    const size_t byte = sizeof(limit) - 1 - (bits - 1) / 8;
    const uint8_t sign_bit = (uint8_t)(1u << ((bits - 1) % 8));
    limit[byte] = negative ? sign_bit : (uint8_t)(sign_bit - 1);
    if (!negative) memset(limit + byte + 1, 0xff, sizeof(limit) - byte - 1);
  }
  if (memcmp(magnitude, limit, sizeof(magnitude)) > 0) return false;

  memcpy(encoded, magnitude, sizeof(magnitude));
  if (negative) {
    uint16_t carry = 1;
    for (size_t i = sizeof(magnitude); i-- > 0;) {
      carry += (uint8_t)~encoded[i];
      encoded[i] = (uint8_t)carry;
      carry >>= 8;
    }
  }
  return true;
}

/* A name that has the shape of an elementary integer/bytes type (int, uintN,
 * bytesN with digits directly after the prefix, or a bare int/uint) but was
 * not accepted as one (bytes0, bytes33, int7, int08, bare int, ...) must not
 * silently become a user-defined struct name. Callers test the valid forms
 * first. Names such as "intent" or "bytesLike" are ordinary struct names. */
static bool type_has_reserved_shape(const char* type) {
  static const char* const prefixes[] = {"uint", "int", "bytes"};
  for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
    const size_t len = strlen(prefixes[i]);
    if (strncmp(type, prefixes[i], len) != 0) continue;
    const char next = type[len];
    if (next >= '0' && next <= '9') return true;
    if (i < 2 && (next == '\0' || next == '[')) return true;
  }
  return false;
}

int encodableType(const char* typeStr) {
  int ctr;

  if (!typeStr || typeStr[0] == '\0') return NOT_ENCODABLE;

  if (type_matches(typeStr, "address")) {
    return ADDRESS;
  }
  if (type_matches(typeStr, "string")) {
    return STRING;
  }
  if (type_is_integer(typeStr, "int")) {
    return INT;
  }
  if (type_is_integer(typeStr, "uint")) {
    return UINT;
  }
  unsigned byte_size = 0;
  bool dynamic = false;
  if (type_is_bytes(typeStr, &byte_size, &dynamic)) {
    return dynamic ? BYTES : BYTES_N;
  }
  if (type_matches(typeStr, "bool")) {
    return BOOL;
  }
  if (type_has_reserved_shape(typeStr)) {
    return NOT_ENCODABLE;
  }

  // See if type already defined. If so, skip, otherwise add it to list
  for (ctr = 0; ctr < MAX_USERDEF_TYPES; ctr++) {
    char typeNoArrTok[MAX_TYPESTRING] = {0};

    strncpy(typeNoArrTok, typeStr, sizeof(typeNoArrTok) - 1);
    strtok(typeNoArrTok, "[");  // eliminate the array tokens if there

    if (udefList[ctr] != 0) {
      const size_t previous_len = strcspn(udefList[ctr], "[");
      const size_t candidate_len = strlen(typeNoArrTok);
      if (previous_len == candidate_len &&
          strncmp(udefList[ctr], typeNoArrTok, candidate_len) == 0) {
        return PREV_USERDEF;
      }

    } else {
      udefList[ctr] = typeStr;
      return UDEF_TYPE;
    }
  }
  if (ctr == MAX_USERDEF_TYPES) {
    return TOO_MANY_UDEFS;
  }

  return NOT_ENCODABLE;  // not encodable
}

/*
    Entry:
            eip712Types points to eip712 json type structure to parse
            typeS points to the type to parse from jType
            typeStr points to caller allocated, zeroized string buffer of size
   STRBUFSIZE+1 Exit: typeStr points to hashable type string returns error list
   status

    NOTE: reentrant!
*/
int parseType(const json_t* eip712Types, const char* typeS, char* typeStr) {
  json_t const *tarray, *pairs;
  const json_t* jType;
  char append[STRBUFSIZE + 1] = {0};
  const char* typeType = NULL;
  const json_t* obTest;
  const char* nameTest;

  if (NULL == (jType = json_getProperty(eip712Types, typeS))) {
    return JSON_TYPE_S_ERR;
  }

  if (NULL == (nameTest = json_getName(jType))) {
    return JSON_TYPE_S_NAMEERR;
  }

  if (!append_type_string(typeStr, nameTest) ||
      !append_type_string(typeStr, "(")) {
    return UDEF_NAME_ERROR;
  }

  tarray = json_getChild(jType);
  while (tarray != 0) {
    if (NULL == (pairs = json_getChild(tarray))) {
      return JSON_NO_PAIRS;
    }
    // should be type JSON_TEXT
    if (pairs->type != JSON_TEXT) {
      return JSON_PAIRS_NOTEXT;
    } else {
      if (NULL == (obTest = json_getSibling(pairs))) {
        return JSON_NO_PAIRS_SIB;
      }
      typeType = json_getValue(obTest);
      int encTest = encodableType(typeType);
      if (encTest == UDEF_TYPE) {
        // This is a user-defined type, parse it and append later
        if (']' == typeType[strlen(typeType) - 1]) {
          // array of structs. To parse name, remove array tokens.
          char typeNoArrTok[MAX_TYPESTRING] = {0};
          strncpy(typeNoArrTok, typeType, sizeof(typeNoArrTok) - 1);
          if (strlen(typeNoArrTok) < strlen(typeType)) {
            return UDEF_NAME_ERROR;
          }

          strtok(typeNoArrTok, "[");
          int errRet;
          if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
            return errRet;
          }
          if (SUCCESS !=
              (errRet = parseType(eip712Types, typeNoArrTok, append))) {
            return errRet;
          }
        } else {
          int errRet;
          if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
            return errRet;
          }
          if (SUCCESS != (errRet = parseType(eip712Types, typeType, append))) {
            return errRet;
          }
        }
      } else if (encTest == TOO_MANY_UDEFS) {
        return UDEFS_OVERFLOW;
      } else if (encTest == NOT_ENCODABLE) {
        return TYPE_NOT_ENCODABLE;
      }

      const char* pVal = json_getValue(pairs);
      if (NULL == pVal) {
        return JSON_NOPAIRVAL;
      }
      if (!append_type_string(typeStr, typeType) ||
          !append_type_string(typeStr, " ") ||
          !append_type_string(typeStr, pVal) ||
          !append_type_string(typeStr, ",")) {
        return UDEF_NAME_ERROR;
      }
    }
    tarray = json_getSibling(tarray);
  }
  // typeStr ends with a ',' unless there are no parameters to the type.
  if (typeStr[strlen(typeStr) - 1] == ',') {
    // replace last comma with a paren
    typeStr[strlen(typeStr) - 1] = ')';
  } else {
    // append paren, there are no parameters
    if (!append_type_string(typeStr, ")")) return UDEF_NAME_ERROR;
  }
  if (strlen(append) > 0) {
    if (!append_type_string(typeStr, append)) return UDEF_NAME_ERROR;
  }

  return SUCCESS;
}

int encAddress(const char* string, uint8_t* encoded) {
  if (!string) {
    return ADDR_STRING_NULL;
  }
  if (strlen(string) != ADDRESS_SIZE ||
      !hex_string_is_valid(string, 20, true)) {
    return ADDR_STRING_VFLOW;
  }

  memset(encoded, 0, 12);
  for (size_t i = 0; i < 20; i++) {
    encoded[12 + i] = (uint8_t)((hex_nibble(string[2 + 2 * i]) << 4) |
                                hex_nibble(string[3 + 2 * i]));
  }
  return SUCCESS;
}

int encString(const char* string, uint8_t* encoded) {
  struct SHA3_CTX strCtx;

  sha3_256_Init(&strCtx);
  sha3_Update(&strCtx, (const unsigned char*)string, (size_t)strlen(string));
  keccak_Final(&strCtx, encoded);
  return SUCCESS;
}

int encodeBytes(const char* string, uint8_t* encoded) {
  if (!hex_string_is_valid(string, 0, false)) return GENERAL_ERROR;
  struct SHA3_CTX byteCtx;
  const char* valStrPtr = string + 2;

  sha3_256_Init(&byteCtx);
  while (*valStrPtr != '\0') {
    const uint8_t valByte =
        (uint8_t)((hex_nibble(valStrPtr[0]) << 4) | hex_nibble(valStrPtr[1]));
    sha3_Update(&byteCtx, &valByte, sizeof(valByte));
    valStrPtr += 2;
  }
  keccak_Final(&byteCtx, encoded);
  return SUCCESS;
}

int encodeBytesN(const char* typeT, const char* string, uint8_t* encoded) {
  unsigned byteTypeSize = 0;
  bool dynamic = false;
  if (!type_is_bytes(typeT, &byteTypeSize, &dynamic) || dynamic) {
    return BYTESN_SIZE_ERROR;
  }
  if (!hex_string_is_valid(string, byteTypeSize, true)) {
    return BYTESN_STRING_ERROR;
  }
  memset(encoded, 0, 32);
  for (size_t i = 0; i < byteTypeSize; i++) {
    encoded[i] = (uint8_t)((hex_nibble(string[2 + 2 * i]) << 4) |
                           hex_nibble(string[3 + 2 * i]));
  }
  return SUCCESS;
}

int confirmName(const char* name, bool valAvailable) {
  (void)valAvailable;
  if (!name) return GENERAL_ERROR;
  nameForValue = name;
  if (!confirm_bytes(ButtonRequestType_ButtonRequest_Other, "EIP-712 Field",
                     (const uint8_t*)name, strlen(name))) {
    return USER_CANCELLED;
  }
  return SUCCESS;
}

int confirmValue(const char* value) {
  /* A NULL value is a parse failure, not a refusal: reporting it as
     USER_CANCELLED would send FailureType_Failure_ActionCancelled for a
     malformed message. It must never reach confirm_bytes(). */
  if (!value) return GENERAL_ERROR;
  if (!confirm_bytes(ButtonRequestType_ButtonRequest_Other,
                     nameForValue ? "EIP-712 Value" : "MESSAGE DATA",
                     (const uint8_t*)value, strlen(value))) {
    return USER_CANCELLED;
  }
  return SUCCESS;
}

static const char *dsname = NULL, *dsversion = NULL, *dschainId = NULL,
                  *dsverifyingContract = NULL;
bool eip712_parse_canonical_u32(const char* text, uint32_t* value) {
  if (!text || !value || text[0] == '\0') return false;
  if (text[0] == '0' && text[1] != '\0') return false;

  uint32_t parsed = 0;
  for (const char* p = text; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') return false;
    const uint32_t digit = (uint32_t)(*p - '0');
    if (parsed > (UINT32_MAX - digit) / 10) return false;
    parsed = parsed * 10 + digit;
  }

  *value = parsed;
  return true;
}

/* 20 digits cover the full range of a 64-bit chain id. chainStr in
   dsConfirm() is written with a 32-byte bound and holds "chain " + this +
   ",  ", so up to 22 digits would reach the screen unclipped. */
#define DS_CHAINID_MAX_DIGITS 20

/* parseVals() hashes the domain's chainId as its declared type encodes it;
   dsConfirm() only formats the host's digits for its summary and never parses
   them into a number. Chain IDs above 2^32 are legal and in production (Palm
   is 11297108109), so validating the summary's copy with
   eip712_parse_canonical_u32() refused the whole domain separator on those
   chains over a number the summary never used. Keep only the property the
   screen needs: canonical base-10 digits, so the string shown cannot disagree
   with the value parseVals() hashed (e.g. "0x1" displays as 0x1 but encodes
   as 0), at most DS_CHAINID_MAX_DIGITS long. */
static bool dsChainIdIsDisplayable(const char* text) {
  if (!text || text[0] == '\0') return false;
  if (text[0] == '0' && text[1] != '\0') return false;

  size_t digits = 0;
  for (const char* p = text; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') return false;
    if (++digits > DS_CHAINID_MAX_DIGITS) return false;
  }
  return true;
}

static void clearDsVals(void) {
  dsname = NULL;
  dsversion = NULL;
  dschainId = NULL;
  dsverifyingContract = NULL;
}

/* Returns false for any EIP712Domain field name outside the four this
   device knows how to disclose on dsConfirm()'s screen. EIP-712 spec-legally
   allows others (e.g. "salt") -- without this, such a field would still get
   hashed into the domain separator via the ordinary per-field dispatch in
   parseVals(), with nothing on the domain summary screen ever showing it. */
bool marshallDsVals(const char* value) {
  if (!nameForValue) return false;
  if (0 == strncmp(nameForValue, "name", sizeof("name"))) {
    dsname = value;
    return true;
  }
  if (0 == strncmp(nameForValue, "version", sizeof("version"))) {
    dsversion = value;
    return true;
  }
  if (0 == strncmp(nameForValue, "chainId", sizeof("chainId"))) {
    dschainId = value;
    return true;
  }
  if (0 ==
      strncmp(nameForValue, "verifyingContract", sizeof("verifyingContract"))) {
    dsverifyingContract = value;
    return true;
  }
  return false;
}

static int confirmTypedValue(bool ds_vals, const char* value) {
  if (!value) return GENERAL_ERROR;
  if (ds_vals && !marshallDsVals(value)) return GENERAL_ERROR;
  return confirmValue(value);
}

int dsConfirm(void) {
  char name[41] = {0};
  char version[11] = {0};
  IconType iconNum = NO_ICON;
  char title[64] = {0};
  char* fillerStr = "";
  char chainStr[33] = {0};
  char verifyingContract[65] = {0};

  if (dsname != NULL) {
    strncpy(name, dsname, 40);
  }
  if (dsversion != NULL) {
    strncpy(version, dsversion, 10);
  }

  if (dsverifyingContract != NULL) {
    // Domain field names are host-controlled regardless of the declared type.
    // Validate the exact address before any summary uses it.
    if (!hex_string_is_valid(dsverifyingContract, 20, true)) {
      clearDsVals();
      return ADDR_STRING_VFLOW;
    }
    snprintf(verifyingContract, sizeof(verifyingContract),
             "Verifying Contract: %s", dsverifyingContract);
  }

  if (NULL != dschainId) {
    /* Merge note: the release branch parsed this with sscanf("%" SCNu32),
     * which accepts a trailing space, a leading '+', and non-canonical forms
     * like "007". dsChainIdIsDisplayable() rejects all of those and fails
     * closed. Its only bound is DS_CHAINID_MAX_DIGITS, not a uint32 range --
     * see its comment and the cases in unittests/firmware/eip712.cpp. */
    if (!dsChainIdIsDisplayable(dschainId)) {
      clearDsVals();
      return GENERAL_ERROR;
    }
    // As more chains are supported, add icon choice below
    // TBD: not implemented for first release
    // if (chainInt == 1) {
    //     iconNum = ETHEREUM_ICON;
    // }
  }
  strncpy(title, name, 40);
  if (NULL != dsversion) {
    strncat(title, " Ver: ", 63 - strlen(title));
    strncat(title, version, 63 - strlen(title));
  }
  if (NULL != dschainId) {
    snprintf(chainStr, 32, "chain %s,  ", dschainId);
  }
  // snprintf(contractStr, 64, "verifyingContract: %s", verifyingContract);
  bool confirmed =
      confirm_with_icon(ButtonRequestType_ButtonRequest_Other, iconNum, title,
                        "%s %s%s", chainStr, verifyingContract, fillerStr);
  /* Clear the marshalled domain values on the refusal path too: they are file
     statics and a later attempt must not inherit them. */
  clearDsVals();
  return confirmed ? SUCCESS : USER_CANCELLED;
}

/* Refuse a value whose JSON shape or address/bytes encoding is already known
 * to be invalid, before any screen is shown: the user must never be asked to
 * approve a value the encoder is going to reject, and a queued refusal must not
 * be spent on it. Integer range/canonical-form errors are still reported after
 * the field and value screens (see the EIP712 integer tests), and so are the
 * elements of integer, bytes and bool arrays, which are not prechecked. */
static int precheck_value(const char* typeType, const json_t* value,
                          jsonType_t value_type, const char* valStr) {
  const bool array = typeType[strlen(typeType) - 1] == ']';
  unsigned byte_size = 0;
  bool dynamic = false;

  if (type_matches(typeType, "address") || type_matches(typeType, "string")) {
    const bool is_address = type_matches(typeType, "address");
    if (array) {
      if (value_type != JSON_ARRAY) return GENERAL_ERROR;
      for (const json_t* item = json_getChild(value); item;
           item = json_getSibling(item)) {
        if (json_getType(item) != JSON_TEXT) return GENERAL_ERROR;
        if (is_address && !hex_string_is_valid(json_getValue(item), 20, true))
          return ADDR_STRING_VFLOW;
      }
    } else {
      if (value_type != JSON_TEXT) return GENERAL_ERROR;
      if (is_address && !hex_string_is_valid(valStr, 20, true))
        return ADDR_STRING_VFLOW;
    }
  } else if (type_is_integer(typeType, "uint") ||
             type_is_integer(typeType, "int")) {
    if (!array && value_type != JSON_TEXT && value_type != JSON_INTEGER)
      return GENERAL_ERROR;
  } else if (type_is_bytes(typeType, &byte_size, &dynamic)) {
    if (!array) {
      if (value_type != JSON_TEXT) return GENERAL_ERROR;
      if (dynamic && !hex_string_is_valid(valStr, 0, false))
        return GENERAL_ERROR;
      if (!dynamic && !hex_string_is_valid(valStr, byte_size, true))
        return BYTESN_STRING_ERROR;
    }
  } else if (type_matches(typeType, "bool")) {
    if (!array) {
      if (value_type != JSON_BOOLEAN && value_type != JSON_TEXT)
        return GENERAL_ERROR;
      if (!valStr ||
          (strcmp(valStr, "true") != 0 && strcmp(valStr, "false") != 0))
        return GENERAL_ERROR;
    }
  } else if (type_has_reserved_shape(typeType)) {
    return GENERAL_ERROR;
  } else if (array) {
    if (value_type != JSON_ARRAY) return GENERAL_ERROR;
  } else if (value_type != JSON_OBJ) {
    return GENERAL_ERROR;
  }
  return SUCCESS;
}

/*
    Entry:
            eip712Types points to the eip712 types structure
            jType points to eip712 json type structure to parse
            nextVal points to the next value to encode
            msgCtx points to caller allocated hash context to hash encoded
   values into. Exit: msgCtx points to current final hash context returns error
   status

    NOTE: reentrant!
*/
int parseVals(const json_t* eip712Types, const json_t* jType,
              const json_t* nextVal, struct SHA3_CTX* msgCtx) {
  if (!eip712Types || !jType || json_getType(jType) != JSON_ARRAY ||
      !json_getName(jType) || !msgCtx)
    return GENERAL_ERROR;
  json_t const *tarray, *pairs, *walkVals, *obTest;
  int ctr;
  const char* typeType = NULL;
  uint8_t encBytes[32] = {0};  // holds the encrypted bytes for the message
  const char* valStr = NULL;
  struct SHA3_CTX valCtx = {0};  // local hash context
  bool ds_vals = 0;  // domain sep values are confirmed on a single screen
  int errRet;

  if (0 ==
      strncmp(json_getName(jType), "EIP712Domain", sizeof("EIP712Domain"))) {
    ds_vals = true;
    /* The marshalled domain pointers are only cleared inside dsConfirm(),
     * reached only when this field loop completes without an early return.
     * Start every domain parse clean so a malformed field or an earlier
     * refusal cannot leave stale pointers going into a later parse. */
    clearDsVals();
  }

  tarray = json_getChild(jType);

  while (tarray != 0) {
    if (NULL == (pairs = json_getChild(tarray))) {
      return JSON_NO_PAIRS;
    }
    // should be type JSON_TEXT
    if (pairs->type != JSON_TEXT) {
      return JSON_PAIRS_NOTEXT;
    } else {
      const char* typeName = json_getValue(pairs);
      if (NULL == typeName) {
        return JSON_NOPAIRNAME;
      }
      if (NULL == (obTest = json_getSibling(pairs))) {
        return JSON_NO_PAIRS_SIB;
      }
      if (json_getType(obTest) != JSON_TEXT ||
          NULL == (typeType = json_getValue(obTest)) || !*typeType) {
        return JSON_TYPE_T_NOVAL;
      }
      walkVals = nextVal;
      while (0 != walkVals) {
        const char* value_name = json_getName(walkVals);
        if (!value_name) return GENERAL_ERROR;
        if (0 == strcmp(value_name, typeName)) {
          break;
        } else {
          // keep looking for val
          walkVals = json_getSibling(walkVals);
        }
      }

      if (walkVals == 0) {
        return JSON_TYPE_WNOVAL;
      }
      const jsonType_t value_type = json_getType(walkVals);
      if (!fixed_array_cardinality_matches(typeType, walkVals)) {
        return GENERAL_ERROR;
      }
      const bool hasValue = value_type == JSON_TEXT ||
                            value_type == JSON_INTEGER ||
                            value_type == JSON_BOOLEAN;
      valStr = hasValue ? json_getValue(walkVals) : NULL;
      if (SUCCESS !=
          (errRet = precheck_value(typeType, walkVals, value_type, valStr))) {
        return errRet;
      }
      if (SUCCESS != (errRet = confirmName(typeName, hasValue))) {
        return errRet;
      }

      {
        if (type_matches(typeType, "address")) {
          if (']' == typeType[strlen(typeType) - 1]) {
            // array of addresses
            if (value_type != JSON_ARRAY) return GENERAL_ERROR;
            json_t const* addrVals = json_getChild(walkVals);
            sha3_256_Init(&valCtx);  // hash of concatenated encoded strings
            while (0 != addrVals) {
              if (json_getType(addrVals) != JSON_TEXT) return GENERAL_ERROR;
              const char* address = json_getValue(addrVals);
              // just walk the string values assuming, for fixed sizes, all
              // values are there.
              if (SUCCESS != (errRet = confirmTypedValue(ds_vals, address))) {
                return errRet;
              }

              errRet = encAddress(address, encBytes);
              if (SUCCESS != errRet) {
                return errRet;
              }
              sha3_Update(&valCtx, (const unsigned char*)encBytes, 32);
              addrVals = json_getSibling(addrVals);
            }
            keccak_Final(&valCtx, encBytes);
          } else {
            if (value_type != JSON_TEXT) return GENERAL_ERROR;
            if (SUCCESS != (errRet = confirmTypedValue(ds_vals, valStr))) {
              return errRet;
            }
            errRet = encAddress(valStr, encBytes);
            if (SUCCESS != errRet) {
              return errRet;
            }
          }

        } else if (type_matches(typeType, "string")) {
          if (']' == typeType[strlen(typeType) - 1]) {
            // array of strings
            if (value_type != JSON_ARRAY) return GENERAL_ERROR;
            json_t const* stringVals = json_getChild(walkVals);
            uint8_t strEncBytes[32];
            sha3_256_Init(&valCtx);  // hash of concatenated encoded strings
            while (0 != stringVals) {
              if (json_getType(stringVals) != JSON_TEXT) return GENERAL_ERROR;
              const char* string_value = json_getValue(stringVals);
              // just walk the string values assuming, for fixed sizes, all
              // values are there.
              if (SUCCESS !=
                  (errRet = confirmTypedValue(ds_vals, string_value))) {
                return errRet;
              }
              errRet = encString(string_value, strEncBytes);
              if (SUCCESS != errRet) {
                return errRet;
              }
              sha3_Update(&valCtx, (const unsigned char*)strEncBytes, 32);
              stringVals = json_getSibling(stringVals);
            }
            keccak_Final(&valCtx, encBytes);
          } else {
            if (value_type != JSON_TEXT) return GENERAL_ERROR;
            if (SUCCESS != (errRet = confirmTypedValue(ds_vals, valStr))) {
              return errRet;
            }
            errRet = encString(valStr, encBytes);
            if (SUCCESS != errRet) {
              return errRet;
            }
          }

        } else if (type_is_integer(typeType, "uint") ||
                   type_is_integer(typeType, "int")) {
          if (']' == typeType[strlen(typeType) - 1]) {
            return INT_ARRAY_ERROR;
          } else {
            if (value_type != JSON_TEXT && value_type != JSON_INTEGER)
              return GENERAL_ERROR;
            if (SUCCESS != (errRet = confirmTypedValue(ds_vals, valStr))) {
              return errRet;
            }
            const bool is_uint = type_is_integer(typeType, "uint");
            if (!encode_canonical_integer(typeType, valStr, is_uint,
                                          encBytes)) {
              return GENERAL_ERROR;
            }
          }

        } else {
          unsigned byte_size = 0;
          bool dynamic_bytes = false;
          if (type_is_bytes(typeType, &byte_size, &dynamic_bytes)) {
            if (']' == typeType[strlen(typeType) - 1]) {
              return BYTESN_ARRAY_ERROR;
            } else {
              if (value_type != JSON_TEXT) return GENERAL_ERROR;
              // This could be 'bytes', 'bytes1', ..., 'bytes32'
              if (SUCCESS != (errRet = confirmTypedValue(ds_vals, valStr))) {
                return errRet;
              }
              if (dynamic_bytes) {
                errRet = encodeBytes(valStr, encBytes);
                if (SUCCESS != errRet) {
                  return errRet;
                }

              } else {
                errRet = encodeBytesN(typeType, valStr, encBytes);
                if (SUCCESS != errRet) {
                  return errRet;
                }
              }
            }

          } else if (type_matches(typeType, "bool")) {
            if (']' == typeType[strlen(typeType) - 1]) {
              return BOOL_ARRAY_ERROR;
            } else {
              if (value_type != JSON_BOOLEAN && value_type != JSON_TEXT)
                return GENERAL_ERROR;
              if (SUCCESS != (errRet = confirmTypedValue(ds_vals, valStr))) {
                return errRet;
              }
              if (strcmp(valStr, "true") != 0 && strcmp(valStr, "false") != 0)
                return GENERAL_ERROR;
              for (ctr = 0; ctr < 32; ctr++) {
                // leading zeros in bool
                encBytes[ctr] = 0;
              }
              if (strcmp(valStr, "true") == 0) {
                encBytes[31] = 0x01;
              }
            }

          } else {
            // encode user defined type
            char encSubTypeStr[STRBUFSIZE + 1] = {0};
            // clear out the user-defined types list
            for (ctr = 0; ctr < MAX_USERDEF_TYPES; ctr++) {
              udefList[ctr] = NULL;
            }

            char typeNoArrTok[MAX_TYPESTRING] = {0};
            // need to get typehash of type first
            if (']' == typeType[strlen(typeType) - 1]) {
              // array of structs. To parse name, remove array tokens.
              if (value_type != JSON_ARRAY) return GENERAL_ERROR;
              strncpy(typeNoArrTok, typeType, sizeof(typeNoArrTok) - 1);
              if (strlen(typeNoArrTok) < strlen(typeType)) {
                return UDEF_ARRAY_NAME_ERR;
              }
              strtok(typeNoArrTok, "[");
              if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
                return errRet;
              }
              if (SUCCESS != (errRet = parseType(eip712Types, typeNoArrTok,
                                                 encSubTypeStr))) {
                return errRet;
              }
            } else {
              if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
                return errRet;
              }
              if (SUCCESS !=
                  (errRet = parseType(eip712Types, typeType, encSubTypeStr))) {
                return errRet;
              }
            }
            sha3_256_Init(&valCtx);
            sha3_Update(&valCtx, (const unsigned char*)encSubTypeStr,
                        (size_t)strlen(encSubTypeStr));
            keccak_Final(&valCtx, encBytes);

            if (']' == typeType[strlen(typeType) - 1]) {
              // array of udefs
              struct SHA3_CTX eleCtx = {0};  // local hash context
              struct SHA3_CTX arrCtx = {0};  // array elements hash context
              uint8_t eleHashBytes[32];

              sha3_256_Init(&arrCtx);

              json_t const* udefVals = json_getChild(walkVals);
              while (0 != udefVals) {
                if (json_getType(udefVals) != JSON_OBJ) return GENERAL_ERROR;
                sha3_256_Init(&eleCtx);
                sha3_Update(&eleCtx, (const unsigned char*)encBytes, 32);
                if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
                  return errRet;
                }
                if (SUCCESS !=
                    (errRet = parseVals(
                         eip712Types,
                         json_getProperty(eip712Types,
                                          strtok(typeNoArrTok, "]")),
                         json_getChild(udefVals),  // where to get the values
                         &eleCtx  // encode hash happens in parse, this is the
                                  // return
                         ))) {
                  return errRet;
                }
                keccak_Final(&eleCtx, eleHashBytes);
                sha3_Update(&arrCtx, (const unsigned char*)eleHashBytes, 32);
                // just walk the udef values assuming, for fixed sizes, all
                // values are there.
                udefVals = json_getSibling(udefVals);
              }
              keccak_Final(&arrCtx, encBytes);

            } else {
              if (value_type != JSON_OBJ) return GENERAL_ERROR;
              sha3_256_Init(&valCtx);
              sha3_Update(&valCtx, (const unsigned char*)encBytes,
                          (size_t)sizeof(encBytes));
              if (STACK_GOOD != (errRet = memcheck(STACK_SIZE_GUARD))) {
                return errRet;
              }
              if (SUCCESS !=
                  (errRet = parseVals(
                       eip712Types, json_getProperty(eip712Types, typeType),
                       json_getChild(walkVals),  // where to get the values
                       &valCtx  // val hash happens in parse, this is the return
                       ))) {
                return errRet;
              }
              keccak_Final(&valCtx, encBytes);
            }
          }
        }
      }

      // hash encoded bytes to final context
      sha3_Update(msgCtx, (const unsigned char*)encBytes, 32);
    }
    tarray = json_getSibling(tarray);
  }
  if (ds_vals) {
    if (SUCCESS != (errRet = dsConfirm())) {
      return errRet;
    }
  }

  return SUCCESS;
}

static int encode_impl(const json_t* jsonTypes, const json_t* jsonVals,
                       const char* typeS, uint8_t* hashRet) {
  int ctr;
  char encTypeStr[STRBUFSIZE + 1] = {0};
  uint8_t typeHash[32];
  struct SHA3_CTX finalCtx = {0};
  int errRet;
  json_t const* typesProp;
  json_t const* typeSprop;
  json_t const* domainOrMessageProp;
  json_t const* valsProp;
  const char* domOrMsgStr = NULL;

  // clear out the user-defined types list
  for (ctr = 0; ctr < MAX_USERDEF_TYPES; ctr++) {
    udefList[ctr] = NULL;
  }
  if (NULL == (typesProp = json_getProperty(jsonTypes, "types"))) {
    errRet = JSON_TYPESPROPERR;
    return errRet;
  }
  if (SUCCESS != (errRet = parseType(typesProp, typeS, encTypeStr))) {
    return errRet;
  }

  sha3_256_Init(&finalCtx);
  sha3_Update(&finalCtx, (const unsigned char*)encTypeStr,
              (size_t)strlen(encTypeStr));
  keccak_Final(&finalCtx, typeHash);

  // They typehash must be the first message of the final hash, this is the
  // start
  sha3_256_Init(&finalCtx);
  sha3_Update(&finalCtx, (const unsigned char*)typeHash,
              (size_t)sizeof(typeHash));

  if (NULL == (typeSprop = json_getProperty(
                   typesProp, typeS))) {  // e.g., typeS = "EIP712Domain"
    errRet = JSON_TYPESPROPERR;
    return errRet;
  }

  if (0 == strncmp(typeS, "EIP712Domain", sizeof("EIP712Domain"))) {
    confirmProp = DOMAIN;
    domOrMsgStr = "domain";
  } else {
    // This is the message value encoding
    confirmProp = MESSAGE;
    domOrMsgStr = "message";
  }
  if (NULL == (domainOrMessageProp = json_getProperty(
                   jsonVals, domOrMsgStr))) {  // "message" or "domain" property
    if (confirmProp == DOMAIN) {
      errRet = JSON_DPROPERR;
    } else {
      errRet = JSON_MPROPERR;
    }
    return errRet;
  }
  if (NULL ==
      (valsProp = json_getChild(
           domainOrMessageProp))) {  // "message" or "domain" property values
    if (confirmProp == MESSAGE) {
      errRet = NULL_MSG_HASH;  // this is legal, not an error.
      return errRet;
    }
  }

  if (SUCCESS !=
      (errRet = parseVals(typesProp, typeSprop, valsProp, &finalCtx))) {
    return errRet;
  }

  keccak_Final(&finalCtx, hashRet);
  // clear typeStr
  memzero(encTypeStr, sizeof(encTypeStr));

  return SUCCESS;
}

/* Domain pointers refer into the caller's JSON. No attempt may retain them. */
int encode(const json_t* jsonTypes, const json_t* jsonVals, const char* typeS,
           uint8_t* hashRet) {
  clearDsVals();
  nameForValue = NULL;
  const int result = encode_impl(jsonTypes, jsonVals, typeS, hashRet);
  clearDsVals();
  nameForValue = NULL;
  return result;
}
