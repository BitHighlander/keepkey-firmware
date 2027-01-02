extern "C" {
#include "keepkey/board/canvas.h"
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/firmware/eip712_stream.h"
#include "keepkey/firmware/eip712_stream.h"  // Public declarations stay guarded.
#include "keepkey/firmware/erc7730_field.h"
#include "keepkey/firmware/erc7730_format.h"
#include "messages-ethereum.pb.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/sha3.h"
}

#include "gtest/gtest.h"
#include "gtest/gtest-spi.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <tuple>
#include <functional>
#include "kkconfirm_driver.h"

extern "C" {
#include "keepkey/board/confirm_sm.h"
}

void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);
bool kkconfirm_sendCancel(void);

namespace {

typedef EthereumTypedDataStructAck_EthereumFieldType Field;

Field mk(EthereumTypedDataStructAck_EthereumDataType t) {
  Field f;
  memset(&f, 0, sizeof(f));
  f.data_type = t;
  return f;
}

Field mkSized(EthereumTypedDataStructAck_EthereumDataType t, uint32_t size) {
  Field f = mk(t);
  f.has_size = true;
  f.size = size;
  return f;
}

std::string nameOf(const Field& f) {
  char out[EIP712_MAX_TYPE_NAME];
  if (!eip712_type_name(&f, out, sizeof(out))) return "<refused>";
  return std::string(out);
}

std::string hexOf(const uint8_t* b, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += d[b[i] >> 4];
    s += d[b[i] & 0xF];
  }
  return s;
}

}  // namespace

// ── encodeType spelling ─────────────────────────────────────────────
// These strings go into typeHash. A wrong character here is not a display
// bug, it is a signature over a different document.

TEST(Eip712Stream, TypeNameAtomics) {
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32)),
      "uint256");
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 1)),
      "uint8");
  EXPECT_EQ(nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2)),
            "int16");
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 32)),
      "bytes32");
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_BYTES)),
            "bytes");
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_STRING)),
            "string");
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_BOOL)),
            "bool");
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS)),
            "address");
}

TEST(Eip712Stream, TypeNameRejectsNonCanonicalWidths) {
  // uint0 and uint264 have no canonical spelling. Inventing one would hash a
  // type string no verifier reproduces.
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 0)),
      "<refused>");
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 33)),
      "<refused>");
  EXPECT_EQ(
      nameOf(mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 33)),
      "<refused>");
  // A width-less integer is not "uint256" -- EIP-712 requires the width be
  // written, and the bare form is what the old parser silently accepted.
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_UINT)),
            "<refused>");
}

TEST(Eip712Stream, TypeNameArraysInWrittenOrder) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  f.array_levels_count = 3;
  f.array_levels[0] = 2;
  f.array_levels[1] = 0;  // dynamic
  f.array_levels[2] = 4;
  EXPECT_EQ(nameOf(f), "int16[2][][4]");

  Field s = mk(EthereumTypedDataStructAck_EthereumDataType_STRUCT);
  s.has_struct_name = true;
  strcpy(s.struct_name, "Person");
  s.array_levels_count = 1;
  s.array_levels[0] = 0;
  EXPECT_EQ(nameOf(s), "Person[]");
}

TEST(Eip712Stream, TypeNameRejectsArrayCountPastWireCapacity) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  f.array_levels_count = sizeof(f.array_levels) / sizeof(f.array_levels[0]) + 1;
  EXPECT_EQ(nameOf(f), "<refused>");
}

TEST(Eip712Stream, TypeNameStructNeedsAName) {
  EXPECT_EQ(nameOf(mk(EthereumTypedDataStructAck_EthereumDataType_STRUCT)),
            "<refused>");
}

// ── encodeData ──────────────────────────────────────────────────────

TEST(Eip712Stream, EncodeUintIsLeftPadded) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  uint8_t v[32];
  memset(v, 0, sizeof(v));
  v[31] = 0x2a;  // 42
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 32, out));
  EXPECT_EQ(hexOf(out, 32),
            "000000000000000000000000000000000000000000000000000000000000002a");
}

TEST(Eip712Stream, EncodeUnlimitedApprovalSurvives) {
  // The old JSON path parsed integers with strtoll and refused anything above
  // 2^63-1 -- which is every unlimited ERC-20 approval there has ever been.
  // Raw bytes have no such ceiling.
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  uint8_t v[32];
  memset(v, 0xFF, sizeof(v));
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 32, out));
  EXPECT_EQ(hexOf(out, 32), std::string(64, 'f'));
}

TEST(Eip712Stream, EncodeNegativeIntSignExtends) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  uint8_t v[2] = {0xFF, 0xFE};  // -2 as int16
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 2, out));
  EXPECT_EQ(hexOf(out, 32),
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe");
}

TEST(Eip712Stream, EncodePositiveIntZeroExtends) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  uint8_t v[2] = {0x00, 0x02};
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 2, out));
  EXPECT_EQ(hexOf(out, 32),
            "0000000000000000000000000000000000000000000000000000000000000002");
}

TEST(Eip712Stream, EncodeBytesNIsRightPadded) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 4);
  uint8_t v[4] = {0xde, 0xad, 0xbe, 0xef};
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 4, out));
  EXPECT_EQ(hexOf(out, 32),
            "deadbeef00000000000000000000000000000000000000000000000000000000");
}

TEST(Eip712Stream, EncodeDynamicBytesIsHashed) {
  // keccak256("") -- the canonical empty-input digest.
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_BYTES);
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, (const uint8_t*)"", 0, out));
  EXPECT_EQ(hexOf(out, 32),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
}

TEST(Eip712Stream, EncodeStringIsHashed) {
  // keccak256("abc")
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, (const uint8_t*)"abc", 3, out));
  EXPECT_EQ(hexOf(out, 32),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
}

TEST(Eip712Stream, AccumulatesOnlyValidatedDomainBindingFacts) {
  EXPECT_LE(sizeof(Eip712DomainFacts), 168u);
  Eip712DomainFacts facts{};
  Field chain = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  uint8_t chain_id[32] = {0};
  chain_id[31] = 1;
  ASSERT_TRUE(eip712_domain_facts_observe(&facts, "chainId", &chain, chain_id,
                                          sizeof(chain_id)));
  EXPECT_TRUE(facts.has_chain_id);
  EXPECT_EQ(facts.chain_id, 1u);
  EXPECT_FALSE(eip712_domain_facts_observe(&facts, "chainId", &chain, chain_id,
                                           sizeof(chain_id)));

  Field address = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  uint8_t contract[20];
  for (size_t i = 0; i < sizeof(contract); i++) contract[i] = i;
  ASSERT_TRUE(eip712_domain_facts_observe(&facts, "verifyingContract", &address,
                                          contract, sizeof(contract)));
  EXPECT_TRUE(facts.has_verifying_contract);
  EXPECT_EQ(memcmp(facts.verifying_contract, contract, sizeof(contract)), 0);

  Field name = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  EXPECT_TRUE(eip712_domain_facts_observe(
      &facts, "name", &name, reinterpret_cast<const uint8_t*>("App"), 3));
}

// Ethermint chains (Evmos, Injective, Canto, Kava, Cronos) declare a string
// verifyingContract and salt; other domains carry chainId 0 or a name that
// is not a string. Each member is still shown and hashed: the facts only
// mark the domain unbindable, so no ERC-7730 definition can bind to it.
TEST(Eip712Stream, UnrepresentableDomainMembersAreShownAndSignedNotBound) {
  typedef std::vector<uint8_t> Value;
  struct Case {
    const char* member;
    Field field;
    Value value;
  };
  Value too_large(32, 0);
  too_large[0] = 1;
  const std::vector<Case> cases = {
      {"chainId", mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       too_large},
      {"chainId", mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       Value(32, 0)},
      {"chainId", mk(EthereumTypedDataStructAck_EthereumDataType_STRING),
       Value{'1'}},
      {"verifyingContract",
       mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 20),
       Value(20, 0)},
      {"verifyingContract",
       mk(EthereumTypedDataStructAck_EthereumDataType_STRING),
       Value{'c', 'o', 's', 'm', 'o', 's'}},
      {"salt", mk(EthereumTypedDataStructAck_EthereumDataType_STRING),
       Value{'0'}},
      {"salt", mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       Value(32, 0)},
      {"name", mk(EthereumTypedDataStructAck_EthereumDataType_BYTES),
       Value{'A'}},
      {"version", mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 8),
       Value(8, 1)},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.member);
    Eip712DomainFacts facts{};
    EXPECT_TRUE(eip712_domain_facts_observe(&facts, c.member, &c.field,
                                            c.value.data(), c.value.size()));
    EXPECT_NE(facts.domain_present & EIP712_DOMAIN_UNBINDABLE, 0);
    EXPECT_FALSE(facts.has_chain_id);
    EXPECT_FALSE(facts.has_verifying_contract);
    const Eip712DomainFacts none{};
    EXPECT_EQ(memcmp(facts.domain_hashes, none.domain_hashes,
                     sizeof(none.domain_hashes)),
              0);
    // Still one member: a second of the same name is refused.
    EXPECT_FALSE(eip712_domain_facts_observe(&facts, c.member, &c.field,
                                             c.value.data(), c.value.size()));
  }
}

// A duplicate member, whatever its type, and a value that does not match its
// declared type are still refused.
TEST(Eip712Stream, RejectsMalformedDomainMembers) {
  Eip712DomainFacts facts{};
  Field text = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  ASSERT_TRUE(eip712_domain_facts_observe(
      &facts, "verifyingContract", &text,
      reinterpret_cast<const uint8_t*>("cosmos"), 6));
  Field address = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  uint8_t contract[20] = {0};
  EXPECT_FALSE(eip712_domain_facts_observe(&facts, "verifyingContract",
                                           &address, contract, 20));
  EXPECT_FALSE(facts.has_verifying_contract);
  Eip712DomainFacts fresh{};
  EXPECT_FALSE(eip712_domain_facts_observe(&fresh, "verifyingContract",
                                           &address, contract, 19));
  const uint8_t bad_utf8[] = {0xff};
  EXPECT_FALSE(eip712_domain_facts_observe(&fresh, "name", &text, bad_utf8, 1));
}

TEST(Eip712Stream, CertifiedWalkPausesBeforeMessageValuesUntilAccepted) {
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "Mail");
  ASSERT_TRUE(eip712_stream_begin(&begin, true));

  EthereumTypedDataStructAck empty{};
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_STRUCT);
  ASSERT_STREQ(eip712_stream_next()->struct_name, "EIP712Domain");
  ASSERT_TRUE(eip712_stream_on_struct(&empty));  // discover domain
  ASSERT_TRUE(eip712_stream_on_struct(&empty));  // hash domain type
  ASSERT_TRUE(eip712_stream_on_struct(&empty));  // complete domain
  ASSERT_STREQ(eip712_stream_next()->struct_name, "Mail");
  ASSERT_TRUE(eip712_stream_on_struct(&empty));  // discover message
  ASSERT_TRUE(eip712_stream_on_struct(&empty));  // hash message type

  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DEFINITION);
  EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
  uint8_t domain_hash[32];
  uint8_t type_hash[32];
  EXPECT_TRUE(eip712_stream_container_hash(5, domain_hash));
  EXPECT_TRUE(eip712_stream_container_hash(6, type_hash));
  EXPECT_NE(memcmp(domain_hash, type_hash, sizeof(domain_hash)), 0);
  EXPECT_FALSE(eip712_stream_container_hash(4, type_hash));
  EXPECT_TRUE(eip712_stream_definition_accepted());
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_STRUCT);
  EXPECT_STREQ(eip712_stream_next()->struct_name, "Mail");
  EXPECT_FALSE(eip712_stream_definition_accepted());
  eip712_stream_abort();
}

TEST(Eip712Stream, NestedFixedArrayChecksOuterAndInnerDimensions) {
  for (bool wrong_outer : {false, true}) {
    EthereumSignTypedData begin{};
    strcpy(begin.primary_type, "Matrix");
    ASSERT_TRUE(eip712_stream_begin(&begin, false));
    EthereumTypedDataStructAck empty{};
    for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&empty));
    EthereumTypedDataStructAck matrix{};
    matrix.members_count = 1;
    strcpy(matrix.members[0].name, "values");
    auto& type = matrix.members[0].type;
    type = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
    type.array_levels_count = 2;
    type.array_levels[0] = 2;
    type.array_levels[1] = 3;
    for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&matrix));
    EthereumTypedDataValueAck length{};
    length.value.size = 2;
    length.value.bytes[1] = wrong_outer ? 2 : 3;
    // A matching outer dimension draws the array's type screen.
    if (!wrong_outer) ASSERT_TRUE(kkconfirm_preload(1, 0));
    EXPECT_EQ(eip712_stream_on_value(&length), !wrong_outer);
    if (!wrong_outer) {
      EXPECT_EQ(0, kkconfirm_drain());
      length.value.bytes[1] = 1;
      EXPECT_FALSE(eip712_stream_on_value(&length));
    }
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  }
}

TEST(Eip712Stream, RefusesSchemaChangesAfterDiscoveryAndHashing) {
  for (int repeat_phase : {1, 2}) {
    EthereumSignTypedData begin{};
    strcpy(begin.primary_type, "Mail");
    ASSERT_TRUE(eip712_stream_begin(&begin, false));
    EthereumTypedDataStructAck schema{};
    for (int i = 0; i < repeat_phase; i++)
      ASSERT_TRUE(eip712_stream_on_struct(&schema));
    schema.members_count = 1;
    strcpy(schema.members[0].name, "injected");
    schema.members[0].type =
        mk(EthereumTypedDataStructAck_EthereumDataType_BOOL);
    EXPECT_FALSE(eip712_stream_on_struct(&schema));
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  }
}

TEST(Eip712Stream, EnforcesSignedDomainNameAndAbsenceConstraints) {
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "Mail");
  ASSERT_TRUE(eip712_stream_begin(&begin, true));
  EthereumTypedDataStructAck domain{};
  domain.members_count = 1;
  strcpy(domain.members[0].name, "name");
  domain.members[0].type =
      mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&domain));
  EthereumTypedDataValueAck value{};
  value.value.size = 3;
  memcpy(value.value.bytes, "App", 3);
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ASSERT_TRUE(eip712_stream_on_value(&value));
  EXPECT_EQ(kkconfirm_drain(), 0);
  EthereumTypedDataStructAck empty{};
  for (int i = 0; i < 2; i++) ASSERT_TRUE(eip712_stream_on_struct(&empty));
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DEFINITION);
  EXPECT_TRUE(
      eip712_stream_domain_matches(1, 4, (const uint8_t*)"App", 3, false));
  EXPECT_FALSE(
      eip712_stream_domain_matches(1, 4, (const uint8_t*)"Other", 5, false));
  EXPECT_FALSE(eip712_stream_domain_matches(1, 0, nullptr, 0, true));
  EXPECT_TRUE(eip712_stream_domain_matches(2, 0, nullptr, 0, true));
  EXPECT_FALSE(
      eip712_stream_domain_matches(2, 4, (const uint8_t*)"1", 1, false));
  eip712_stream_abort();
  EXPECT_FALSE(
      eip712_stream_domain_matches(1, 4, (const uint8_t*)"App", 3, false));
}

TEST(Eip712Stream, CertifiedFieldReplayPreservesDomainAndSigningPath) {
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "Mail");
  begin.address_n_count = 1;
  begin.address_n[0] = 0x8000002c;
  ASSERT_TRUE(eip712_stream_begin(&begin, true));
  EthereumTypedDataStructAck empty{};
  for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&empty));
  EthereumTypedDataStructAck schema{};
  schema.members_count = 1;
  strcpy(schema.members[0].name, "amount");
  schema.members[0].type =
      mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  for (int i = 0; i < 2; i++) ASSERT_TRUE(eip712_stream_on_struct(&schema));
  ASSERT_TRUE(eip712_stream_resume_for_field());
  ASSERT_TRUE(eip712_stream_on_struct(&schema));
  EthereumTypedDataValueAck value{};
  value.value.size = 32;
  value.value.bytes[31] = 42;
  // A field walk hashes the leaf without a screen (7.17): only the
  // rejection sentinel is queued, and it stays unused.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_TRUE(eip712_stream_on_value(&value));
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  const auto first = *eip712_stream_next();
  EXPECT_EQ(kkconfirm_drain(), 0);
  ASSERT_TRUE(eip712_stream_resume_for_field());
  EXPECT_STREQ(eip712_stream_next()->struct_name, "Mail");
  for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&schema));
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_TRUE(eip712_stream_on_value(&value));
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(memcmp(first.domain_separator,
                   eip712_stream_next()->domain_separator, 32),
            0);
  EXPECT_EQ(memcmp(first.message_hash, eip712_stream_next()->message_hash, 32),
            0);
  EXPECT_EQ(eip712_stream_next()->address_n[0], begin.address_n[0]);
  EXPECT_EQ(kkconfirm_drain(), 0);
  // Between field walks the stream is inactive, yet an addressName field
  // still needs the signer: the path cannot be gated on an active walk.
  uint32_t path[6] = {0};
  size_t count = 0;
  ASSERT_TRUE(eip712_stream_signer_path(path, &count));
  EXPECT_EQ(count, 1u);
  EXPECT_EQ(path[0], begin.address_n[0]);
  eip712_stream_abort();
  EXPECT_FALSE(eip712_stream_resume_for_field());
  // An abort forgets the signer; the stale DONE step names nothing usable.
  EXPECT_FALSE(eip712_stream_signer_path(path, &count));
}

TEST(Eip712Stream, EncodeAddressIsLeftPadded) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  uint8_t v[20];
  memset(v, 0x11, sizeof(v));
  uint8_t out[32];
  ASSERT_TRUE(eip712_encode_leaf(&f, v, 20, out));
  EXPECT_EQ(hexOf(out, 32),
            "0000000000000000000000001111111111111111111111111111111111111111");
}

// ── validation ──────────────────────────────────────────────────────

TEST(Eip712Stream, ValidateBool) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_BOOL);
  uint8_t t = 1, z = 0, bad = 2;
  EXPECT_TRUE(eip712_validate_leaf(&f, &t, 1));
  EXPECT_TRUE(eip712_validate_leaf(&f, &z, 1));
  EXPECT_FALSE(eip712_validate_leaf(&f, &bad, 1));  // 2 is not a bool
  EXPECT_FALSE(eip712_validate_leaf(&f, &t, 2));    // wrong width
}

TEST(Eip712Stream, ValidateAddressIsExactlyTwentyBytes) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  uint8_t v[21];
  memset(v, 0, sizeof(v));
  EXPECT_TRUE(eip712_validate_leaf(&f, v, 20));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 19));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 21));
}

TEST(Eip712Stream, ValidateIntegerWidthMustMatchDeclaration) {
  // A short value would left-pad into a different number than the host meant.
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  uint8_t v[32];
  memset(v, 0, sizeof(v));
  EXPECT_TRUE(eip712_validate_leaf(&f, v, 32));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 31));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 1));
}

// Real documents carry control bytes (a Snapshot vote's reason with a line
// break). Any valid UTF-8 signs; the review shows each control byte as an
// escape, so an embedded NUL is drawn, never a terminator
// (StringControlBytesAreShownEscaped).
TEST(Eip712Stream, ValidateStringAcceptsControlBytes) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  EXPECT_TRUE(eip712_validate_leaf(&f, (const uint8_t*)"Send 1 USDC", 11));
  EXPECT_TRUE(eip712_validate_leaf(&f, (const uint8_t*)"a\0b", 3));
  EXPECT_TRUE(eip712_validate_leaf(&f, (const uint8_t*)"a\nb", 3));
  EXPECT_TRUE(eip712_validate_leaf(&f, (const uint8_t*)"\t\r\x7f\x1b", 4));
  const uint8_t c1_control[] = {0xC2, 0x85};  // U+0085, valid UTF-8
  EXPECT_TRUE(eip712_validate_leaf(&f, c1_control, 2));
}

TEST(Eip712Stream, ValidateStringRejectsMalformedUtf8) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  const uint8_t lone_continuation[] = {0x80};
  EXPECT_FALSE(eip712_validate_leaf(&f, lone_continuation, 1));
  const uint8_t truncated[] = {0xE2, 0x82};  // needs a third byte
  EXPECT_FALSE(eip712_validate_leaf(&f, truncated, 2));
  const uint8_t overlong[] = {0xC0, 0xAF};  // overlong '/'
  EXPECT_FALSE(eip712_validate_leaf(&f, overlong, 2));
  const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
  EXPECT_FALSE(eip712_validate_leaf(&f, surrogate, 3));
  const uint8_t euro[] = {0xE2, 0x82, 0xAC};  // U+20AC, valid
  EXPECT_TRUE(eip712_validate_leaf(&f, euro, 3));
}

TEST(Eip712Stream, ValidateBytesNIsExact) {
  Field f = mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 4);
  uint8_t v[5] = {0};
  EXPECT_TRUE(eip712_validate_leaf(&f, v, 4));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 3));
  EXPECT_FALSE(eip712_validate_leaf(&f, v, 5));
}

// ── encodeType / typeHash ───────────────────────────────────────────
//
// Backed by a fixture lookup rather than a device, which is the whole point of
// taking the lookup as a callback: the type graph is testable without an
// emulator, and these are the vectors a compliant verifier must agree with.

namespace {

struct Fixture {
  std::map<std::string, EthereumTypedDataStructAck> defs;
};

const EthereumTypedDataStructAck* fixtureLookup(const char* name, void* ctx) {
  Fixture* f = static_cast<Fixture*>(ctx);
  auto it = f->defs.find(std::string(name));
  return it == f->defs.end() ? nullptr : &it->second;
}

void addMember(EthereumTypedDataStructAck& ack, const char* mname,
               const Field& type) {
  auto& m = ack.members[ack.members_count++];
  memset(&m, 0, sizeof(m));
  m.type = type;
  strcpy(m.name, mname);
}

Field structField(const char* sname) {
  Field f = mk(EthereumTypedDataStructAck_EthereumDataType_STRUCT);
  f.has_struct_name = true;
  strcpy(f.struct_name, sname);
  return f;
}

std::string typeHashHex(Fixture& f, const char* primary) {
  uint8_t out[32];
  if (!eip712_type_hash(primary, fixtureLookup, &f, out)) return "<refused>";
  return hexOf(out, 32);
}

// keccak256 of a literal, for building expectations in the test itself.
std::string keccakHex(const std::string& s) {
  uint8_t out[32];
  keccak_256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), out);
  return hexOf(out, 32);
}

}  // namespace

TEST(Eip712Stream, ReviewIdentifiersAreCanonicalAndNeverTruncated) {
  EXPECT_TRUE(eip712_identifier_ok("PermitSingle"));
  EXPECT_TRUE(eip712_identifier_ok("sigDeadline"));
  EXPECT_TRUE(eip712_identifier_ok("_value$2"));

  EXPECT_FALSE(eip712_identifier_ok(""));
  EXPECT_FALSE(eip712_identifier_ok("2value"));
  EXPECT_FALSE(eip712_identifier_ok("line\nbreak"));
  EXPECT_FALSE(eip712_identifier_ok("amount%08x"));
  EXPECT_FALSE(eip712_identifier_ok("member-name"));
  EXPECT_FALSE(eip712_identifier_ok("identifier_that_would_be_truncated"));
  // ':' is a struct-name character only (Hyperliquid's user-signed actions).
  EXPECT_FALSE(eip712_identifier_ok("HyperliquidTransaction:UsdSend"));
}

TEST(Eip712Stream, StructTypeNamesAllowAColonAndFortySevenCharacters) {
  EXPECT_TRUE(eip712_type_identifier_ok("PermitSingle"));
  EXPECT_TRUE(eip712_type_identifier_ok("HyperliquidTransaction:UsdSend"));
  EXPECT_TRUE(
      eip712_type_identifier_ok("HyperliquidTransaction:ApproveBuilderFee"));
  const std::string longest(EIP712_MAX_STRUCT_NAME - 1, 'T');
  EXPECT_GE(longest.size(), 47u);
  EXPECT_TRUE(eip712_type_identifier_ok(longest.c_str()));
  EXPECT_FALSE(eip712_type_identifier_ok((longest + "T").c_str()));
  EXPECT_FALSE(eip712_type_identifier_ok(":UsdSend"));
  EXPECT_FALSE(eip712_type_identifier_ok("Hyperliquid Transaction"));
  EXPECT_FALSE(eip712_type_identifier_ok("Order(uint256 a)"));
  EXPECT_FALSE(eip712_type_identifier_ok(""));

  // encodeType spells the name byte for byte.
  Fixture f;
  auto& send = f.defs["HyperliquidTransaction:UsdSend"];
  memset(&send, 0, sizeof(send));
  addMember(send, "destination",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(send, "time",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 8));
  EXPECT_EQ(typeHashHex(f, "HyperliquidTransaction:UsdSend"),
            keccakHex("HyperliquidTransaction:UsdSend(string destination,"
                      "uint64 time)"));
}

TEST(Eip712Stream, TypeHashRejectsDuplicateMemberNames) {
  Fixture f;
  auto& permit = f.defs["Permit"];
  memset(&permit, 0, sizeof(permit));
  addMember(permit, "value",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(permit, "value",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  EXPECT_EQ(typeHashHex(f, "Permit"), "<refused>");
}

TEST(Eip712Stream, TypeHashMatchesTheSpecExample) {
  // The canonical EIP-712 example. Note Person sorts AFTER Mail's own segment
  // and is appended, not interleaved.
  Fixture f;
  auto& person = f.defs["Person"];
  memset(&person, 0, sizeof(person));
  addMember(person, "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(person, "wallet",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));

  auto& mail = f.defs["Mail"];
  memset(&mail, 0, sizeof(mail));
  addMember(mail, "from", structField("Person"));
  addMember(mail, "to", structField("Person"));
  addMember(mail, "contents",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));

  // The expectation is the PUBLISHED literal, not a keccak of a string written
  // in this test. That distinction is the whole point: an expectation this test
  // derives the same way the implementation does would agree with a shared
  // misreading of the spec and still go green.
  //
  // Source: assets/eip-712/Example.js in the ethereum/EIPs repository -- the
  // reference implementation EIP-712 itself links to. Its assertions publish
  // typeHash('Mail') verbatim. Independently republished by Example.sol in the
  // same directory, by MetaMask eth-sig-util's hashStruct snapshots for both
  // V3 and V4, and by Mrtenz/eip-712.
  EXPECT_EQ(typeHashHex(f, "Mail"),
            "a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2");

  // And the string itself, so a failure says WHICH half diverged.
  EXPECT_EQ(typeHashHex(f, "Mail"),
            keccakHex("Mail(Person from,Person to,string contents)"
                      "Person(string name,address wallet)"));
}

TEST(Eip712Stream, ReferencedStructsAreSortedByName) {
  // THE CANARY. eip712.c appends referenced definitions in DISCOVERY order and
  // contains no sort call, so this document -- which names Zebra before Apple
  // -- is exactly the case it gets wrong. Two devices would disagree with each
  // other and both would look internally consistent.
  Fixture f;
  auto& zebra = f.defs["Zebra"];
  memset(&zebra, 0, sizeof(zebra));
  addMember(zebra, "stripes",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));

  auto& apple = f.defs["Apple"];
  memset(&apple, 0, sizeof(apple));
  addMember(apple, "colour",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));

  auto& m = f.defs["M"];
  memset(&m, 0, sizeof(m));
  addMember(m, "z", structField("Zebra"));  // referenced FIRST
  addMember(m, "a", structField("Apple"));  // referenced SECOND

  // Alphabetical, not discovery order: Apple before Zebra.
  EXPECT_EQ(typeHashHex(f, "M"), keccakHex("M(Zebra z,Apple a)"
                                           "Apple(string colour)"
                                           "Zebra(uint256 stripes)"));
}

TEST(Eip712Stream, SortIsNotMerelyReversedDiscoveryOrder) {
  // The Zebra/Apple canary above is WEAKER THAN IT LOOKS. Zebra is discovered
  // before Apple, so plain "reverse the discovery list" produces the same
  // order as a correct sort and a buggy implementation passes it.
  //
  // Discovering in ALPHABETICAL order separates them, because now reversal is
  // the one thing that gets it wrong:
  //   discovery  [Alpha, Bravo]
  //   reversed   [Bravo, Alpha]   <- wrong
  //   SORTED     [Alpha, Bravo]   <- correct
  //
  // The two canaries are complementary and neither is redundant: Zebra/Apple
  // catches "no sort at all", this one catches "reversed". Deleting either
  // leaves a wrong implementation that passes the other. The five-dependency
  // case in RefusesADocumentWiderThanTheClosure separates all three at once.
  Fixture f;
  const char* names[] = {"Alpha", "Bravo"};
  for (const char* n : names) {
    auto& d = f.defs[n];
    memset(&d, 0, sizeof(d));
    addMember(d, "v",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  }
  auto& m = f.defs["M"];
  memset(&m, 0, sizeof(m));
  addMember(m, "a", structField("Alpha"));
  addMember(m, "b", structField("Bravo"));

  EXPECT_EQ(typeHashHex(f, "M"), keccakHex("M(Alpha a,Bravo b)"
                                           "Alpha(uint256 v)"
                                           "Bravo(uint256 v)"));
}

TEST(Eip712Stream, RefusesADocumentWiderThanTheClosure) {
  // EIP712_MAX_STRUCTS bounds the closure INCLUDING the primary type, so the
  // real ceiling is that many distinct struct types in one document. A
  // UniswapX V3DutchOrder witness sits exactly at it; one more dependency
  // must be REFUSED rather than silently truncated, because a truncated
  // closure still produces a well-formed 32-byte typeHash -- one that no
  // verifier reproduces.
  // Discovered neither sorted nor reverse-sorted.
  const char* names[] = {"Delta", "Alpha", "Foxtrot", "Golf",
                         "Bravo", "Echo",  "Charlie"};
  static_assert(sizeof(names) / sizeof(names[0]) == EIP712_MAX_STRUCTS,
                "one dependency more than fits");
  for (size_t used = EIP712_MAX_STRUCTS - 1; used <= EIP712_MAX_STRUCTS;
       used++) {
    Fixture f;
    auto& m = f.defs["M"];
    memset(&m, 0, sizeof(m));
    std::string head = "M(", tail;
    std::vector<std::string> sorted;
    for (size_t i = 0; i < used; i++) {
      auto& d = f.defs[names[i]];
      memset(&d, 0, sizeof(d));
      addMember(d, "v",
                mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
      char member[2] = {(char)('a' + i), 0};
      addMember(m, member, structField(names[i]));
      head += std::string(i ? "," : "") + names[i] + " " + member;
      sorted.push_back(names[i]);
    }
    std::sort(sorted.begin(), sorted.end());
    for (const std::string& n : sorted) tail += n + "(uint256 v)";
    if (used < EIP712_MAX_STRUCTS) {
      EXPECT_EQ(typeHashHex(f, "M"), keccakHex(head + ")" + tail));
    } else {
      EXPECT_EQ(typeHashHex(f, "M"), "<refused>");
    }
  }
}

TEST(Eip712Stream, TransitivelyReferencedStructsAreCollectedAndSorted) {
  // A struct reached only THROUGH another dependency still belongs in the
  // closure, and still sorts among the rest rather than trailing the struct
  // that introduced it.
  Fixture f;
  auto& inner = f.defs["Aardvark"];
  memset(&inner, 0, sizeof(inner));
  addMember(inner, "n",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));

  auto& mid = f.defs["Zulu"];
  memset(&mid, 0, sizeof(mid));
  addMember(mid, "deep", structField("Aardvark"));  // only reachable via Zulu

  auto& m = f.defs["M"];
  memset(&m, 0, sizeof(m));
  addMember(m, "z", structField("Zulu"));

  EXPECT_EQ(typeHashHex(f, "M"), keccakHex("M(Zulu z)"
                                           "Aardvark(uint256 n)"
                                           "Zulu(Aardvark deep)"));
}

TEST(Eip712Stream, StructReachableOnlyAsAnArrayElementIsStillInTheClosure) {
  // Trezor fixed exactly this in 2.5.1. An array member still carries
  // data_type STRUCT with array_levels set, so the collector must look at
  // struct_name regardless of the dimensions.
  Fixture f;
  auto& person = f.defs["Person"];
  memset(&person, 0, sizeof(person));
  addMember(person, "wallet",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));

  auto& m = f.defs["Group"];
  memset(&m, 0, sizeof(m));
  Field arr = structField("Person");
  arr.array_levels_count = 1;
  arr.array_levels[0] = 0;  // Person[]
  addMember(m, "members", arr);

  EXPECT_EQ(typeHashHex(f, "Group"),
            keccakHex("Group(Person[] members)Person(address wallet)"));
}

TEST(Eip712Stream, Permit2PermitSingleTypeHash) {
  // The payload that started all of this. PermitSingle nests PermitDetails, so
  // any flat-structs-only implementation cannot sign a Uniswap approval.
  Fixture f;
  auto& details = f.defs["PermitDetails"];
  memset(&details, 0, sizeof(details));
  addMember(details, "token",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(details, "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 20));
  addMember(details, "expiration",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 6));
  addMember(details, "nonce",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 6));

  auto& single = f.defs["PermitSingle"];
  memset(&single, 0, sizeof(single));
  addMember(single, "details", structField("PermitDetails"));
  addMember(single, "spender",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(single, "sigDeadline",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));

  EXPECT_EQ(typeHashHex(f, "PermitSingle"),
            keccakHex("PermitSingle(PermitDetails details,address spender,"
                      "uint256 sigDeadline)"
                      "PermitDetails(address token,uint160 amount,"
                      "uint48 expiration,uint48 nonce)"));
}

TEST(Eip712Stream, Eip2612PermitTypeHashMatchesUsdcsOwnContract) {
  // Circle publishes this constant in their deployed FiatTokenV2_2 source:
  //   contracts/v2/EIP2612.sol
  //   bytes32 public constant PERMIT_TYPEHASH =
  //       0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9;
  // OpenZeppelin's ERC20Permit computes the same value. A flat struct, so this
  // pins field order and the atomic spellings rather than the closure.
  Fixture f;
  auto& permit = f.defs["Permit"];
  memset(&permit, 0, sizeof(permit));
  addMember(permit, "owner",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(permit, "spender",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(permit, "value",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(permit, "nonce",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(permit, "deadline",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));

  EXPECT_EQ(typeHashHex(f, "Permit"),
            "6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9");
}

TEST(Eip712Stream, TypeHashRefusesAMissingStruct) {
  Fixture f;
  auto& m = f.defs["M"];
  memset(&m, 0, sizeof(m));
  addMember(m, "ghost", structField("NotSupplied"));
  EXPECT_EQ(typeHashHex(f, "M"), "<refused>");
}

TEST(Eip712Stream, TypeHashTerminatesOnACycle) {
  // EIP-712 leaves cyclical data undefined. The collector must not recurse
  // forever on a host that supplies one.
  Fixture f;
  auto& a = f.defs["A"];
  memset(&a, 0, sizeof(a));
  addMember(a, "b", structField("B"));
  auto& b = f.defs["B"];
  memset(&b, 0, sizeof(b));
  addMember(b, "a", structField("A"));

  // Terminates. The value is not the interesting part; not hanging is.
  std::string h = typeHashHex(f, "A");
  EXPECT_EQ(h, keccakHex("A(B b)B(A a)"));
}

// ── Review screens and signing policy ────────────────────────────────
namespace {

typedef EthereumTypedDataStructAck Struct;
typedef std::vector<uint8_t> Bytes;

Bytes word(uint8_t low) {
  Bytes b(32, 0);
  b[31] = low;
  return b;
}

// The host half of a value: whole up to EIP712_MAX_LEAF; longer, in chunks of
// that size, the first naming the total and each later one echoing the
// offset the device asked for. g_tamper, when set, may then alter the answer.
void (*g_tamper)(EthereumTypedDataValueAck* ack) = nullptr;
int g_first_chunks;  // answers that carried value_total_length
int g_later_chunks;  // answers that carried value_offset

EthereumTypedDataValueAck valueAck(const Bytes& v, const Eip712Next* next) {
  EthereumTypedDataValueAck ack{};
  size_t at = 0, n = v.size();
  if (next->has_value_offset) {
    at = std::min<size_t>(next->value_offset, v.size());
    n = std::min<size_t>(v.size() - at, EIP712_MAX_LEAF);
    ack.has_value_offset = true;
    ack.value_offset = next->value_offset;
    g_later_chunks++;
  } else if (v.size() > EIP712_MAX_LEAF) {
    n = EIP712_MAX_LEAF;
    ack.has_value_total_length = true;
    ack.value_total_length = (uint32_t)v.size();
    g_first_chunks++;
  }
  ack.value.size = (pb_size_t)n;
  if (n) memcpy(ack.value.bytes, v.data() + at, n);
  if (g_tamper) g_tamper(&ack);
  return ack;
}

// Drive the walk to its end, answering every request from `types` and
// `value(path)`, with `screens` accepted confirmations available. Returns how
// many were used; -1 means a screen exceeded its budget and was rejected.
// For very long documents, `topup` renews the budget at each value answer.
int walk(const char* primary, const std::map<std::string, Struct>& types,
         const std::function<Bytes(const std::vector<uint32_t>&)>& value,
         int screens, bool certified = false, int topup = 0,
         const MetadataNameRecord* name = nullptr) {
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, primary);
  g_first_chunks = g_later_chunks = 0;
  if (!kkconfirm_preload_no_sentinel(0, 0)) return -2;
  // A large document can exhaust Linux's UDP receive queue if all replies
  // are sent up front. Answer each ButtonRequest as a host would.
  int remaining = screens;
  int used = 0;
  bool rejected = false;
  bool send_failed = false;
  kk_test_set_message_hook([&](MessageType id, const void*) {
    if (id != MessageType_MessageType_ButtonRequest || send_failed) return;
    const bool accept = remaining > 0;
    if (!kkconfirm_answerButtonRequest(accept)) {
      // Returning alone would leave confirm_screen() waiting for a reply that
      // never comes. Cancel it; without a transport, stop the run outright.
      send_failed = true;
      ADD_FAILURE() << "could not answer a ButtonRequest";
      if (!kkconfirm_sendCancel()) abort();
      return;
    }
    if (accept) {
      --remaining;
      ++used;
    } else {
      rejected = true;
    }
  });
  bool alive = eip712_stream_begin(&begin, certified);
  if (name) eip712_stream_permit_name(name);
  if (char* signer = eip712_stream_token_signer())
    strcpy(signer, "0x1111111111111111111111111111111111111111");
  while (alive) {
    const Eip712Next* next = eip712_stream_next();
    if (next->kind == EIP712_REQ_STRUCT) {
      auto it = types.find(next->struct_name);
      Struct empty{};
      alive = eip712_stream_on_struct(it == types.end() ? &empty : &it->second);
    } else if (next->kind == EIP712_REQ_VALUE) {
      std::vector<uint32_t> path(next->member_path,
                                 next->member_path + next->member_path_len);
      EthereumTypedDataValueAck ack = valueAck(value(path), next);
      if (topup) remaining = topup;
      alive = eip712_stream_on_value(&ack);
    } else {
      break;
    }
    // A handler returns false exactly when it ended the walk without a
    // result.
    const Eip712ReqKind kind = eip712_stream_next()->kind;
    EXPECT_EQ(alive, kind != EIP712_REQ_FAIL && kind != EIP712_REQ_CANCELLED)
        << "after " << kind;
  }
  kk_test_set_message_hook({});
  if (send_failed) return -3;
  // No rejection sentinel was preloaded. Both frames for every request
  // must have been consumed; drain() discounts a sentinel pair.
  EXPECT_EQ(kkconfirm_drain(), -2);
  return rejected ? -1 : used;
}

std::string decimal(Field f, const Bytes& v) {
  char out[82];
  if (!eip712_render_integer(&f, v.data(), v.size(), out, sizeof(out)))
    return "<refused>";
  return out;
}

}  // namespace

TEST(Eip712Stream, IntegersRenderInDecimalWithTheirSign) {
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  Field i8 = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 1);
  Field i16 = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  Field i256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 32);
  Bytes thousand(32, 0);
  thousand[30] = 0x03;
  thousand[31] = 0xe8;
  EXPECT_EQ(decimal(u256, thousand), "1000");
  EXPECT_EQ(decimal(u256, Bytes(32, 0)), "0");
  EXPECT_EQ(decimal(u256, Bytes(32, 0xff)),
            "115792089237316195423570985008687907853269984665640564039457584"
            "007913129639935");
  EXPECT_EQ(decimal(i8, Bytes{0x80}), "-128");
  EXPECT_EQ(decimal(i8, Bytes{0x7f}), "127");
  EXPECT_EQ(decimal(i16, Bytes{0xff, 0xff}), "-1");
  Bytes min256(32, 0);
  min256[0] = 0x80;
  EXPECT_EQ(decimal(i256, min256),
            "-57896044618658097711785492504343953926634992332820282019728792"
            "003956564819968");
  // uint does not sign-extend a set top bit.
  Field u8 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 1);
  EXPECT_EQ(decimal(u8, Bytes{0x80}), "128");
}

// A dynamic value longer than one screen body used to be refused by confirm()
// and reported to the host as a user cancel. It is now disclosed in numbered
// parts, each its own confirmation, and the document signs.
TEST(Eip712Stream, LongValuesAreDisclosedInPartsAndSign) {
  std::map<std::string, Struct> types;
  addMember(types["Blob"], "data",
            mk(EthereumTypedDataStructAck_EthereumDataType_BYTES));
  addMember(types["Blob"], "note",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  int used = walk(
      "Blob", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        if (path[1] == 0) return Bytes(EIP712_MAX_LEAF, 0xab);
        Bytes s;  // 300 x U+00E9, escaped to four characters per byte
        for (int i = 0; i < 300; i++) {
          s.push_back(0xc3);
          s.push_back(0xa9);
        }
        return s;
      },
      200);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  // 2,050 hex characters and 2,400 escaped ones cannot fit fewer than
  // seven and eight 351-character bodies.
  EXPECT_GE(used, 15);
  eip712_stream_abort();
}

// ERC-7730's threshold for a uint256; a narrower width (Permit2's uint160)
// is unlimited only at its exact maximum.
TEST(Eip712Stream, UnlimitedIsTwoToThe255OrANarrowWidthsMaximum) {
  Bytes v(32, 0xff);
  v[0] = 0x7f;  // 2^255 - 1
  EXPECT_FALSE(eip712_amount_unlimited(v.data(), 32));
  Bytes half(32, 0);
  half[0] = 0x80;  // 2^255
  EXPECT_TRUE(eip712_amount_unlimited(half.data(), 32));
  EXPECT_TRUE(eip712_amount_unlimited(Bytes(32, 0xff).data(), 32));
  EXPECT_FALSE(eip712_amount_unlimited(word(1).data(), 32));
  Bytes u160(20, 0xff);
  EXPECT_TRUE(eip712_amount_unlimited(u160.data(), 20));
  u160[19] = 0xfe;
  EXPECT_FALSE(eip712_amount_unlimited(u160.data(), 20));
  u160.assign(20, 0);
  u160[0] = 0x80;  // 2^159: large, but Permit2 still decrements it
  EXPECT_FALSE(eip712_amount_unlimited(u160.data(), 20));
}

// Owner decision 2026-10-07: unlimited permits sign, never refused. The value
// leaf's own screen reads UNLIMITED under a warning title; a finite value and
// a revoking DAI permit keep the ordinary screen.
TEST(Eip712Stream, UnlimitedPermitsSignWithAWarningOnTheirValue) {
  struct Case {
    const char* primary;
    const char* container;
    const char* member;
    Field type;
    Bytes unlimited;
    Bytes finite;
    const char* unlimited_body;
    const char* finite_body;
  };
  const Case cases[] = {
      {"Permit", "Permit", "value",
       mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       Bytes(32, 0xff), word(1), "value\nuint256: UNLIMITED",
       "value\nuint256: 1"},
      {"Permit", "Permit", "value",
       mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       []() {
         Bytes b(32, 0);
         b[0] = 0x80;  // 2^255: ERC-7730's threshold
         return b;
       }(),
       word(2), "value\nuint256: UNLIMITED", "value\nuint256: 2"},
      {"Permit", "Permit", "allowed",
       mk(EthereumTypedDataStructAck_EthereumDataType_BOOL), Bytes{1}, Bytes{0},
       "allowed\nbool: UNLIMITED (allowed)", "allowed\nbool: false"},
      {"PermitSingle", "PermitDetails", "amount",
       mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 20),
       Bytes(20, 0xff),
       []() {
         Bytes b(20, 0);
         b[19] = 1;
         return b;
       }(),
       "details.amount\nuint160: UNLIMITED", "details.amount\nuint160: 1"},
      {"PermitTransferFrom", "TokenPermissions", "amount",
       mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32),
       Bytes(32, 0xff), word(7), "details.amount\nuint256: UNLIMITED",
       "details.amount\nuint256: 7"},
  };
  static const Case* current;
  static bool unlimited;
  for (const Case& c : cases) {
    SCOPED_TRACE(c.member);
    std::map<std::string, Struct> types;
    addMember(types[c.container], "token",
              mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
    addMember(types[c.container], c.member, c.type);
    if (strcmp(c.primary, c.container) != 0)
      addMember(types[c.primary], "details", structField(c.container));
    current = &c;
    for (bool u : {true, false}) {
      unlimited = u;
      kkconfirm_capture_start();
      int used = walk(
          c.primary, types,
          [](const std::vector<uint32_t>& path) -> Bytes {
            if (path.back() == 0) return Bytes(20, 0x11);
            return unlimited ? current->unlimited : current->finite;
          },
          5);
      const std::vector<std::string> bodies = kkconfirm_capture_finish();
      const std::vector<std::string> titles = kkconfirm_captured_titles();
      const size_t containers = strcmp(c.primary, c.container) != 0 ? 1 : 0;
      EXPECT_EQ(used, 2 + containers);  // optional type, token, then value
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
      ASSERT_EQ(bodies.size(), 2u + containers);
      if (containers)
        EXPECT_EQ(bodies[0],
                  std::string("details\n") + c.container + ": struct");
      EXPECT_EQ(titles[containers], "EIP-712 Message");
      EXPECT_EQ(titles[containers + 1],
                u ? "UNLIMITED approval" : "EIP-712 Message");
      EXPECT_EQ(bodies[containers + 1], u ? c.unlimited_body : c.finite_body);
      std::string title = titles[containers + 1];
      for (char& ch : title) ch = (char)toupper((unsigned char)ch);
      EXPECT_EQ(1u,
                calc_str_line(get_title_font(), title.c_str(), TITLE_WIDTH));
      eip712_stream_abort();
    }
  }
}

// Only the permit members named above get the warning: an all-ones amount in
// any other struct is an ordinary number.
TEST(Eip712Stream, AllOnesOutsideAPermitIsAnOrdinaryNumber) {
  std::map<std::string, Struct> types;
  addMember(types["Order"], "value",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  kkconfirm_capture_start();
  int used = walk(
      "Order", types,
      [](const std::vector<uint32_t>&) -> Bytes { return Bytes(32, 0xff); }, 4);
  const std::vector<std::string> bodies = kkconfirm_capture_finish();
  EXPECT_GE(used, 1);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  std::string shown;
  for (const std::string& title : kkconfirm_captured_titles())
    EXPECT_EQ(0u, title.rfind("EIP-712 Message", 0)) << title;
  for (const std::string& body : bodies) shown += body;
  EXPECT_EQ(std::string::npos, shown.find("UNLIMITED"));
  EXPECT_NE(std::string::npos, shown.find("115792089237316195"));
  eip712_stream_abort();
}

// eth-sig-util/MetaMask v4 sign keccak(0x1901 || domainSeparator) when the
// primary type is EIP712Domain; walking a "message" would sign another digest.
TEST(Eip712Stream, DomainOnlyPrimaryTypeSignsTheDomainSeparatorAlone) {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  int used = walk(
      "EIP712Domain", types,
      [](const std::vector<uint32_t>&) -> Bytes {
        return Bytes{'A', 'p', 'p'};
      },
      3);
  EXPECT_EQ(used, 1);
  const Eip712Next* next = eip712_stream_next();
  ASSERT_EQ(next->kind, EIP712_REQ_DONE);
  EXPECT_TRUE(next->domain_only);
  EXPECT_STREQ(next->primary_type, "EIP712Domain");
  // hashStruct(EIP712Domain{name:"App"}) from its spec definition.
  uint8_t type_hash[32], name_hash[32], encoded[64], expected[32];
  keccak_256((const uint8_t*)"EIP712Domain(string name)", 25, type_hash);
  keccak_256((const uint8_t*)"App", 3, name_hash);
  memcpy(encoded, type_hash, 32);
  memcpy(encoded + 32, name_hash, 32);
  keccak_256(encoded, sizeof(encoded), expected);
  EXPECT_EQ(hexOf(next->domain_separator, 32), hexOf(expected, 32));
  eip712_stream_abort();

  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "EIP712Domain");
  EXPECT_FALSE(eip712_stream_begin(&begin, true));
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
}

TEST(Eip712Stream, EmptyMessageIsFlaggedForTheFinalScreen) {
  std::map<std::string, Struct> types;
  types["Nothing"];
  const int used = walk(
      "Nothing", types,
      [](const std::vector<uint32_t>&) -> Bytes { return {}; }, 2);
  EXPECT_EQ(used, 0);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_TRUE(eip712_stream_next()->message_empty);
  EXPECT_FALSE(eip712_stream_next()->domain_only);
  eip712_stream_abort();
}

// A member-less domain shows no screen either: flagged the same way.
TEST(Eip712Stream, EmptyDomainIsFlaggedForTheFinalScreen) {
  for (bool with_member : {false, true}) {
    SCOPED_TRACE(with_member);
    std::map<std::string, Struct> types;
    addMember(types["Mail"], "v",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    if (with_member)
      addMember(types["EIP712Domain"], "name",
                mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
    const int used = walk(
        "Mail", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          return path[0] == 0 ? Bytes{'A', 'p', 'p'} : word(1);
        },
        3);
    EXPECT_EQ(used, with_member ? 2 : 1);
    ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    EXPECT_EQ(eip712_stream_next()->domain_empty, !with_member);
    EXPECT_FALSE(eip712_stream_next()->message_empty);
    eip712_stream_abort();
  }
  std::map<std::string, Struct> types;
  const int used = walk(
      "EIP712Domain", types,
      [](const std::vector<uint32_t>&) -> Bytes { return {}; }, 1);
  EXPECT_EQ(used, 0);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_TRUE(eip712_stream_next()->domain_only);
  EXPECT_TRUE(eip712_stream_next()->domain_empty);
  eip712_stream_abort();
}

// A reserved domain member declared as an array or a struct is walked like
// any other, but the facts hold one leaf per member: the domain binds
// nothing, and the member is never reported absent.
TEST(Eip712Stream, ArrayAndStructDomainMembersMakeTheDomainUnbindable) {
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  Field u256_array = u256;
  u256_array.array_levels_count = 1;
  static bool array;
  for (bool as_array : {true, false}) {
    SCOPED_TRACE(as_array);
    array = as_array;
    std::map<std::string, Struct> types;
    if (as_array) {
      addMember(types["EIP712Domain"], "chainId", u256_array);
    } else {
      addMember(types["EIP712Domain"], "chainId", structField("Chain"));
      addMember(types["Chain"], "id", u256);
    }
    const int used = walk(
        "Mail", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          // The array's length, then the one value either shape holds.
          if (array && path.size() == 2) return Bytes{0, 1};
          return word(1);
        },
        2, true);
    EXPECT_EQ(used, 2);  // declared container type and its leaf
    ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DEFINITION);
    Eip712DomainFacts facts;
    EXPECT_FALSE(eip712_stream_domain_facts(&facts));
    EXPECT_FALSE(eip712_stream_domain_matches(3, 0, nullptr, 0, true));
    EXPECT_FALSE(eip712_stream_definition_accepted());
    eip712_stream_abort();
  }
}

// Seaport's OrderComponents has 11 members and holds arrays of 5- and
// 6-member structs, which the former 12-slot pool could never fit.
// The outermost array hashes its elements as they arrive, so an order's item
// count costs no pool slots: 11 + 6 slots for any length.
static uint16_t g_items;

TEST(Eip712Stream, SeaportShapedDocumentFitsThePool) {
  std::map<std::string, Struct> types;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  Field items = structField("ConsiderationItem");
  items.array_levels_count = 1;
  for (int i = 0; i < 10; i++) {
    char name[8];
    snprintf(name, sizeof(name), "f%d", i);
    addMember(types["OrderComponents"], name, u256);
  }
  addMember(types["OrderComponents"], "consideration", items);
  for (int i = 0; i < 6; i++) {
    char name[8];
    snprintf(name, sizeof(name), "g%d", i);
    addMember(types["ConsiderationItem"], name, u256);
  }
  for (uint16_t items : {3, 8, 32, 64}) {
    SCOPED_TRACE(items);
    g_items = items;
    int used = walk(
        "OrderComponents", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path.size() == 2 && path[1] == 10)
            return Bytes{(uint8_t)(g_items >> 8), (uint8_t)g_items};
          return word(path.back());
        },
        10 + items * 6 + 2);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    EXPECT_EQ(used, 11 + items * 6);  // includes the array type
    eip712_stream_abort();
  }
}

// Every nested struct and every array dimension is one frame. Six fit (the
// UniswapX V3 Dutch order witness.baseOutputs[i].curve.relativeAmounts
// shape); a seventh is refused before it is pushed.
TEST(Eip712Stream, NestsSixFramesDeepButNotSeven) {
  const char* chain[] = {"L1", "L2", "L3", "L4", "L5", "L6", "L7"};
  for (size_t frames : {6u, 7u}) {
    SCOPED_TRACE(frames);
    std::map<std::string, Struct> types;
    for (size_t i = 0; i + 1 < frames; i++)
      addMember(types[chain[i]], "next", structField(chain[i + 1]));
    addMember(types[chain[frames - 1]], "v",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    const int used = walk(
        "L1", types,
        [](const std::vector<uint32_t>&) -> Bytes { return word(9); }, 8);
    if (frames == 6) {
      EXPECT_EQ(used, 6);  // five container types, then the leaf
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    } else {
      EXPECT_EQ(used, 5);  // sixth child is refused before its screen
      ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
      EXPECT_STREQ(eip712_stream_next()->error,
                   "EIP-712 document nests too deeply for this device");
    }
    eip712_stream_abort();
  }
}

// An array's elements are frames too. Five structs deep, an array of structs
// has no frame left for an element: its length answer ends the walk, and the
// handler says so.
TEST(Eip712Stream, ArrayOfStructsPastTheDepthLimitEndsTheWalk) {
  const char* chain[] = {"L1", "L2", "L3", "L4", "L5"};
  std::map<std::string, Struct> types;
  for (size_t i = 0; i + 1 < 5; i++)
    addMember(types[chain[i]], "next", structField(chain[i + 1]));
  Field items = structField("Item");
  items.array_levels_count = 1;
  addMember(types["L5"], "items", items);
  addMember(types["Item"], "v",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  const int used = walk(
      "L1", types,
      [](const std::vector<uint32_t>&) -> Bytes { return Bytes{0, 1}; }, 8);
  EXPECT_EQ(used, 5);  // four enclosing structs and the array type
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  EXPECT_STREQ(eip712_stream_next()->error,
               "EIP-712 document nests too deeply for this device");
  EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
}

// The open frames' member names share one EIP712_MAX_PATH buffer. Whatever
// path the review screen can show must fit it: an empty array whose path is
// the longest that renders fills the buffer exactly, and a leaf path of
// EIP712_MAX_PATH - 1 characters six frames deep signs. One character more
// is refused by the review screen, as before.
TEST(Eip712Stream, MemberNamesFitEveryPathTheReviewCanShow) {
  // P0.a.b.c.d holds an empty uint256[] e: five 31-character names.
  {
    std::map<std::string, Struct> types;
    std::string path;
    const char* chain[] = {"P0", "P1", "P2", "P3", "P4"};
    for (int i = 0; i < 5; i++) {
      const std::string name =
          std::string(1, (char)('a' + i)) + std::string(30, (char)('a' + i));
      path += (i ? "." : "") + name;
      if (i < 4) {
        addMember(types[chain[i]], name.c_str(), structField(chain[i + 1]));
      } else {
        Field arr =
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
        arr.array_levels_count = 1;
        arr.array_levels[0] = 0;
        addMember(types[chain[i]], name.c_str(), arr);
      }
    }
    ASSERT_EQ(path.size(), (size_t)EIP712_MAX_PATH - 1);
    kkconfirm_capture_start();
    walk(
        "P0", types,
        [](const std::vector<uint32_t>&) -> Bytes { return Bytes{0, 0}; }, 20);
    // Container types have their own title; collect every leaf page.
    std::string shown;
    const auto bodies = kkconfirm_capture_finish();
    const auto titles = kkconfirm_captured_titles();
    for (size_t i = 0; i < bodies.size(); ++i)
      if (titles[i].find("EIP-712 type") != 0) shown += bodies[i];
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    EXPECT_EQ(shown, path + "\nuint256[]: 0 items");
    eip712_stream_abort();
  }
  // L1..L6, one member each; the six names add up to `total` characters.
  for (size_t total : {154u, 155u}) {
    SCOPED_TRACE(total);
    const char* chain[] = {"L1", "L2", "L3", "L4", "L5", "L6"};
    std::map<std::string, Struct> types;
    std::string path;
    for (size_t i = 0; i < 6; i++) {
      const size_t len = i == 5 ? total - 5 * 26 : 26;
      const std::string name = std::string(len, (char)('a' + i));
      path += (i ? "." : "") + name;
      if (i < 5) {
        addMember(types[chain[i]], name.c_str(), structField(chain[i + 1]));
      } else {
        addMember(
            types[chain[i]], name.c_str(),
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
      }
    }
    kkconfirm_capture_start();
    const int used = walk(
        "L1", types,
        [](const std::vector<uint32_t>&) -> Bytes { return word(9); }, 20);
    std::string shown;
    const auto bodies = kkconfirm_capture_finish();
    const auto titles = kkconfirm_captured_titles();
    for (size_t i = 0; i < bodies.size(); ++i)
      if (titles[i].find("EIP-712 type") != 0) shown += bodies[i];
    if (path.size() < EIP712_MAX_PATH) {
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
      EXPECT_EQ(shown, path + "\nuint256: 9");
    } else {
      EXPECT_GT(used, 0);  // enclosing types were reviewed
      EXPECT_TRUE(shown.empty());
      ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
      EXPECT_STREQ(eip712_stream_next()->error,
                   "EIP-712 value cannot be displayed");
    }
    eip712_stream_abort();
  }
}

namespace {

Eip712ReqKind walkMatrix(const std::vector<uint32_t>& written_levels,
                         uint16_t rows, uint16_t cols) {
  EthereumTypedDataStructAck domain{};
  EthereumTypedDataStructAck matrix{};
  Field values = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, 2);
  values.array_levels_count = written_levels.size();
  for (size_t i = 0; i < written_levels.size(); i++)
    values.array_levels[i] = written_levels[i];
  addMember(matrix, "values", values);

  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "Matrix");
  eip712_stream_begin(&begin, false);
  for (int step = 0; step < 100; step++) {
    const Eip712Next* next = eip712_stream_next();
    switch (next->kind) {
      case EIP712_REQ_STRUCT:
        eip712_stream_on_struct(
            strcmp(next->struct_name, "Matrix") == 0 ? &matrix : &domain);
        break;
      case EIP712_REQ_DEFINITION:
        eip712_stream_definition_accepted();
        break;
      case EIP712_REQ_VALUE: {
        EthereumTypedDataValueAck ack{};
        uint16_t v = next->member_path_len == 2   ? rows
                     : next->member_path_len == 3 ? cols
                                                  : 1;
        ack.value.size = 2;
        ack.value.bytes[0] = v >> 8;
        ack.value.bytes[1] = v & 0xff;
        if (!kkconfirm_preload(1, 0)) return EIP712_REQ_NONE;
        eip712_stream_on_value(&ack);
        kkconfirm_drain();
        break;
      }
      default: {
        Eip712ReqKind kind = next->kind;
        eip712_stream_abort();
        return kind;
      }
    }
  }
  eip712_stream_abort();
  return EIP712_REQ_NONE;
}

}  // namespace

TEST(Eip712Stream, FixedDimensionsAreCheckedOutermostFirst) {
  EXPECT_EQ(walkMatrix({2, 4}, 4, 2), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({2, 4}, 2, 2), EIP712_REQ_FAIL);
  EXPECT_EQ(walkMatrix({2, 4}, 4, 4), EIP712_REQ_FAIL);
}

// The outermost array streams, and so does an array of fixed-size leaves
// nested inside it (a UniswapX V3 curve's relativeAmounts). Any other nested
// array keeps one pool slot per element: Matrix takes one slot, leaving 23.
TEST(Eip712Stream, ArraysInsideAStreamedArrayStillUseThePool) {
  EXPECT_EQ(walkMatrix({0, 0}, 1, EIP712_MAX_SLOTS - 1), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({0, 0}, 1, EIP712_MAX_SLOTS), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({0, 0}, 1, 2 * EIP712_MAX_SLOTS), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({0, 0, 0}, 1, EIP712_MAX_SLOTS - 1), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({0, 0, 0}, 1, EIP712_MAX_SLOTS), EIP712_REQ_FAIL);
  EXPECT_EQ(walkMatrix({0}, 60, 0), EIP712_REQ_DONE);
}

TEST(Eip712Stream, InnerDimensionsAreCheckedToo) {
  EXPECT_EQ(walkMatrix({2, 0}, 3, 2), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({2, 0}, 3, 1), EIP712_REQ_FAIL);
  EXPECT_EQ(walkMatrix({0, 4}, 4, 3), EIP712_REQ_DONE);
  EXPECT_EQ(walkMatrix({0, 4}, 3, 3), EIP712_REQ_FAIL);
}

// Titles do not push the body down when they wrap, so every review title
// must fit one row even for the longest accepted primary type.
TEST(Eip712Stream, LeafTitlesFitOneRowForTheLongestPrimaryType) {
  const std::string primary(EIP712_MAX_STRUCT_NAME - 1, 'W');
  ASSERT_TRUE(eip712_type_identifier_ok(primary.c_str()));
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(types[primary], "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  kkconfirm_capture_start();
  const int used = walk(
      primary.c_str(), types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        return path[0] == 0 ? Bytes{'A', 'p', 'p'} : word(5);
      },
      2);
  kkconfirm_capture_finish();
  EXPECT_EQ(used, 2);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_STREQ(eip712_stream_next()->primary_type, primary.c_str());
  const std::vector<std::string> titles = kkconfirm_captured_titles();
  ASSERT_EQ(titles.size(), 2u);
  for (std::string title : titles) {
    for (char& c : title) c = (char)toupper((unsigned char)c);
    EXPECT_EQ(1u, calc_str_line(get_title_font(), title.c_str(), TITLE_WIDTH))
        << title;
  }
  eip712_stream_abort();
}

// An empty array has no element screens. Its path, declared type and zero
// length are reviewed instead, at every nesting level.
TEST(Eip712Stream, EmptyArraysAreReviewedWithPathAndType) {
  struct Case {
    const char* name;
    Field type;
    std::vector<uint16_t> lengths;  // answered in request order
    std::vector<std::string> screens;
  };
  Field addresses = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  addresses.array_levels_count = 1;
  Field words = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  words.array_levels_count = 1;
  Field grid = words;
  grid.array_levels_count = 2;
  Field items = structField("Item");
  items.array_levels_count = 1;
  const Case cases[] = {
      {"address[]", addresses, {0}, {"recipients\naddress[]: 0 items"}},
      {"uint256[]", words, {0}, {"recipients\nuint256[]: 0 items"}},
      {"outer", grid, {0}, {"recipients\nuint256[][]: 0 items"}},
      {"inner",
       grid,
       {2, 0, 0},
       {"recipients\nuint256[][]: 2 items", "recipients[0]\nuint256[]: 0 items",
        "recipients[1]\nuint256[]: 0 items"}},
      {"structs", items, {0}, {"recipients\nItem[]: 0 items"}},
  };
  static std::vector<uint16_t> lengths;
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    std::map<std::string, Struct> types;
    addMember(types["Msg"], "amount",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    addMember(types["Msg"], "recipients", c.type);
    addMember(types["Item"], "to",
              mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
    lengths = c.lengths;
    kkconfirm_capture_start();
    const int used = walk(
        "Msg", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path.size() == 2 && path[1] == 0) return word(7);
          const uint16_t n = lengths.front();
          lengths.erase(lengths.begin());
          return Bytes{(uint8_t)(n >> 8), (uint8_t)n};
        },
        1 + (int)c.screens.size());
    const std::vector<std::string> bodies = kkconfirm_capture_finish();
    EXPECT_EQ(used, 1 + (int)c.screens.size());
    ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    ASSERT_EQ(bodies.size(), 1 + c.screens.size());
    for (size_t i = 0; i < c.screens.size(); i++)
      EXPECT_EQ(bodies[1 + i], c.screens[i]);
    eip712_stream_abort();
  }
}

// A struct without members has no screen of its own: as a member, or as the
// element of an array whose length then goes unseen, it would be signed blind.
TEST(Eip712Stream, StructsWithoutMembersAreRefused) {
  Field single = structField("Z");
  Field many = structField("Z");
  many.array_levels_count = 1;
  for (const Field& pad : {single, many}) {
    std::map<std::string, Struct> types;
    addMember(types["Msg"], "contents",
              mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
    addMember(types["Msg"], "pad", pad);
    types["Z"];  // declared, no members
    walk(
        "Msg", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path.size() == 2 && path[1] == 0) return Bytes{'h', 'i'};
          return Bytes{0, 5};
        },
        8);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
    eip712_stream_abort();
  }
}

TEST(Eip712Stream, RejectingAnEmptyArrayCancelsTheSignature) {
  std::map<std::string, Struct> types;
  Field recipients = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  recipients.array_levels_count = 1;
  addMember(types["Msg"], "recipients", recipients);
  const int used = walk(
      "Msg", types,
      [](const std::vector<uint32_t>&) -> Bytes { return Bytes{0, 0}; }, 0);
  EXPECT_EQ(used, -1);  // the rejection sentinel answered the empty array
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
  eip712_stream_abort();
}

// "uint256" is a legal struct name and spells exactly like the atomic type,
// so the replay check must bind the member's kind, not just its spelling. A
// host switching UINT to STRUCT after hashing would otherwise display nested
// fields and sign their digest as the integer the type hash declared.
TEST(Eip712Stream, ReplayBindsMemberKindNotOnlySpelling) {
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, "M");
  ASSERT_TRUE(eip712_stream_begin(&begin, false));
  EthereumTypedDataStructAck empty{};
  for (int i = 0; i < 3; i++) ASSERT_TRUE(eip712_stream_on_struct(&empty));
  ASSERT_STREQ(eip712_stream_next()->struct_name, "M");

  EthereumTypedDataStructAck as_uint{};
  addMember(as_uint, "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  EthereumTypedDataStructAck as_struct{};
  addMember(as_struct, "amount", structField("uint256"));
  ASSERT_EQ(nameOf(as_uint.members[0].type), nameOf(as_struct.members[0].type));

  ASSERT_TRUE(eip712_stream_on_struct(&as_uint));  // discover
  ASSERT_TRUE(eip712_stream_on_struct(&as_uint));  // hash M(uint256 amount)
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_STRUCT);
  EXPECT_FALSE(eip712_stream_on_struct(&as_struct));  // member walk
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  EXPECT_STREQ(eip712_stream_next()->error,
               "EIP-712 schema changed during signing");
  eip712_stream_abort();
}

// Seaport BulkOrder and LooksRare BatchOrder sign 2^h orders at once; the
// device cannot review them, so the shape is refused before any message
// screen. A same-named type of another shape walks as usual.
TEST(Eip712Stream, BulkOrderTreesAreRefusedByShape) {
  struct Case {
    const char* primary;
    const char* order;
    size_t height;
    bool gated;
  };
  const Case cases[] = {
      {"BulkOrder", "OrderComponents", 1, true},
      {"BulkOrder", "OrderComponents", 3, true},
      {"BatchOrder", "Maker", 1, true},
      {"BatchOrder", "Maker", 3, true},
      {"BulkOrder", "Listing", 1, false},
      {"Orders", "OrderComponents", 1, false},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(std::string(c.primary) + " of " + c.order +
                 " h=" + std::to_string(c.height));
    std::map<std::string, Struct> types;
    Field tree = structField(c.order);
    tree.array_levels_count = c.height;
    for (size_t i = 0; i < c.height; i++) tree.array_levels[i] = 2;
    addMember(types[c.primary], "tree", tree);
    addMember(types[c.order], "price",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    const int used = walk(
        c.primary, types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path.size() <= 3) return Bytes{0, 2};
          return word(1);
        },
        8);
    if (c.gated) {
      EXPECT_EQ(used, 0);
      ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
      EXPECT_STREQ(eip712_stream_next()->error,
                   "Bulk order: sign listings individually");
    } else {
      EXPECT_EQ(used, 3);  // array type plus the two leaf values
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    }
    eip712_stream_abort();
  }
}

// ── Real-world corpus ───────────────────────────────────────────────
// One document per protocol, from the type strings in each protocol's own
// source (eip712_corpus.json lists them). Every one must sign, and its domain
// separator and message hash must equal the values computed outside this
// firmware: a pure-Python encoder written from the spec, cross-checked by
// eth-sig-util and ethers (eip712_corpus_gen.py).
namespace {

struct CorpusMember {
  const char* name;
  const char* type;
};
struct CorpusStruct {
  const char* name;
  std::vector<CorpusMember> members;
};
struct CorpusValue {
  std::vector<uint32_t> path;
  const char* hex;
};
struct CorpusDoc {
  const char* id;
  const char* primary;
  std::vector<CorpusStruct> types;
  std::vector<CorpusValue> values;
  int leaves;
  const char* domain_separator;
  const char* message_hash;
};

const std::vector<CorpusDoc> kCorpus = {
#include "generated/eip712_corpus.inc"
};

// "uint160", "bytes32", "Person[]", "OrderComponents[2][2]" as the host's
// FieldType: dimensions in written order.
Field corpusField(const std::string& spelled) {
  const size_t bracket = spelled.find('[');
  const std::string base = spelled.substr(0, bracket);
  Field f;
  unsigned bits = 0;
  if (sscanf(base.c_str(), "uint%u", &bits) == 1 &&
      "uint" + std::to_string(bits) == base) {
    f = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, bits / 8);
  } else if (sscanf(base.c_str(), "int%u", &bits) == 1 &&
             "int" + std::to_string(bits) == base) {
    f = mkSized(EthereumTypedDataStructAck_EthereumDataType_INT, bits / 8);
  } else if (sscanf(base.c_str(), "bytes%u", &bits) == 1 &&
             "bytes" + std::to_string(bits) == base) {
    f = mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, bits);
  } else if (base == "bytes") {
    f = mk(EthereumTypedDataStructAck_EthereumDataType_BYTES);
  } else if (base == "string") {
    f = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  } else if (base == "bool") {
    f = mk(EthereumTypedDataStructAck_EthereumDataType_BOOL);
  } else if (base == "address") {
    f = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  } else {
    f = structField(base.c_str());
  }
  for (size_t at = bracket; at != std::string::npos;
       at = spelled.find('[', at + 1)) {
    f.array_levels[f.array_levels_count++] =
        (uint32_t)strtoul(spelled.c_str() + at + 1, nullptr, 10);
  }
  return f;
}

Bytes fromHex(const char* hex) {
  Bytes out;
  for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
    out.push_back((uint8_t)std::stoi(std::string(hex + i, 2), nullptr, 16));
  }
  return out;
}

const CorpusDoc* g_doc;
bool g_missing_value;

// Read at the first message value, once the domain is hashed: whether the
// domain's facts can bind an ERC-7730 definition.
int g_bindable;

Bytes corpusValue(const std::vector<uint32_t>& path) {
  if (g_bindable < 0 && !path.empty() && path[0] == 1) {
    Eip712DomainFacts facts;
    g_bindable = eip712_stream_domain_facts(&facts);
    // An unbindable domain matches nothing, not even an absent member.
    if (!g_bindable) {
      const uint8_t chain[2] = {0x23, 0x29};  // 9001
      EXPECT_FALSE(eip712_stream_domain_matches(3, 7, chain, 2, false));
      EXPECT_FALSE(eip712_stream_domain_matches(4, 0, nullptr, 0, true));
      EXPECT_FALSE(eip712_stream_domain_matches(5, 0, nullptr, 0, true));
    }
  }
  for (const CorpusValue& v : g_doc->values) {
    if (v.path == path) return fromHex(v.hex);
  }
  g_missing_value = true;
  return Bytes{};
}

std::string squeezed(std::string s) {
  s.erase(std::remove_if(s.begin(), s.end(),
                         [](unsigned char c) { return std::isspace(c); }),
          s.end());
  return s;
}

// Every screen titled `title`, its pages ("title 1/2", ...) joined, spaces
// dropped (the pager drops one at a page break). The pages of one screen
// come together, in order, under one total; anything else is a failure.
std::vector<std::string> screensTitled(const std::vector<std::string>& titles,
                                       const std::vector<std::string>& bodies,
                                       const std::string& title) {
  std::vector<std::string> out;
  EXPECT_EQ(titles.size(), bodies.size()) << "Titles and bodies";
  unsigned next = 0, total = 0;  // the page expected next, of `total`
  for (size_t i = 0; i < titles.size() && i < bodies.size(); i++) {
    const std::string& t = titles[i];
    unsigned page = 0, pages = 0;
    char end = 0;
    const bool paged = t.rfind(title + " ", 0) == 0 &&
                       sscanf(t.c_str() + title.size() + 1, "%u/%u%c", &page,
                              &pages, &end) == 2 &&
                       page >= 1 && page <= pages;
    if (next != 0) {
      const bool in_order = paged && page == next && pages == total;
      if (in_order)
        out.back() += squeezed(bodies[i]);
      else
        ADD_FAILURE() << "Expected \"" << title << " " << next << "/" << total
                      << "\", got \"" << t << "\"";
      next = in_order && page < pages ? page + 1 : 0;
      continue;
    }
    if (t == title || (paged && page == 1)) {
      out.push_back(squeezed(bodies[i]));
      next = paged && page < pages ? 2 : 0;
      total = pages;
    } else if (paged) {
      ADD_FAILURE() << "Page without its first: \"" << t << "\"";
    }
  }
  if (next != 0)
    ADD_FAILURE() << "Missing \"" << title << " " << next << "/" << total
                  << "\"";
  return out;
}

}  // namespace

TEST(Eip712Stream, RealWorldCorpusSignsWithIndependentDigests) {
  EXPECT_GE(kCorpus.size(), 61u);
  // Max approvals sign with a warning naming the spender and the token.
  // The unit walk uses 0x1111... as signer, so these permits warn about
  // another owner. The device suite checks both owner cases.
  const std::map<std::string, std::vector<std::string>> unlimited = {
      {"permit2-PermitSingle-unlimited",
       {squeezed(
           "Allow Uniswap Router 0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af "
           "to spend UNLIMITED USDC Token "
           "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 "
           "Expires 2026-05-10 06:19:06 UTC Nonce 0")}},
      {"eip2612-Permit-unlimited",
       {squeezed(
           "Allow 0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD to spend "
           "UNLIMITED USDC from 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 "
           "NOT this wallet Use signature by 2026-04-10 06:49:06 UTC "
           "Allowance does not expire")}},
      {"dai-Permit-allowed",
       {squeezed(
           "Allow 0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD to spend "
           "UNLIMITED DAI from 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 "
           "NOT this wallet Use signature by 2026-04-10 06:49:06 UTC "
           "Allowance does not expire")}},
      {"safe-SafeTx-approve-unlimited",
       {squeezed("Approve UNLIMITED approval Allow "
                 "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45 to spend ALL the "
                 "Safe's USDC "
                 "1157920892373161954235709850086879078532699846656405640394575"
                 "84007913129.639935 "
                 "USDC Token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")}},
      // A real MultiSend: approve(max) inside, then a CoW swap order.
      {"safe-SafeTx-multisend-approve-unlimited",
       {squeezed("Approve UNLIMITED approval Allow "
                 "0xC92E8bdf79f0507f65a392b0ab4667716BFE0110 to spend ALL the "
                 "Safe's WETH "
                 "115792089237316195423570985008687907853269984665640564039457."
                 "584007913129639935 "
                 "WETH Token 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")}},
  };
  const std::set<std::string> unbindable = {"evmos-MsgSend",
                                            "injective-MsgSend-v2"};
  size_t warned_docs = 0;
  for (const CorpusDoc& doc : kCorpus) {
    SCOPED_TRACE(doc.id);
    std::map<std::string, Struct> types;
    for (const CorpusStruct& s : doc.types) {
      Struct& ack = types[s.name];
      for (const CorpusMember& m : s.members)
        addMember(ack, m.name, corpusField(m.type));
    }
    g_doc = &doc;
    g_missing_value = false;
    g_bindable = -1;
    // A long value is reviewed in parts, so allow several screens per leaf,
    // and one per eight bytes of a value long enough to be chunked.
    size_t value_bytes = 0;
    for (const CorpusValue& v : doc.values) value_bytes += strlen(v.hex) / 2;
    kkconfirm_capture_start();
    const int used = walk(doc.primary, types, corpusValue,
                          4 * doc.leaves + 8 + (int)(value_bytes / 8));
    const std::vector<std::string> bodies = kkconfirm_capture_finish();
    const std::vector<std::string> titles = kkconfirm_captured_titles();
    const Eip712Next* next = eip712_stream_next();
    const bool single = !strcmp(doc.primary, "PermitSingle");
    auto warned = screensTitled(titles, bodies, "UNLIMITED approval");
    if (!strcmp(doc.primary, "SafeTx")) {
      const bool batch =
          std::string(doc.id).find("multisend") != std::string::npos;
      const unsigned actions = batch ? 2 : 1;
      EXPECT_EQ(screensTitled(titles, bodies, "Safe transaction").size(), 1u);
      EXPECT_TRUE(screensTitled(titles, bodies, "EIP-712 Message").empty());
      for (unsigned i = 1; i <= actions; ++i) {
        auto action = screensTitled(
            titles, bodies,
            "Action " + std::to_string(i) + " of " + std::to_string(actions));
        ASSERT_EQ(action.size(), 1u);
        if (action[0].find("UNLIMITED") != std::string::npos)
          warned.push_back(action[0]);
      }
    }
    const std::string primary(doc.primary);
    const bool permit = primary == "Permit", batch = primary == "PermitBatch";
    const bool transfer = primary == "PermitTransferFrom" ||
                          primary == "PermitBatchTransferFrom" ||
                          primary == "PermitWitnessTransferFrom";
    if (permit) {
      for (const auto& screen :
           screensTitled(titles, bodies, "UNLIMITED allowance"))
        warned.push_back(screen);
      EXPECT_EQ(screensTitled(titles, bodies, "Allowance details").size(), 1u);
      EXPECT_TRUE(screensTitled(titles, bodies, "EIP-712 Message").empty());
    }
    if (batch || transfer) {
      const auto groups = screensTitled(titles, bodies, "Permit2");
      size_t tokens = 0;
      for (const CorpusValue& v : doc.values) {
        // Each token is the first field of the first member's struct(s).
        if (v.path.size() >= 3 && v.path[0] == 1 && !v.path[1] &&
            !v.path.back()) {
          ASSERT_LT(tokens, groups.size());
          const Bytes token = fromHex(v.hex);
          ASSERT_EQ(token.size(), 20u);
          char address[43];
          ASSERT_TRUE(erc7730_format_address(token.data(), false, address,
                                             sizeof(address)));
          EXPECT_NE(groups[tokens].find(address), std::string::npos);
          ++tokens;
        }
      }
      EXPECT_EQ(groups.size(), tokens);
      EXPECT_EQ(screensTitled(titles, bodies, "Permit2 details").size(), 1u);
      EXPECT_TRUE(screensTitled(titles, bodies, "EIP-712 Domain").empty());
    }
    // Real Safe batches (operation 1 to MultiSend, inner calls 0) read clean.
    EXPECT_EQ(std::count(titles.begin(), titles.end(), "Delegatecall"), 0);
    EXPECT_EQ(std::count(titles.begin(), titles.end(), "Delegatecall in batch"),
              0);
    EXPECT_EQ(std::count(titles.begin(), titles.end(), "Batch not checked"), 0);
    const auto expect = unlimited.find(doc.id);
    if (expect == unlimited.end()) {
      EXPECT_TRUE(warned.empty());
    } else {
      warned_docs++;
      EXPECT_EQ(warned, expect->second);
    }
    EXPECT_FALSE(g_missing_value);
    // Ethermint domains (string verifyingContract and salt) sign, unbound.
    EXPECT_EQ(g_bindable, unbindable.count(doc.id) ? 0 : 1);
    if (next->kind != EIP712_REQ_DONE) {
      ADD_FAILURE() << "refused: "
                    << (next->kind == EIP712_REQ_FAIL && next->error
                            ? next->error
                            : "(no error)");
      eip712_stream_abort();
      continue;
    }
    if (single) {
      EXPECT_EQ(used, 5);
      EXPECT_EQ(screensTitled(titles, bodies, "Permit2 details"),
                std::vector<std::string>{squeezed(
                    "Use signature by 2026-04-10 06:49:06 UTC "
                    "Permit2 0x000000000022D473030F116dDEE9F6B43aC78BA3 on "
                    "Ethereum")});
    } else if (!strcmp(doc.primary, "SafeTx")) {
      const std::map<std::string, int> pages = {
          {"safe-SafeTx", 5},
          {"safe-SafeTx-approve-unlimited", 6},
          {"safe-SafeTx-multisend-4900", 18},  // every one of 22 conditions
          {"safe-SafeTx-multisend-approve-unlimited", 11}};
      EXPECT_EQ(used, pages.at(doc.id));
      if (!strcmp(doc.id, "safe-SafeTx-multisend-approve-unlimited")) {
        EXPECT_EQ(
            screensTitled(titles, bodies, "Action 2 of 2"),
            std::vector<std::string>{squeezed(
                "Approve a CoW order by its id "
                "You cannot see the order here. Order ID "
                "0x0c22c8071c7af43fd1f72d8f076e5ca5ef1bc341cd07607f2eef6a63d594"
                "0c80"
                "245cc372c84b3645bf0ffe6538620b04a217988b692df757 "
                "Owner 0x245cc372C84B3645Bf0Ffe6538620B04a217988B (this Safe) "
                "Expires 2025-12-01 20:15:19 UTC "
                "Contract 0x9008D19f58AAbD9eD0D60971565AA8510560ab41")});
      }
    } else if (permit) {
      EXPECT_EQ(used, 6);
    } else if (batch || transfer) {
      const std::map<std::string, int> pages = {
          {"permit2-PermitBatch", 17},
          {"permit2-PermitBatch-20", 62},
          {"permit2-PermitBatch-32", 98},
          {"permit2-PermitTransferFrom", 4},
          {"permit2-PermitBatchTransferFrom", 17},
          {"uniswapx-ExclusiveDutchOrder", 39},
          {"uniswapx-V2DutchOrder", 36},
          {"uniswapx-PriorityOrder", 39},
          {"across-GaslessCrossChainOrder", 29},
          {"uniswapx-V3DutchOrder-arbitrum", 42},
          {"uniswapx-V3DutchOrder-arbitrum-curve16", 74},
          {"uniswapx-V3DutchOrder-arbitrum-fee-output", 53},
          {"uniswapx-V3DutchOrder-arbitrum-negative-curve", 42}};
      EXPECT_EQ(used, pages.at(doc.id));
    } else {
      EXPECT_GE(used, doc.leaves);
    }
    // Values over one ValueAck (Safe MultiSend data, a Snapshot body) were
    // sent in chunks.
    size_t widest = 0;
    for (const CorpusValue& v : doc.values)
      widest = std::max(widest, strlen(v.hex) / 2);
    EXPECT_EQ(g_first_chunks > 0, widest > EIP712_MAX_LEAF);
    EXPECT_FALSE(next->message_empty);
    EXPECT_STREQ(next->primary_type, permit || batch || single ? "allowance"
                                     : transfer ? "one-time spending"
                                                : doc.primary);
    EXPECT_EQ(hexOf(next->domain_separator, 32), doc.domain_separator);
    EXPECT_EQ(hexOf(next->message_hash, 32), doc.message_hash);
    eip712_stream_abort();
  }
  EXPECT_EQ(warned_docs, unlimited.size());
}

// ── One screen per string ───────────────────────────────────────────
// The body renderer drops a space where it wraps a line and the pager drops
// one at a page start, so a string leaf that keeps a space literally can draw
// the same pixels as the string without it, while the two hash differently.
namespace {

std::string g_note;

// Title plus the canvas the real layout draws, for every captured screen.
std::vector<std::string> pixels(const std::vector<std::string>& titles,
                                const std::vector<std::string>& bodies) {
  std::vector<std::string> out;
  for (size_t i = 0; i < bodies.size(); i++) {
    layout_has_icon(false);
    layout_standard_notification(titles[i].c_str(), bodies[i].c_str(),
                                 NOTIFICATION_REQUEST_NO_ANIMATION);
    const Canvas* canvas = layout_get_canvas();
    out.push_back(titles[i] + '\0' +
                  std::string((const char*)canvas->buffer,
                              (size_t)canvas->width * canvas->height));
  }
  return out;
}

// Every screen a document with one string member `note` draws.
std::vector<std::string> noteScreens(const std::string& note) {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(types["Msg"], "note",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  g_note = note;
  kkconfirm_capture_start();
  const int used = walk(
      "Msg", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        if (path[0] == 0) return Bytes{'A', 'p', 'p'};
        return Bytes(g_note.begin(), g_note.end());
      },
      40);
  const std::vector<std::string> bodies = kkconfirm_capture_finish();
  EXPECT_GT(used, 0);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  eip712_stream_abort();
  return pixels(kkconfirm_captured_titles(), bodies);
}

// The screens confirm() draws for `body` as given, and its page bodies.
std::vector<std::string> rawScreens(const std::string& body,
                                    std::vector<std::string>* pages) {
  kkconfirm_capture_start();
  EXPECT_TRUE(kkconfirm_preload(10, 0));
  EXPECT_TRUE(
      confirm(ButtonRequestType_ButtonRequest_Other, "T", "%s", body.c_str()));
  kkconfirm_drain();
  *pages = kkconfirm_capture_finish();
  return pixels(kkconfirm_captured_titles(), *pages);
}

}  // namespace

TEST(Eip712Stream, StringsDifferingByOneSpaceNeverShareAScreen) {
  const std::string tail = "payTo0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
  const std::string prefix = "note\nstring: ";
  bool wrap_covered = false, page_covered = false;
  // A row holds 37 'X': k = 37 puts the space at the first page break and
  // k = 74 at a line wrap inside the second page. Each window brackets one.
  for (size_t k : {35, 36, 37, 38, 39, 72, 73, 74, 75, 76}) {
    SCOPED_TRACE(k);
    const std::string spaced = std::string(k, 'X') + " " + tail;
    const std::string joined = std::string(k, 'X') + tail;

    // Coverage: shown verbatim, which k put the space where it is dropped?
    std::vector<std::string> pages, unused;
    if (rawScreens(prefix + spaced, &pages) ==
        rawScreens(prefix + joined, &unused)) {
      const std::string raw = prefix + spaced;
      const size_t space = prefix.size() + k;
      size_t pos = 0;
      bool at_page_edge = false;
      for (size_t i = 0; i < pages.size(); i++) {
        while (raw[pos] == ' ') at_page_edge |= pos++ == space;
        pos += pages[i].size();
        at_page_edge |= i + 1 < pages.size() && pos - 1 == space;
      }
      (at_page_edge ? page_covered : wrap_covered) = true;
    }

    EXPECT_TRUE(noteScreens(spaced) != noteScreens(joined));
  }
  // With this long tail, word-boundary paging avoids both collisions.
  EXPECT_FALSE(page_covered);
  EXPECT_FALSE(wrap_covered);

  for (size_t k : {37, 74}) {
    SCOPED_TRACE(k);
    // A second space at the page edge, or one at an internal line wrap.
    const std::string left = std::string(k, 'X') + (k == 37 ? " " : "");
    const std::string spaced = left + " X", joined = left + "X";
    std::vector<std::string> pages, unused;
    ASSERT_TRUE(rawScreens(prefix + spaced, &pages) ==
                rawScreens(prefix + joined, &unused));
    ASSERT_EQ(2u, pages.size());
    EXPECT_EQ(k == 37 ? "X" : spaced, pages.back());
    EXPECT_TRUE(noteScreens(spaced) != noteScreens(joined));
  }
}

// Every place a space can go, over words of every length: a string with the
// space and the same string without it never draw the same screen.
TEST(Eip712Stream, ReadableSpacesStillTellStringsApart) {
  EXPECT_TRUE(noteScreens("Sign in to example.com") !=
              noteScreens("Sign in toexample.com"));
  for (size_t before = 1; before <= 80; before += before < 30 ? 1 : 7) {
    for (size_t after : {1, 12, 23, 24, 25, 28, 40}) {
      for (const char* glyph : {"%", "X"}) {
        for (const char* lead : {"", "a ", "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX "}) {
          std::string left = lead, right;
          for (size_t i = 0; i < before; i++) left += glyph;
          for (size_t i = 0; i < after; i++) right += glyph;
          ASSERT_TRUE(noteScreens(left + " " + right) !=
                      noteScreens(left + right))
              << left << "|" << right;
        }
      }
    }
  }
}

// A control byte draws as an escape, and a backslash is escaped too, so the
// newline and the four literal characters "\x0a" never share a screen.
TEST(Eip712Stream, StringControlBytesAreShownEscaped) {
  const std::string newline = std::string("a\nb\tc") + '\0' + "d";
  const std::string literal = "a\\x0ab\\x09c\\x00d";
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(types["Msg"], "note",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  std::vector<std::string> bodies;
  for (const std::string* note : {&newline, &literal}) {
    g_note = *note;
    kkconfirm_capture_start();
    walk(
        "Msg", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path[0] == 0) return Bytes{'A', 'p', 'p'};
          return Bytes(g_note.begin(), g_note.end());
        },
        40);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
    eip712_stream_abort();
    const std::vector<std::string> shown = kkconfirm_capture_finish();
    ASSERT_GE(shown.size(), 2u);
    bodies.push_back(shown[1]);
  }
  EXPECT_EQ(bodies[0], "note\nstring: a\\x0ab\\x09c\\x00d");
  EXPECT_EQ(bodies[1], "note\nstring: a\\\\x0ab\\\\x09c\\\\x00d");
  EXPECT_TRUE(noteScreens(newline) != noteScreens(literal));
}

// approve(spender, amount) inside a `bytes` leaf (a Safe transaction's data)
// gets the top-level policy: 2^255 or more signs only after the UNLIMITED
// warning, and a dirty spender word is refused.
namespace {

Bytes g_approve;
bool g_data_first;
int g_operation;
const char* g_to;
std::vector<std::string> g_safe_members;

Bytes approveCall(uint8_t spender_high, uint8_t amount_fill) {
  Bytes b = {0x09, 0x5e, 0xa7, 0xb3};
  b.insert(b.end(), 12, 0);
  b[15] = spender_high;
  for (int i = 0; i < 20; i++) b.push_back((uint8_t)(0x10 + i));
  b.insert(b.end(), 32, amount_fill);
  return b;
}

enum ToPlace { TO_FIRST, TO_LAST, TO_ABSENT };

// The domain's chainId, then SafeTx {to, value, data} (or data first), and
// `operation` last (or first) when it is not negative. `to` (USDC unless
// given) moves to the end, or is left out, by `to_place`.
Bytes g_safe_chain_id;

Eip712ReqKind walkSafeTx(const Bytes& data, bool data_first, int screens,
                         std::vector<std::string>* titles,
                         std::vector<std::string>* bodies, int operation = -1,
                         bool operation_first = false, const char* to = nullptr,
                         ToPlace to_place = TO_FIRST, uint32_t chain_id = 1,
                         bool has_chain = true, bool full_schema = false) {
  std::map<std::string, Struct> types;
  if (has_chain)
    addMember(types["EIP712Domain"], "chainId",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  if (full_schema)
    addMember(types["EIP712Domain"], "verifyingContract",
              mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  g_safe_members = {"to", "value"};
  g_safe_members.insert(
      data_first ? g_safe_members.begin() : g_safe_members.end(), "data");
  if (operation >= 0)
    g_safe_members.insert(
        operation_first ? g_safe_members.begin() : g_safe_members.end(),
        "operation");
  if (to_place != TO_FIRST) {
    g_safe_members.erase(
        std::find(g_safe_members.begin(), g_safe_members.end(), "to"));
    if (to_place == TO_LAST) g_safe_members.push_back("to");
  }
  if (full_schema)
    g_safe_members.insert(g_safe_members.end(),
                          {"safeTxGas", "baseGas", "gasPrice", "gasToken",
                           "refundReceiver", "nonce"});
  g_to = to ? to : "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";  // USDC
  for (const std::string& name : g_safe_members) {
    if (name == "to" || name == "gasToken" || name == "refundReceiver")
      addMember(types["SafeTx"], name.c_str(),
                mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
    else if (name == "data")
      addMember(types["SafeTx"], name.c_str(),
                mk(EthereumTypedDataStructAck_EthereumDataType_BYTES));
    else
      addMember(types["SafeTx"], name.c_str(),
                mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT,
                        name == "operation" ? 1 : 32));
  }
  g_approve = data;
  g_data_first = data_first;
  g_operation = operation;
  g_safe_chain_id.assign(32, 0);
  for (unsigned i = 0; i < 4; i++)
    g_safe_chain_id[31 - i] = static_cast<uint8_t>(chain_id >> (8 * i));
  if (!has_chain) g_safe_chain_id.clear();
  kkconfirm_capture_start();
  walk(
      "SafeTx", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        if (path[0] == 0)
          return path[1] == 0 && !g_safe_chain_id.empty() ? g_safe_chain_id
                                                          : Bytes(20, 1);
        const std::string& name = g_safe_members[path[1]];
        if (name == "data") return g_approve;
        if (name == "to") return fromHex(g_to);
        if (name == "gasToken" || name == "refundReceiver") return Bytes(20, 0);
        if (name == "operation") return Bytes{(uint8_t)g_operation};
        return word(0);
      },
      screens);
  *bodies = kkconfirm_capture_finish();
  *titles = kkconfirm_captured_titles();
  const Eip712ReqKind kind = eip712_stream_next()->kind;
  if (kind == EIP712_REQ_CANCELLED) {
    // Handling an Ack already sets waiting to idle. A cancelled session
    // must also discard the domain before the test cleans up.
    EXPECT_EQ(EIP712_IDLE, eip712_stream_waiting());
    Eip712DomainFacts facts{};
    EXPECT_FALSE(eip712_stream_domain_facts(&facts));
  }
  eip712_stream_abort();
  return kind;
}

}  // namespace

TEST(Eip712Stream, EmbeddedUnlimitedApproveSignsAfterTheWarning) {
  std::vector<std::string> titles, bodies;
  char expected[128];

  // `to` already reviewed: the token is named.
  EXPECT_EQ(walkSafeTx(approveCall(0, 0xff), false, 20, &titles, &bodies),
            EIP712_REQ_DONE);
  std::vector<std::string> warned;
  for (size_t i = 0; i < titles.size(); i++)
    if (titles[i] == "UNLIMITED approval") warned.push_back(bodies[i]);
  ASSERT_EQ(warned.size(), 1u);
  EXPECT_NE(warned[0].find("to spend ALL the Safe's USDC"), std::string::npos);
  char checksummed[41];
  const Bytes call = approveCall(0, 0xff);
  ethereum_address_checksum(call.data() + 16, checksummed, false, 1);
  snprintf(expected, sizeof(expected),
           "Allow 0x%s to spend ALL the Safe's USDC", checksummed);
  EXPECT_EQ(warned[0], expected);

  // `data` before `to`: the token is pointed at, not guessed.
  EXPECT_EQ(walkSafeTx(approveCall(0, 0xff), true, 20, &titles, &bodies),
            EIP712_REQ_DONE);
  snprintf(expected, sizeof(expected),
           "Allow 0x%s to spend ALL the Safe's tokens of the contract in 'to'",
           checksummed);
  EXPECT_EQ(std::count(bodies.begin(), bodies.end(), std::string(expected)), 1);

  // A finite approve keeps the ordinary screen.
  EXPECT_EQ(walkSafeTx(approveCall(0, 0x01), false, 20, &titles, &bodies),
            EIP712_REQ_DONE);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"), 0);

  // The threshold is the top-level one: 2^255 is unlimited, 2^255 - 1 is not.
  Bytes threshold = approveCall(0, 0x00);
  threshold[36] = 0x80;
  EXPECT_EQ(walkSafeTx(threshold, false, 20, &titles, &bodies),
            EIP712_REQ_DONE);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"), 1);
  Bytes below = approveCall(0, 0xff);
  below[36] = 0x7f;
  EXPECT_EQ(walkSafeTx(below, false, 20, &titles, &bodies), EIP712_REQ_DONE);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"), 0);

  // Declining the warning signs nothing. Four screens are accepted (the
  // domain, `to` in two pages, `value`); the warning is the one declined.
  EXPECT_EQ(walkSafeTx(approveCall(0, 0xff), false, 4, &titles, &bodies),
            EIP712_REQ_CANCELLED);
  ASSERT_FALSE(titles.empty());
  EXPECT_EQ(titles.back(), "UNLIMITED approval");

  // increaseAllowance grants the same allowance and gets the same warning.
  Bytes increase = approveCall(0, 0xff);
  const uint8_t selector[4] = {0x39, 0x50, 0x93, 0x51};
  std::copy(selector, selector + 4, increase.begin());
  EXPECT_EQ(walkSafeTx(increase, false, 20, &titles, &bodies), EIP712_REQ_DONE);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"), 1);

  // A dirty spender word is refused before any screen of it.
  EXPECT_EQ(walkSafeTx(approveCall(0x01, 0xff), false, 20, &titles, &bodies),
            EIP712_REQ_FAIL);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"), 0);
}

namespace {

// A SafeTx {x, data, to} reached after another SafeTx's `to` was recorded in
// a slot the new frame now reuses: R{A a; B b} (A{SafeTx s}, B{p, q, SafeTx
// s}), or R{SafeTx[] a; B b} (B{p, SafeTx s}). Every x is USDC's address.
Eip712ReqKind walkReusedSafeTxSlot(bool array_variant,
                                   std::vector<std::string>* bodies,
                                   std::vector<std::string>* titles) {
  std::map<std::string, Struct> types;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  addMember(types["EIP712Domain"], "chainId", u256);
  addMember(types["SafeTx"], "x", u256);
  addMember(types["SafeTx"], "data",
            mk(EthereumTypedDataStructAck_EthereumDataType_BYTES));
  addMember(types["SafeTx"], "to",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  if (array_variant) {
    Field txs = structField("SafeTx");
    txs.array_levels_count = 1;
    addMember(types["R"], "a", txs);
  } else {
    addMember(types["R"], "a", structField("A"));
    addMember(types["A"], "s", structField("SafeTx"));
  }
  addMember(types["R"], "b", structField("B"));
  addMember(types["B"], "p", u256);
  if (!array_variant) addMember(types["B"], "q", u256);
  addMember(types["B"], "s", structField("SafeTx"));
  kkconfirm_capture_start();
  walk(
      "R", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        if (path[0] == 0) return word(1);
        if (path.size() == 2) return Bytes{0, 1};  // a's length
        if (path.size() == 3) return word(0);      // p, q
        switch (path.back()) {
          case 0: {  // x
            Bytes x(12, 0);
            Bytes usdc = fromHex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
            x.insert(x.end(), usdc.begin(), usdc.end());
            return x;
          }
          case 1:
            return approveCall(0, 0xff);
          default:
            return Bytes(20, 0x11);
        }
      },
      40);
  *bodies = kkconfirm_capture_finish();
  *titles = kkconfirm_captured_titles();
  const Eip712ReqKind kind = eip712_stream_next()->kind;
  eip712_stream_abort();
  return kind;
}

}  // namespace

// The recorded SafeTx.to belongs to the frame that read it. A later SafeTx
// whose `data` comes before its own `to` points at 'to', never at a value of
// its own (x) that happens to sit in the dead frame's slot.
TEST(Eip712Stream, EmbeddedApproveNeverNamesAnotherFramesTo) {
  for (bool array_variant : {false, true}) {
    SCOPED_TRACE(array_variant);
    std::vector<std::string> titles, bodies;
    EXPECT_EQ(walkReusedSafeTxSlot(array_variant, &bodies, &titles),
              EIP712_REQ_DONE);
    std::vector<std::string> warned;
    for (size_t i = 0; i < titles.size(); i++)
      if (titles[i] == "UNLIMITED approval") warned.push_back(bodies[i]);
    ASSERT_EQ(warned.size(), 2u);
    for (const std::string& body : warned) {
      EXPECT_EQ(body.find("USDC"), std::string::npos) << body;
      EXPECT_NE(body.find("of the contract in 'to'"), std::string::npos)
          << body;
    }
  }
}

// A streamed array's length is uint16 on the wire. Past 255 elements the
// walk still completes, every index is shown as itself, and the digest is the
// one an independent keccak computes (sponge.py, keccak of
// EIP712Domain(uint256 chainId) with chainId 1, and Msg(uint256[] v) with
// v[i] = i for i < 300).
TEST(Eip712Stream, StreamedArraysPastTwoHundredFiftyFiveElementsComplete) {
  std::map<std::string, Struct> types;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  addMember(types["EIP712Domain"], "chainId", u256);
  Field values = u256;
  values.array_levels_count = 1;
  addMember(types["Msg"], "v", values);
  kkconfirm_capture_start();
  const int used = walk(
      "Msg", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        if (path[0] == 0) return word(1);
        if (path.size() == 2) return Bytes{300 >> 8, 300 & 0xff};
        Bytes w(32, 0);
        w[30] = (uint8_t)(path[2] >> 8);
        w[31] = (uint8_t)path[2];
        return w;
      },
      302);
  const std::vector<std::string> bodies = kkconfirm_capture_finish();
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(used, 302);
  EXPECT_EQ(hexOf(eip712_stream_next()->domain_separator, 32),
            "2d9145f2f941cb14d4c738374c6ebde69c75a737e93da5905ee040bab57e46a8");
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32),
            "89f049ac78541e85b598bdf522d566bcf14f5d3441fb671742f5403aae9b5609");
  eip712_stream_abort();
  ASSERT_EQ(bodies.size(), 302u);
  EXPECT_EQ(bodies[1], "v\nuint256[]: 300 items");
  EXPECT_EQ(bodies[2 + 255], "v[255]\nuint256: 255");
  EXPECT_EQ(bodies[2 + 256], "v[256]\nuint256: 256");
  EXPECT_EQ(bodies[2 + 299], "v[299]\nuint256: 299");
}

// ── Values longer than one ValueAck ─────────────────────────────────
// A `bytes` or `string` leaf over EIP712_MAX_LEAF arrives in chunks, each
// hashed and shown as it comes, under a part counter for the whole value.
namespace {

Bytes g_long;

// Msg {bytes data | string data; uint256 n} under EIP712Domain(uint256
// chainId), or with the long value as the domain's `name` when `in_domain`.
std::map<std::string, Struct> longTypes(bool text, bool in_domain = false) {
  std::map<std::string, Struct> types;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  Field data = mk(text ? EthereumTypedDataStructAck_EthereumDataType_STRING
                       : EthereumTypedDataStructAck_EthereumDataType_BYTES);
  addMember(types["EIP712Domain"], in_domain ? "name" : "chainId",
            in_domain ? data : u256);
  addMember(types["Msg"], "data", data);
  addMember(types["Msg"], "n", u256);
  return types;
}

Bytes longMessageValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return word(1);
  return path[1] == 0 ? g_long : word(7);
}

Bytes longDomainValue(const std::vector<uint32_t>& path) {
  return path[0] == 0 ? g_long : word(7);
}

struct LongRun {
  Eip712ReqKind kind;
  std::string error;
  std::string message_hash;
  std::vector<std::string> titles, bodies;
};

LongRun signLong(const Bytes& v, bool text, int topup = 0,
                 bool in_domain = false, int screens = 400) {
  g_long = v;
  kkconfirm_capture_start();
  walk("Msg", longTypes(text, in_domain),
       in_domain ? longDomainValue : longMessageValue, topup ? 64 : screens,
       false, topup);
  LongRun r;
  r.bodies = kkconfirm_capture_finish();
  r.titles = kkconfirm_captured_titles();
  const Eip712Next* next = eip712_stream_next();
  r.kind = next->kind;
  if (next->kind == EIP712_REQ_FAIL && next->error) r.error = next->error;
  if (next->kind == EIP712_REQ_DONE)
    r.message_hash = hexOf(next->message_hash, 32);
  eip712_stream_abort();
  return r;
}

// hashStruct(Msg), straight from the specification.
std::string expectedLongHash(const Bytes& v, bool text) {
  const std::string type =
      text ? "Msg(string data,uint256 n)" : "Msg(bytes data,uint256 n)";
  Bytes enc(64);
  keccak_256(reinterpret_cast<const uint8_t*>(type.data()), type.size(),
             enc.data());
  keccak_256(v.data(), v.size(), enc.data() + 32);
  const Bytes n = word(7);
  enc.insert(enc.end(), n.begin(), n.end());
  uint8_t out[32];
  keccak_256(enc.data(), enc.size(), out);
  return hexOf(out, 32);
}

// Join the named field's parts, which must count 1..N in order with one N. A
// part longer than the display is paged by confirm(); its later pages follow
// it, up to the next part or the `n` leaf. Nothing here has a space, which
// the pager may drop at a page edge.
template <typename Capture>
std::string joinParts(const Capture& r, const std::string& type,
                      unsigned* parts, const std::string& field = "data") {
  const std::string prefix = field + " (";
  std::string joined;
  unsigned next = 1, total = 0;
  bool in_part = false;
  *parts = 0;
  EXPECT_EQ(r.bodies.size(), r.titles.size());
  for (size_t i = 1; i < r.titles.size(); ++i)
    EXPECT_TRUE(r.titles[i] == "EIP-712 Message" ||
                r.titles[i].find("EIP-712 Message ") == 0);
  for (const std::string& body : r.bodies) {
    if (body.compare(0, prefix.size(), prefix) != 0) {
      in_part = in_part && body.compare(0, 2, "n\n") != 0;
      if (in_part) joined += body;
      continue;
    }
    unsigned i = 0, n = 0;
    int used = 0;
    if (sscanf(body.c_str() + prefix.size(), "%u/%u)\n%n", &i, &n, &used) !=
            2 ||
        used == 0 || i != next++ || (total && n != total))
      return "<misnumbered: " + body.substr(0, 40) + ">";
    used += prefix.size();
    total = n;
    const std::string label = type + ": ";
    // A short last part pages at the label: the value follows on its own page.
    if (body.compare(used, std::string::npos, type + ":") == 0) {
      in_part = true;
      continue;
    }
    if (body.compare(used, label.size(), label) != 0) return "<unlabelled>";
    joined += body.substr(used + label.size());
    in_part = true;
  }
  if (next - 1 != total) return "<missing parts>";
  *parts = total;
  return joined;
}

std::string hexText(const Bytes& v) { return "0x" + hexOf(v.data(), v.size()); }

// A bytes value as shown: joined from its parts, or every body when it was
// not split into parts. A malformed split is a failure, never a fallback.
template <typename Capture>
std::string shownBytes(const Capture& r) {
  unsigned parts;
  std::string shown = joinParts(r, "bytes", &parts);
  if (parts) return shown;
  EXPECT_EQ("", shown) << "Malformed multipart bytes";
  if (!shown.empty()) return "<malformed>";
  for (const auto& body : r.bodies) shown += body;
  return shown;
}

std::string escapedText(const Bytes& v) {
  std::string out(4 * v.size() + 1, '\0');
  EXPECT_TRUE(erc7730_format_text(v.data(), v.size(), &out[0], out.size()));
  out.resize(strlen(out.c_str()));
  return out;
}

Bytes letters(size_t n) {
  Bytes v(n);
  for (size_t i = 0; i < n; i++) v[i] = (uint8_t)('a' + i % 26);
  return v;
}

}  // namespace

// 1024 bytes still go in one ValueAck; past that the host chunks. The
// digest is the specification's, every byte is shown once and in order, and
// the counter names the whole value's part count from its first screen.
TEST(Eip712Stream, ChunkedValuesSignAtEveryBoundaryLength) {
  for (bool text : {false, true}) {
    for (size_t len : {1024u, 1025u, 2048u, 3000u}) {
      SCOPED_TRACE(std::string(text ? "string " : "bytes ") +
                   std::to_string(len));
      Bytes v = letters(len);
      if (!text) v[len - 1] = 0xfe;
      const LongRun r = signLong(v, text);
      ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
      EXPECT_EQ(r.message_hash, expectedLongHash(v, text));
      const size_t chunks = (len + EIP712_MAX_LEAF - 1) / EIP712_MAX_LEAF;
      EXPECT_EQ(g_first_chunks, len > EIP712_MAX_LEAF ? 1 : 0);
      // A string is read twice: counted, then shown from offset 0.
      EXPECT_EQ(g_later_chunks, len > EIP712_MAX_LEAF
                                    ? (int)(text ? 2 * chunks - 1 : chunks - 1)
                                    : 0);
      unsigned parts = 0;
      EXPECT_EQ(joinParts(r, text ? "string" : "bytes", &parts),
                text ? escapedText(v) : hexText(v));
      EXPECT_GT(parts, 1u);
    }
  }
}

// Exactly EIP712_MAX_VALUE signs; one byte more is refused before any of it
// is shown.
TEST(Eip712Stream, ChunkedValuesSignAtTheCapAndNotPastIt) {
  for (bool text : {false, true}) {
    SCOPED_TRACE(text ? "string" : "bytes");
    Bytes v = letters(EIP712_MAX_VALUE);
    LongRun r = signLong(v, text, 64);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
    EXPECT_EQ(r.message_hash, expectedLongHash(v, text));
    unsigned parts = 0;
    EXPECT_EQ(joinParts(r, text ? "string" : "bytes", &parts),
              text ? escapedText(v) : hexText(v));
    EXPECT_GT(parts, 3000u);

    v.push_back('z');
    r = signLong(v, text, 64);
    EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
    EXPECT_EQ(r.error, "EIP-712 value too long for this device");
    EXPECT_EQ(r.bodies.size(), 1u);  // the domain's chainId only
    EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
  }
}

// UTF-8 is checked across chunk boundaries, and a string is checked whole
// before its first screen: a bad byte at 2,000 is refused unseen.
TEST(Eip712Stream, ChunkedStringsCheckUtf8AcrossChunks) {
  // U+20AC split 1/2 across the first boundary signs and shows escaped.
  Bytes euro = letters(EIP712_MAX_LEAF - 1);
  for (uint8_t b : {0xe2, 0x82, 0xac}) euro.push_back(b);
  Bytes tail = letters(500);
  euro.insert(euro.end(), tail.begin(), tail.end());
  LongRun r = signLong(euro, true);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
  EXPECT_EQ(r.message_hash, expectedLongHash(euro, true));
  unsigned parts = 0;
  const std::string shown = joinParts(r, "string", &parts);
  EXPECT_NE(shown.find("\\xe2\\x82\\xac"), std::string::npos);

  struct Bad {
    const char* what;
    Bytes v;
  };
  std::vector<Bad> bad;
  Bytes broken = letters(EIP712_MAX_LEAF - 1);  // continuation is not one
  for (uint8_t b : {0xe2, 0x82, 0x58}) broken.push_back(b);  // 'X'
  bad.push_back({"split sequence broken", broken});
  Bytes truncated = letters(1500);  // ends inside a sequence
  truncated.push_back(0xe2);
  truncated.push_back(0x82);
  bad.push_back({"value ends mid-sequence", truncated});
  Bytes deep = letters(3000);
  deep[2000] = 0xff;
  bad.push_back({"bad byte at 2000", deep});
  Bytes overlong = letters(EIP712_MAX_LEAF - 1);  // "/" as two bytes
  overlong.push_back(0xc0);
  overlong.push_back(0xaf);
  overlong.push_back('a');
  bad.push_back({"overlong across the boundary", overlong});
  for (const Bad& b : bad) {
    SCOPED_TRACE(b.what);
    r = signLong(b.v, true);
    EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
    EXPECT_EQ(r.error, "EIP-712 value does not match its declared type");
    EXPECT_EQ(r.bodies.size(), 1u);  // nothing of the string was shown
  }
}

namespace {

int g_tamper_mode;

void tamperChunk(EthereumTypedDataValueAck* ack) {
  const bool first = ack->has_value_total_length;
  const bool later = ack->has_value_offset;
  switch (g_tamper_mode) {
    case 0:  // a later chunk names the wrong offset
      if (later) ack->value_offset += 1;
      break;
    case 1:  // a later chunk does not name its offset
      if (later) ack->has_value_offset = false;
      break;
    case 2:  // a later chunk names a total again
      if (later) {
        ack->has_value_total_length = true;
        ack->value_total_length = 3000;
      }
      break;
    case 3:  // a later chunk runs past the total
      if (later) ack->value.size = EIP712_MAX_LEAF;
      break;
    case 4:  // a chunk short of a full one before the last
      if (later) ack->value.size -= 24;
      break;
    case 5:  // the first chunk is short
      if (first) ack->value.size = 1000;
      break;
    case 6:  // a total that fits one ValueAck
      if (first) ack->value_total_length = EIP712_MAX_LEAF;
      break;
    case 7:  // the first answer names an offset
      if (first) {
        ack->has_value_offset = true;
        ack->value_offset = 0;
      }
      break;
    case 8:  // the first chunk again, in place of the second
      if (later && ack->value_offset == EIP712_MAX_LEAF) {
        ack->value_offset = 0;
      }
      break;
    case 9:  // the string differs on its second reading
      if (later && ack->value_offset == 0) ack->value.bytes[5] ^= 1;
      break;
  }
}

}  // namespace

// Chunks come exactly as asked: offset echoed, full size until the last, no
// byte past the total. Anything else is refused and the session wiped.
TEST(Eip712Stream, ChunkedValuesRefuseMisframedChunks) {
  struct Case {
    int mode;
    size_t len;
    bool text;
    const char* error;
  };
  const Case cases[] = {
      {0, 3000, false, "EIP-712 value chunk out of order"},
      {1, 3000, false, "EIP-712 value chunk out of order"},
      {2, 3000, false, "EIP-712 value chunk out of order"},
      {3, 1500, false, "EIP-712 value chunk has the wrong length"},
      {4, 3000, false, "EIP-712 value chunk has the wrong length"},
      {5, 3000, false, "EIP-712 value chunk has the wrong length"},
      {6, 3000, false, "EIP-712 value chunk has the wrong length"},
      {7, 3000, false, "EIP-712 value chunk out of order"},
      {8, 3000, true, "EIP-712 value chunk out of order"},
      {9, 3000, true, "EIP-712 value changed while it was shown"},
  };
  g_tamper = tamperChunk;
  for (const Case& c : cases) {
    SCOPED_TRACE(c.mode);
    g_tamper_mode = c.mode;
    const LongRun r = signLong(letters(c.len), c.text);
    EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
    EXPECT_EQ(r.error, c.error);
    EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
  }
  g_tamper = nullptr;
}

namespace {

// Chunk the answer to whatever is asked next, though it is no long value.
void chunkEverything(EthereumTypedDataValueAck* ack) {
  if (ack->has_value_total_length || ack->has_value_offset) return;
  ack->has_value_total_length = true;
  ack->value_total_length = 3000;
}

}  // namespace

// Only a message's dynamic `bytes` or `string` may be chunked: not a fixed
// width, not an array length, not a domain member, and never past the cap.
TEST(Eip712Stream, OnlyDynamicMessageValuesAreChunked) {
  std::map<std::string, Struct> types;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  addMember(types["EIP712Domain"], "chainId", u256);
  Field list = u256;
  list.array_levels_count = 1;
  addMember(types["Msg"], "n", u256);
  addMember(types["Msg"], "list", list);
  g_tamper = chunkEverything;
  walk(
      "Msg", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        return path.size() == 2 && path[1] == 1 ? Bytes{0, 1} : word(1);
      },
      10);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  // The domain's chainId is the first answer, refused as a fixed width.
  EXPECT_STREQ(eip712_stream_next()->error, "EIP-712 value cannot be chunked");
  g_tamper = nullptr;

  // An array length, chunked.
  types["EIP712Domain"] = Struct{};
  addMember(types["EIP712Domain"], "chainId", u256);
  types["Msg"] = Struct{};
  addMember(types["Msg"], "list", list);
  g_tamper = [](EthereumTypedDataValueAck* ack) {
    if (ack->value.size == 2) chunkEverything(ack);
  };
  walk(
      "Msg", types,
      [](const std::vector<uint32_t>& path) -> Bytes {
        return path[0] == 1 && path.size() == 2 ? Bytes{0, 1} : word(1);
      },
      10);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  EXPECT_STREQ(eip712_stream_next()->error,
               "EIP-712 array length must be two bytes");
  g_tamper = nullptr;
  eip712_stream_abort();

  // A domain string over 1 KB.
  const LongRun r = signLong(letters(2000), true, 0, true);
  EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
  EXPECT_EQ(r.error, "EIP-712 domain value too long");
  EXPECT_TRUE(r.bodies.empty());
}

namespace {

bool g_abort_mid_value;

void abortAtSecondChunk(EthereumTypedDataValueAck* ack) {
  // The FSM wipes the walk on a host Cancel, Initialize or a PIN clear.
  if (g_abort_mid_value && ack->has_value_offset) {
    eip712_stream_abort();
    g_abort_mid_value = false;
  }
}

}  // namespace

// A walk ended mid-value (host abort, or the user declining a part) leaves
// nothing behind: the next chunk is refused and the next document signs with
// its own digest.
TEST(Eip712Stream, ChunkedValueAbortWipesTheSession) {
  const Bytes v = letters(3000);
  g_tamper = abortAtSecondChunk;
  g_abort_mid_value = true;
  LongRun r = signLong(v, false);
  g_tamper = nullptr;
  EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
  EXPECT_EQ(r.error, "Unexpected EIP-712 value");
  EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);

  // Declined on the second part: cancelled, nothing pending.
  g_long = v;
  kkconfirm_capture_start();
  walk("Msg", longTypes(false), longMessageValue, 2);
  kkconfirm_capture_finish();
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
  EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);

  r = signLong(v, false);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
  EXPECT_EQ(r.message_hash, expectedLongHash(v, false));
}

// An approve() at the head of a chunked `data` is read from the first chunk:
// its UNLIMITED warning comes before any screen of the bytes, and a dirty
// spender word is refused before any.
TEST(Eip712Stream, ChunkedEmbeddedApproveWarnsBeforeTheBytes) {
  Bytes call = approveCall(0, 0xff);
  call.resize(3000, 0x5a);
  for (bool data_first : {false, true}) {
    SCOPED_TRACE(data_first);
    std::vector<std::string> titles, bodies;
    EXPECT_EQ(walkSafeTx(call, data_first, 200, &titles, &bodies),
              EIP712_REQ_DONE);
    size_t warning = titles.size(), first_data = titles.size();
    for (size_t i = 0; i < titles.size(); i++) {
      if (titles[i] == "UNLIMITED approval" && warning == titles.size())
        warning = i;
      if (bodies[i].compare(0, 6, "data (") == 0 && first_data == titles.size())
        first_data = i;
    }
    EXPECT_EQ(std::count(titles.begin(), titles.end(), "UNLIMITED approval"),
              1);
    ASSERT_LT(first_data, titles.size());
    EXPECT_LT(warning, first_data);
    EXPECT_EQ(bodies[first_data].compare(0, 8, "data (1/"), 0);
    // The rest of the bytes were read and shown too.
    EXPECT_EQ(g_first_chunks, 1);
    EXPECT_EQ(g_later_chunks, 2);
  }

  Bytes dirty = approveCall(0x01, 0xff);
  dirty.resize(3000, 0x5a);
  std::vector<std::string> titles, bodies;
  EXPECT_EQ(walkSafeTx(dirty, false, 200, &titles, &bodies), EIP712_REQ_FAIL);
  for (const std::string& body : bodies)
    EXPECT_NE(body.compare(0, 4, "data"), 0) << body;
}

// ── Approves inside a MultiSend ─────────────────────────────────────
// SafeTx.data = multiSend(bytes transactions), each call packed as
// operation | to | value | dataLength | data. An approve(spender, 2^256-1)
// among them gets the top-level policy: the UNLIMITED warning, naming the
// spender and the inner `to` as the token, before the bytes that follow it.
namespace {

const char* const kDai = "6b175474e89094c44da98b954eedeac495271d0f";
const char* const kUsdc = "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

Bytes be32(uint32_t v) {
  Bytes w(32, 0);
  for (int i = 0; i < 4; i++) w[31 - i] = (uint8_t)(v >> (8 * i));
  return w;
}

void append(Bytes* out, const Bytes& more) {
  out->insert(out->end(), more.begin(), more.end());
}

// `op`, `to`, value 0, then `data` under its own length (or `len`).
Bytes packedCall(const char* to, const Bytes& data, int64_t len = -1,
                 uint8_t op = 0) {
  Bytes b = {op};
  append(&b, fromHex(to));
  append(&b, Bytes(32, 0));
  append(&b, be32(len < 0 ? (uint32_t)data.size() : (uint32_t)len));
  append(&b, data);
  return b;
}

// multiSend(packed), ABI-encoded and padded; `length` overrides the length
// word.
Bytes multiSendCall(const Bytes& packed, int64_t length = -1) {
  Bytes b = {0x8d, 0x80, 0xff, 0x0a};
  append(&b, be32(0x20));
  append(&b, be32(length < 0 ? (uint32_t)packed.size() : (uint32_t)length));
  append(&b, packed);
  b.resize(4 + 32 * ((b.size() - 4 + 31) / 32), 0);
  return b;
}

// A router call of `n` bytes that is no approve.
Bytes swapCall(size_t n) {
  Bytes b = {0x41, 0x4b, 0xf3, 0x89};  // exactInputSingle
  for (size_t i = 4; i < n; i++) b.push_back((uint8_t)(i * 7));
  return b;
}

std::string allowText(const Bytes& call, const char* token) {
  char checksummed[41];
  ethereum_address_checksum(call.data() + 16, checksummed, false, 1);
  return std::string("Allow 0x") + checksummed + " to spend ALL " + token;
}

struct MsRun {
  Eip712ReqKind kind;
  std::string error;
  std::vector<std::string> titles, bodies;
  std::vector<size_t> warned;          // indexes of the UNLIMITED screens
  std::vector<size_t> delegated;       // "Delegatecall in batch" screens
  std::vector<size_t> safe_delegated;  // the SafeTx's "Delegatecall"
  std::vector<size_t> unchecked;       // "Batch not checked" screens
  size_t first_data = SIZE_MAX, last_data = SIZE_MAX;
};

MsRun signMultiSend(const Bytes& data, int screens = 400, int operation = -1,
                    bool operation_first = false, const char* to = nullptr,
                    ToPlace to_place = TO_FIRST, uint32_t chain_id = 1,
                    bool has_chain = true) {
  MsRun r;
  r.kind = walkSafeTx(data, false, screens, &r.titles, &r.bodies, operation,
                      operation_first, to, to_place, chain_id, has_chain,
                      operation >= 0);
  // The abort that ends walkSafeTx() leaves the last request in place.
  if (r.kind == EIP712_REQ_FAIL && eip712_stream_next()->error)
    r.error = eip712_stream_next()->error;
  for (size_t i = 0; i < r.titles.size(); i++) {
    if (r.titles[i] == "UNLIMITED approval") r.warned.push_back(i);
    if (r.titles[i] == "Delegatecall in batch") r.delegated.push_back(i);
    if (r.titles[i] == "Delegatecall" ||
        r.titles[i].compare(0, strlen("Delegatecall 1/"), "Delegatecall 1/") ==
            0)
      r.safe_delegated.push_back(i);
    if (r.titles[i] == "Batch not checked") r.unchecked.push_back(i);
    if (r.bodies[i].compare(0, 5, "data\n") == 0 ||
        r.bodies[i].compare(0, 6, "data (") == 0) {
      if (r.first_data == SIZE_MAX) r.first_data = i;
      r.last_data = i;
    }
  }
  return r;
}

std::string addressText(const uint8_t* address) {
  char check[41];
  ethereum_address_checksum(address, check, false, 1);
  return std::string("0x") + check;
}

void expectUnknown(const MsRun& r, const Bytes& data, const char* to,
                   unsigned op) {
  uint8_t hash[32];
  keccak_256(data.data(), data.size(), hash);
  const auto selector =
      data.empty() ? "No selector" : "Selector 0x" + hexOf(data.data(), 4);
  EXPECT_EQ(r.first_data, SIZE_MAX);
  EXPECT_EQ(screensTitled(r.titles, r.bodies, "Action 1 of 1"),
            std::vector<std::string>{
                squeezed("NOT VERIFIED. KeepKey cannot read this action. "
                         "It can take the Safe's funds. Contract " +
                         addressText(fromHex(to).data()) + selector +
                         std::to_string(data.size()) + " bytes Operation " +
                         std::to_string(op) + " Value 0 Wei")});
  EXPECT_EQ(screensTitled(r.titles, r.bodies, "Data hash"),
            std::vector<std::string>{"Keccak2560x" + hexOf(hash, 32)});
}

}  // namespace

TEST(Eip712Stream, MultiSendUnlimitedApproveWarnsBeforeTheBytes) {
  const Bytes approve = approveCall(0, 0xff);
  Bytes packed = packedCall(kDai, approve);
  append(&packed, packedCall(kUsdc, swapCall(260)));
  const Bytes data = multiSendCall(packed);
  ASSERT_LE(data.size(), (size_t)EIP712_MAX_LEAF);
  const MsRun r = signMultiSend(data);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  ASSERT_EQ(r.warned.size(), 1u);
  // The inner `to` is the token, not SafeTx.to (USDC).
  EXPECT_EQ(r.bodies[r.warned[0]], allowText(approve, "DAI"));
  ASSERT_NE(r.first_data, SIZE_MAX);
  EXPECT_LT(r.warned[0], r.first_data);
}

TEST(Eip712Stream, MultiSendChunkedApproveWarnsBeforeTheBytes) {
  const Bytes approve = approveCall(0, 0xff);
  Bytes packed = packedCall(kDai, approve);
  append(&packed, packedCall(kUsdc, swapCall(2000)));
  const Bytes data = multiSendCall(packed);
  const MsRun r = signMultiSend(data);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  EXPECT_EQ(g_first_chunks, 1);
  EXPECT_EQ(g_later_chunks, 2);
  ASSERT_EQ(r.warned.size(), 1u);
  EXPECT_EQ(r.bodies[r.warned[0]], allowText(approve, "DAI"));
  EXPECT_LT(r.warned[0], r.first_data);
  EXPECT_EQ(r.bodies[r.first_data].compare(0, 8, "data (1/"), 0);
}

// An approve whose 68 bytes straddle the first chunk boundary is warned
// about once its last byte arrives: after the first chunk's parts, before
// the second's.
TEST(Eip712Stream, MultiSendApproveSplitAcrossChunksWarnsWhenComplete) {
  const Bytes approve = approveCall(0, 0xff);
  // 68 header bytes + 85 + filler + 85 puts the approve's data at 1000.
  const size_t filler = 1000 - 68 - 85 - 85;
  Bytes packed = packedCall(kUsdc, swapCall(filler));
  append(&packed, packedCall(kDai, approve));
  append(&packed, packedCall(kUsdc, swapCall(600)));
  const Bytes data = multiSendCall(packed);
  ASSERT_EQ(Bytes(data.begin() + 1000, data.begin() + 1068), approve);
  const MsRun r = signMultiSend(data);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  ASSERT_EQ(r.warned.size(), 1u);
  EXPECT_EQ(r.bodies[r.warned[0]], allowText(approve, "DAI"));
  // The first chunk's parts came first; the second chunk's follow.
  EXPECT_GT(r.warned[0], r.first_data);
  EXPECT_LT(r.warned[0], r.last_data);
  // Every part before the warning is from the first 1024 bytes: the hex
  // shown so far ends exactly at the boundary.
  std::string before;
  for (size_t i = r.first_data; i < r.warned[0]; i++) {
    // A part that pages at its label leaves "bytes:" alone on its page.
    const size_t colon = r.bodies[i].find("bytes:");
    std::string part = colon == std::string::npos
                           ? r.bodies[i]
                           : r.bodies[i].substr(colon + 6);
    if (colon != std::string::npos && !part.empty() && part[0] == ' ')
      part.erase(0, 1);
    before += part;
  }
  EXPECT_EQ(before, "0x" + hexOf(data.data(), EIP712_MAX_LEAF));
}

TEST(Eip712Stream, MultiSendTwoUnlimitedApprovesWarnTwice) {
  const Bytes first = approveCall(0, 0xff);
  Bytes second = approveCall(0, 0xff);
  second[16] = 0x77;  // another spender
  Bytes packed = packedCall(kDai, first);
  append(&packed, packedCall(kUsdc, second));
  append(&packed, packedCall(kUsdc, swapCall(100)));
  for (bool chunked : {false, true}) {
    SCOPED_TRACE(chunked);
    Bytes all = packed;
    if (chunked) append(&all, packedCall(kUsdc, swapCall(1500)));
    const MsRun r = signMultiSend(multiSendCall(all));
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    ASSERT_EQ(r.warned.size(), 2u);
    EXPECT_EQ(r.bodies[r.warned[0]], allowText(first, "DAI"));
    EXPECT_EQ(r.bodies[r.warned[1]], allowText(second, "USDC"));
  }
}

TEST(Eip712Stream, MultiSendUnlimitedIncreaseAllowanceWarns) {
  Bytes increase = approveCall(0, 0xff);
  const uint8_t selector[4] = {0x39, 0x50, 0x93, 0x51};
  std::copy(selector, selector + 4, increase.begin());
  const MsRun r = signMultiSend(multiSendCall(packedCall(kDai, increase)));
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  ASSERT_EQ(r.warned.size(), 1u);
  EXPECT_EQ(r.bodies[r.warned[0]], allowText(increase, "DAI"));
}

TEST(Eip712Stream, AdditionalSafeApprovalFamiliesHaveDeviceOwnedScreens) {
  Bytes increase = approveCall(0, 0xff);
  const Bytes selector = fromHex("d73dd623");
  std::copy(selector.begin(), selector.end(), increase.begin());
  EXPECT_EQ(
      signMultiSend(multiSendCall(packedCall(kDai, increase))).warned.size(),
      1u);

  Bytes operator_call = approveCall(0, 0);
  const Bytes operator_selector = fromHex("a22cb465");
  std::copy(operator_selector.begin(), operator_selector.end(),
            operator_call.begin());
  operator_call[67] = 1;
  Bytes permit = fromHex("87517c45");
  permit.resize(132, 0);
  permit[35] = 1;
  permit[67] = 2;
  permit[99] = 3;
  Bytes calls = packedCall(kDai, operator_call);
  append(&calls, packedCall(kUsdc, permit));
  const MsRun result = signMultiSend(multiSendCall(calls));
  ASSERT_EQ(result.kind, EIP712_REQ_DONE);
  EXPECT_TRUE(std::any_of(result.titles.begin(), result.titles.end(),
                          [](const std::string& t) {
                            return t.rfind("Operator approval", 0) == 0;
                          }));
  EXPECT_TRUE(std::any_of(
      result.titles.begin(), result.titles.end(),
      [](const std::string& t) { return t.rfind("approve", 0) == 0; }));
}

TEST(Eip712Stream, MultiSendFiniteApproveHasNoWarning) {
  Bytes packed = packedCall(kDai, approveCall(0, 0x01));
  append(&packed, packedCall(kUsdc, swapCall(1500)));
  Bytes almost = approveCall(0, 0xff);
  almost[36] = 0x7f;  // 2^255 - 1: below the top-level threshold
  append(&packed, packedCall(kDai, almost));
  const MsRun r = signMultiSend(multiSendCall(packed));
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  EXPECT_TRUE(r.warned.empty());
}

// The top-level threshold: 2^255, not only 2^256 - 1, is unlimited.
TEST(Eip712Stream, MultiSendApproveOfTwoToThe255Warns) {
  Bytes threshold = approveCall(0, 0x00);
  threshold[36] = 0x80;
  const Bytes data = multiSendCall(packedCall(kDai, threshold));
  const char* target = "9641d764fc13c8B624c04430C7356C1C7C8102e2";
  // Only delegatecall runs the packed calls as the Safe. A reordered
  // schema still gets the original byte scanner and approval warning.
  const MsRun legacy = signMultiSend(data, 400, 0, true, target);
  ASSERT_EQ(legacy.kind, EIP712_REQ_DONE);
  ASSERT_EQ(legacy.warned.size(), 1u);
  EXPECT_EQ(legacy.bodies[legacy.warned[0]], allowText(threshold, "DAI"));
  const MsRun call = signMultiSend(data, 400, 0, false, target);
  ASSERT_EQ(call.kind, EIP712_REQ_DONE);
  expectUnknown(call, data, target, 0);
  const MsRun batch = signMultiSend(data, 400, 1, false, target);
  ASSERT_EQ(batch.kind, EIP712_REQ_DONE);
  const auto body = screensTitled(batch.titles, batch.bodies, "Action 1 of 1");
  ASSERT_EQ(body.size(), 1u);
  EXPECT_NE(body[0].find(squeezed("UNLIMITED approval " +
                                  allowText(threshold, "the Safe's DAI"))),
            std::string::npos);
  EXPECT_NE(body[0].find(addressText(fromHex(kDai).data())), std::string::npos);
}

TEST(Eip712Stream, MultiSendDirtySpenderIsRefused) {
  for (bool chunked : {false, true}) {
    SCOPED_TRACE(chunked);
    Bytes packed = packedCall(kDai, approveCall(0x01, 0x01));
    if (chunked) {
      packed = packedCall(kUsdc, swapCall(1500));
      append(&packed, packedCall(kDai, approveCall(0x01, 0xff)));
    }
    const MsRun r = signMultiSend(multiSendCall(packed));
    EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
    EXPECT_EQ(r.error, "Malformed ERC20 approval");
    EXPECT_TRUE(r.warned.empty());
    // Whole, it is refused before any screen of the bytes.
    if (!chunked) EXPECT_EQ(r.first_data, SIZE_MAX);
  }
}

TEST(Eip712Stream, ShownBytesFailsOnAMalformedSplit) {
  LongRun r{};
  r.titles = {"EIP-712 Message"};
  r.bodies = {"data\nbytes: 0x095ea7b3"};
  EXPECT_EQ("data\nbytes: 0x095ea7b3", shownBytes(r));
  for (const char* body :
       {"data (2/2)\nbytes: 0x095ea7b3",     // misnumbered
        "data (1/1)\n0x095ea7b3",            // unlabelled
        "data (1/2)\nbytes: 0x095ea7b3"}) {  // a part missing
    SCOPED_TRACE(body);
    r.bodies = {body};
    std::string shown;
    EXPECT_NONFATAL_FAILURE(shown = shownBytes(r), "Malformed multipart");
    EXPECT_EQ(shown.find("0x095ea7b3"), std::string::npos) << shown;
  }
}

TEST(Eip712Stream, ApprovalSelectorInOrdinaryBytesSignsAsHex) {
  auto check = [](const Bytes& data) {
    const LongRun r = signLong(data, false);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
    EXPECT_EQ(r.message_hash, expectedLongHash(data, false));
    EXPECT_NE(shownBytes(r).find(hexText(data)), std::string::npos);
  };
  // approve and increaseAllowance cut short of their 68 bytes, as on develop.
  for (auto id : {"095ea7b3", "39509351"}) {
    for (size_t len : {4u, 37u, 67u}) {
      Bytes data = approveCall(1, 0xff);
      std::copy_n(fromHex(id).begin(), 4, data.begin());
      data.resize(len);
      check(data);
    }
  }
  // The other selectors, whole or not, dirty or not.
  for (auto id : {"d73dd623", "a22cb465", "87517c45"}) {
    Bytes data = fromHex(id);
    check(data);
    data.resize(data[0] == 0x87 ? 132 : 68, data[0] == 0xa2 ? 0 : 0xff);
    data.back() = 2;
    check(data);
    data.resize(1025);
    check(data);
  }
}

// Outside a SafeTx, bytes holding a whole approve or increaseAllowance keep
// develop's policy: a dirty spender word is refused before any screen of the
// bytes (pre-0.8 Solidity masks it and still grants the allowance), whole and
// chunked, whatever the amount; a clean unlimited one warns.
TEST(Eip712Stream, DirtyApprovalInOrdinaryBytesIsRefused) {
  for (auto id : {"095ea7b3", "39509351"}) {
    for (uint8_t fill : {0xff, 0x01}) {
      for (size_t len : {68u, 1025u}) {
        SCOPED_TRACE(std::string(id) + " " + std::to_string(fill) + " " +
                     std::to_string(len));
        Bytes data = approveCall(1, fill);
        std::copy_n(fromHex(id).begin(), 4, data.begin());
        data.resize(len, 0x5a);
        const LongRun r = signLong(data, false);
        EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
        EXPECT_EQ(r.error, "Malformed ERC20 approval");
        for (const std::string& body : r.bodies)
          EXPECT_NE(body.compare(0, 4, "data"), 0) << body;
      }
    }
  }
  Bytes clean = approveCall(0, 0xff);
  clean.resize(1025, 0x5a);
  const LongRun r = signLong(clean, false);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
  EXPECT_EQ(std::count(r.titles.begin(), r.titles.end(), "UNLIMITED approval"),
            1);
}

// A multiSend in ordinary bytes is read as on develop: an unlimited approve
// inside it warns once, before the bytes, whole and chunked; declining the
// warning signs nothing; a dirty spender inside it is refused.
TEST(Eip712Stream, MultiSendInOrdinaryBytesWarnsBeforeTheBytes) {
  const Bytes approve = approveCall(0, 0xff);
  for (bool chunked : {false, true}) {
    SCOPED_TRACE(chunked);
    Bytes packed = packedCall(kDai, approve);
    if (chunked) append(&packed, packedCall(kUsdc, swapCall(1500)));
    const Bytes data = multiSendCall(packed);
    ASSERT_EQ(data.size() > EIP712_MAX_LEAF, chunked);
    const LongRun r = signLong(data, false);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE) << r.error;
    EXPECT_EQ(r.message_hash, expectedLongHash(data, false));
    std::vector<size_t> warned;
    size_t first_data = SIZE_MAX;
    for (size_t i = 0; i < r.titles.size(); i++) {
      if (r.titles[i] == "UNLIMITED approval") warned.push_back(i);
      if (first_data == SIZE_MAX && r.bodies[i].compare(0, 4, "data") == 0)
        first_data = i;
    }
    ASSERT_EQ(warned.size(), 1u);
    EXPECT_EQ(r.bodies[warned[0]], allowText(approve, "DAI"));
    ASSERT_NE(first_data, SIZE_MAX);
    EXPECT_LT(warned[0], first_data);

    const LongRun declined = signLong(data, false, 0, false, (int)warned[0]);
    EXPECT_EQ(declined.kind, EIP712_REQ_CANCELLED);
    ASSERT_EQ(declined.titles.size(), warned[0] + 1);
    EXPECT_EQ(declined.titles.back(), "UNLIMITED approval");
    EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);

    Bytes dirty = packedCall(kDai, approveCall(1, 0xff));
    if (chunked) append(&dirty, packedCall(kUsdc, swapCall(1500)));
    const LongRun refused = signLong(multiSendCall(dirty), false);
    EXPECT_EQ(refused.kind, EIP712_REQ_FAIL);
    EXPECT_EQ(refused.error, "Malformed ERC20 approval");
  }
}

// Tokens built before Solidity 0.5 zero-pad a cut-short approval, so it is
// refused, not shown as plain bytes: as the SafeTx data and as a batched call.
TEST(Eip712Stream, TruncatedApprovalIsRefused) {
  for (size_t len : {4u, 37u, 67u}) {
    SCOPED_TRACE(len);
    Bytes call = approveCall(0, 0xff);
    call.resize(len);
    for (bool batched : {false, true}) {
      SCOPED_TRACE(batched);
      const MsRun r =
          signMultiSend(batched ? multiSendCall(packedCall(kDai, call)) : call);
      EXPECT_EQ(r.kind, EIP712_REQ_FAIL);
      EXPECT_EQ(r.error, "Malformed ERC20 approval");
      EXPECT_TRUE(r.warned.empty());
    }
  }
}

TEST(Eip712Stream, MultiSendDecliningTheWarningSignsNothing) {
  for (bool chunked : {false, true}) {
    SCOPED_TRACE(chunked);
    Bytes packed = packedCall(kDai, approveCall(0, 0xff));
    if (chunked) append(&packed, packedCall(kUsdc, swapCall(1500)));
    // Four screens accepted (the domain, `to` in two pages, `value`); the
    // warning is the next, declined, and the walk ends with no byte of
    // `data` shown.
    const MsRun r = signMultiSend(multiSendCall(packed), 4);
    EXPECT_EQ(r.kind, EIP712_REQ_CANCELLED);
    ASSERT_EQ(r.warned.size(), 1u);
    EXPECT_EQ(r.warned[0], r.titles.size() - 1);
    EXPECT_EQ(r.bodies[r.warned[0] - 1].compare(0, 6, "value\n"), 0);
    EXPECT_EQ(r.first_data, SIZE_MAX);
  }
}

// Only the canonical packing is read. Anything else is still shown in full
// and signs, after "Batch not checked" where the scan stops; a batch that
// ends exactly at a call's end reads clean, whatever follows `length`.
TEST(Eip712Stream, MultiSendMalformedPackingIsNotChecked) {
  const Bytes approve = approveCall(0, 0xff);
  struct Case {
    const char* what;
    Bytes data;
    bool unchecked;
  };
  std::vector<Case> cases;
  Bytes packed = packedCall(kDai, approve);
  cases.push_back({"dataLength past length",
                   multiSendCall(packedCall(kDai, approve, 5000)), true});
  cases.push_back({"dataLength over 32 bits",
                   [&] {
                     Bytes b = multiSendCall(packed);
                     b[4 + 64 + 53] = 0x01;  // the dataLength word's top byte
                     return b;
                   }(),
                   true});
  cases.push_back(
      {"length cuts the amount", multiSendCall(packed, 85 + 67), true});
  // The approve lies past `length`: MultiSend never reaches it.
  Bytes past = packedCall(kUsdc, swapCall(10));
  const size_t first = past.size();
  append(&past, packed);
  cases.push_back({"approve past length", multiSendCall(past, first), false});
  cases.push_back({"header cut short", multiSendCall(packed, 40), true});
  cases.push_back({"length longer than the value",
                   multiSendCall(packedCall(kUsdc, swapCall(10)), 900), true});
  cases.push_back({"length over 32 bits",
                   [&] {
                     Bytes b = multiSendCall(packed);
                     b[4 + 32] = 0x01;
                     return b;
                   }(),
                   true});
  cases.push_back(
      {"operation 2", multiSendCall(packedCall(kDai, approve, -1, 2)), true});
  cases.push_back({"selector and offset only",
                   [] {
                     Bytes b = {0x8d, 0x80, 0xff, 0x0a};
                     append(&b, be32(0x20));
                     return b;
                   }(),
                   true});
  cases.push_back({"selector only", Bytes{0x8d, 0x80, 0xff, 0x0a}, true});
  cases.push_back({"empty", multiSendCall(Bytes{}), false});
  cases.push_back({"chunked, cut mid-call",
                   [&] {
                     Bytes p = packedCall(kUsdc, swapCall(1500));
                     return multiSendCall(p, 1200);
                   }(),
                   true});
  cases.push_back({"chunked, value ends first",
                   [&] {
                     Bytes b = multiSendCall(packedCall(kUsdc, swapCall(1500)));
                     b.resize(1300);
                     return b;
                   }(),
                   true});
  for (const Case& c : cases) {
    SCOPED_TRACE(c.what);
    const MsRun r = signMultiSend(c.data);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    EXPECT_TRUE(r.warned.empty());
    ASSERT_EQ(r.unchecked.size(), c.unchecked ? 1u : 0u);
    ASSERT_NE(r.first_data, SIZE_MAX);
    if (c.unchecked) {
      EXPECT_EQ(r.bodies[r.unchecked[0]],
                "KeepKey could not read this batch's calls; approvals inside "
                "it may not be shown.");
      // Before the last of the bytes: before all of them unless the value
      // ran out first.
      EXPECT_LT(r.unchecked[0], r.last_data);
      if (strcmp(c.what, "chunked, value ends first") != 0)
        EXPECT_LT(r.unchecked[0], r.first_data);
    }
  }
}

// An offset word other than 0x20 moves where a decoder reads `transactions`
// from, past the scan: like any batch it cannot read, it is shown in full and
// signs after "Batch not checked", never refused.
TEST(Eip712Stream, MultiSendNonCanonicalOffsetIsNotChecked) {
  for (bool chunked : {false, true}) {
    SCOPED_TRACE(chunked);
    Bytes packed = packedCall(kDai, approveCall(0, 0xff));
    if (chunked) append(&packed, packedCall(kUsdc, swapCall(1500)));
    Bytes data = multiSendCall(packed);
    data[4 + 31] = 0x40;
    const MsRun r = signMultiSend(data);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    EXPECT_TRUE(r.warned.empty());
    ASSERT_EQ(r.unchecked.size(), 1u);
    ASSERT_NE(r.first_data, SIZE_MAX);
    EXPECT_LT(r.unchecked[0], r.first_data);
  }
}

// ── Delegatecalls and batches the scan cannot read ──────────────────
// A delegatecall runs code the device does not read with the Safe's
// authority, so it can hide any approval: an inner one is warned about
// before its data, and so is a SafeTx delegatecall unless its data is a
// batch read clean to its end. The payloads are the review's (ms_sim.py).
namespace {

const char* const kWeth = "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
const char* const kMultiSend = "a238cbeb142c10ef7ad8442c6d1f9e89e07e7761";

Bytes attackerApprove() {
  Bytes b = {0x09, 0x5e, 0xa7, 0xb3};
  b.insert(b.end(), 12, 0);
  b.insert(b.end(), 20, 0x11);
  b.insert(b.end(), 32, 0xff);
  return b;
}

// Attack A: a delegatecall to MultiSend whose data is another multiSend.
Bytes nestedMultiSend(size_t filler) {
  Bytes inner = packedCall(kWeth, attackerApprove());
  if (filler) append(&inner, packedCall(kUsdc, swapCall(filler)));
  return multiSendCall(
      packedCall(kMultiSend, multiSendCall(inner), -1, /*op=*/1));
}

// Attack B: MultiSend v1.0.0's ABI words: operation, to, value, the data's
// offset and length, then the data padded.
Bytes legacyMultiSend(const Bytes& data) {
  Bytes call = be32(0);
  Bytes to = fromHex(kWeth);
  call.insert(call.end(), 12, 0);
  append(&call, to);
  append(&call, be32(0));
  append(&call, be32(0x80));
  append(&call, be32((uint32_t)data.size()));
  append(&call, data);
  call.resize(32 * ((call.size() + 31) / 32), 0);
  return multiSendCall(call);
}

std::string delegateText(const char* who, const char* target) {
  char checksummed[41];
  ethereum_address_checksum(fromHex(target).data(), checksummed, false, 1);
  return std::string(who) + " gives 0x" + checksummed +
         " your Safe's full authority. Not checked.";
}

}  // namespace

TEST(Eip712Stream, MultiSendNestedDelegatecallWarns) {
  for (size_t filler : {0, 1500}) {
    for (int operation : {-1, 1}) {
      SCOPED_TRACE(filler);
      SCOPED_TRACE(operation);
      const Bytes data = nestedMultiSend(filler);
      EXPECT_EQ(data.size() > EIP712_MAX_LEAF, filler != 0);
      // Reordered and partial types retain the speculative byte scan.
      const MsRun r = signMultiSend(data, 400, operation, operation == 1);
      ASSERT_EQ(r.kind, EIP712_REQ_DONE);
      ASSERT_EQ(r.delegated.size(), 1u);
      EXPECT_EQ(r.bodies[r.delegated[0]], delegateText("Call #1", kMultiSend));
      EXPECT_LT(r.delegated[0], r.first_data);
      // The SafeTx's own delegatecall is warned about too: its batch holds
      // one. No `operation`, no SafeTx delegatecall.
      ASSERT_EQ(r.safe_delegated.size(), operation == 1 ? 1u : 0u);
      if (operation == 1) {
        EXPECT_EQ(r.bodies[r.safe_delegated[0]], delegateText("SafeTx", kUsdc));
        const MsRun unpinned = signMultiSend(data, 400, 1);
        ASSERT_EQ(unpinned.kind, EIP712_REQ_DONE);
        ASSERT_EQ(unpinned.safe_delegated.size(), 1u);
        expectUnknown(unpinned, data, kUsdc, 1);
        const MsRun pinned = signMultiSend(data, 400, 1, false, kMultiSend);
        ASSERT_EQ(pinned.kind, EIP712_REQ_DONE);
        EXPECT_TRUE(pinned.safe_delegated.empty());
        auto action = screensTitled(pinned.titles, pinned.bodies,
                                    filler ? "Action 1 of 2" : "Action 1 of 1");
        ASSERT_EQ(action.size(), 1u);
        EXPECT_NE(action[0].find(squeezed(
                      "UNLIMITED approval " +
                      allowText(attackerApprove(), "the Safe's WETH"))),
                  std::string::npos);
      }
    }
  }
}

TEST(Eip712Stream, MultiSendLegacyLayoutIsNotChecked) {
  for (size_t filler : {0, 1500}) {
    SCOPED_TRACE(filler);
    Bytes inner = attackerApprove();
    if (filler) append(&inner, swapCall(filler));
    const Bytes data = legacyMultiSend(inner);
    const MsRun native = signMultiSend(data, 400, 1, false, kMultiSend);
    ASSERT_EQ(native.kind, EIP712_REQ_DONE);
    ASSERT_EQ(native.safe_delegated.size(), 1u);
    expectUnknown(native, data, kMultiSend, 1);
    const MsRun r = signMultiSend(data, 400, 1, false, kMultiSend, TO_LAST);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    ASSERT_EQ(r.unchecked.size(), 1u);
    EXPECT_LT(r.unchecked[0], r.first_data);
    ASSERT_EQ(r.safe_delegated.size(), 1u);
    EXPECT_GT(r.safe_delegated[0], r.last_data);
  }
}

// Safe's MultiSend and MultiSendCallOnly, every address variant of 1.1.1,
// 1.3.0, 1.4.1 and 1.5.0 in safe-global/safe-deployments 7b1fb6d6
// (src/assets/v1.x.x/multi_send*.json).
const char* const kSafeMultiSends[] = {
    "8D29bE29923b68abfDD21e541b9374737B49cdAD",  // 1.1.1
    "A238CBeb142c10Ef7Ad8442C6D1f9E89e07e7761",  // 1.3.0 canonical
    "998739BFdAAdde7C933B942a68053933098f9EDa",  // 1.3.0 eip155
    "0dFcccB95225ffB03c6FBB2559B530C2B7C8A912",  // 1.3.0 zksync
    "40A2aCCbd92BCA938b02010E17A5b8929b49130D",  // 1.3.0 CallOnly canonical
    "A1dabEF33b3B82c7814B6D82A79e50F4AC44102B",  // 1.3.0 CallOnly eip155
    "f220D3b4DFb23C4ade8C88E526C1353AbAcbC38F",  // 1.3.0 CallOnly zksync
    "38869bf66a61cF6bDB996A6aE40D5853Fd43B526",  // 1.4.1 canonical
    "309D0B190FeCCa8e1D5D8309a16F7e3CB133E885",  // 1.4.1 zksync
    "9641d764fc13c8B624c04430C7356C1C7C8102e2",  // 1.4.1 CallOnly canonical
    "0408EF011960d02349d50286D20531229BCef773",  // 1.4.1 CallOnly zksync
    "218543288004CD07832472D464648173c77D7eB7",  // 1.5.0
    "A83c336B20401Af773B6219BA5027174338D1836",  // 1.5.0 CallOnly
};

const uint32_t kSafeMultiSendChains[] = {1, 1,   1, 324, 1, 1, 324,
                                         1, 324, 1, 324, 1, 1};

const char* const kAttacker = "1111111111111111111111111111111111111111";

TEST(Eip712Stream, SafeTxDelegatecallWarnsUnlessACleanBatch) {
  Bytes clean = packedCall(kDai, approveCall(0, 0x01));
  append(&clean, packedCall(kUsdc, swapCall(100)));
  struct Case {
    const char* what;
    Bytes data;
    int operation;
    bool warns;
  };
  // SafeTx.to is USDC, no MultiSend: every delegatecall is warned about.
  const std::vector<Case> cases = {
      {"plain call", swapCall(100), 1, true},
      {"plain call, chunked", swapCall(1500), 1, true},
      {"plain call, operation 0", swapCall(100), 0, false},
      {"empty data", Bytes{}, 1, true},
      {"clean batch", multiSendCall(clean), 1, true},
      {"clean batch, operation 0", multiSendCall(clean), 0, false},
      {"empty batch", multiSendCall(Bytes{}), 1, true},
  };
  for (const Case& c : cases) {
    for (bool operation_first : {false, true}) {
      for (ToPlace place : {TO_FIRST, TO_LAST}) {
        SCOPED_TRACE(c.what);
        SCOPED_TRACE(operation_first);
        SCOPED_TRACE(place);
        const MsRun r = signMultiSend(c.data, 400, c.operation, operation_first,
                                      nullptr, place);
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        EXPECT_TRUE(r.unchecked.empty());
        EXPECT_TRUE(r.delegated.empty());
        ASSERT_EQ(r.safe_delegated.size(), c.warns ? 1u : 0u);
        if (!c.warns) continue;
        EXPECT_EQ(r.bodies[r.safe_delegated[0]], delegateText("SafeTx", kUsdc));
        // Decided when the last of `to`, `operation` and `data` is read:
        // after the bytes, or before the last of them.
        if (!operation_first && place == TO_FIRST) {
          expectUnknown(r, c.data, kUsdc, 1);
          EXPECT_LT(r.safe_delegated[0], r.titles.size() - 1);
          continue;
        }
        if (c.data.empty()) continue;
        if (operation_first && place == TO_FIRST)
          EXPECT_LT(r.safe_delegated[0], r.last_data);
        else
          EXPECT_GT(r.safe_delegated[0], r.last_data);
      }
    }
  }

  // Only the exact SafeTx member order identifies a Safe MultiSend.
  for (size_t i = 0; i < sizeof(kSafeMultiSends) / sizeof(kSafeMultiSends[0]);
       i++) {
    const char* multisend = kSafeMultiSends[i];
    for (bool operation_first : {false, true}) {
      for (ToPlace place : {TO_FIRST, TO_LAST}) {
        SCOPED_TRACE(multisend);
        SCOPED_TRACE(operation_first);
        SCOPED_TRACE(place);
        const MsRun r =
            signMultiSend(multiSendCall(clean), 400, 1, operation_first,
                          multisend, place, kSafeMultiSendChains[i]);
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        EXPECT_TRUE(r.unchecked.empty());
        EXPECT_TRUE(r.delegated.empty());
        EXPECT_EQ(r.safe_delegated.size(),
                  operation_first || place != TO_FIRST ? 1u : 0u);
      }
    }
  }
}

TEST(Eip712Stream, SafeTxMultiSendExemptionRequiresTheDeploymentChain) {
  const Bytes clean = multiSendCall(Bytes{});
  const char* canonical = kSafeMultiSends[1];
  const char* zksync = kSafeMultiSends[3];
  for (const auto& c : std::vector<std::tuple<const char*, uint32_t, bool>>{
           {canonical, 31337, true},
           {canonical, 0, true},
           {canonical, 1, false},
           {zksync, 1, true}}) {
    for (bool operation_first : {false, true}) {
      for (ToPlace place : {TO_FIRST, TO_LAST}) {
        SCOPED_TRACE(std::get<0>(c));
        SCOPED_TRACE(std::get<1>(c));
        SCOPED_TRACE(std::get<2>(c));
        SCOPED_TRACE(operation_first);
        SCOPED_TRACE(place);
        const MsRun r =
            signMultiSend(clean, 400, 1, operation_first, std::get<0>(c), place,
                          std::get<1>(c), std::get<2>(c));
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        ASSERT_EQ(r.safe_delegated.size(), 1u);
        std::string shown;
        for (size_t i = 0; i < r.titles.size(); i++) {
          const std::string& title = r.titles[i];
          if (title == "Delegatecall" ||
              (title.compare(0, 13, "Delegatecall ") == 0 &&
               title.size() > 13 &&
               std::isdigit(static_cast<unsigned char>(title[13]))))
            shown += r.bodies[i];
        }
        std::string expected = delegateText("SafeTx", std::get<0>(c));
        auto whitespace = [](unsigned char ch) { return std::isspace(ch); };
        shown.erase(std::remove_if(shown.begin(), shown.end(), whitespace),
                    shown.end());
        expected.erase(
            std::remove_if(expected.begin(), expected.end(), whitespace),
            expected.end());
        EXPECT_EQ(shown, expected);
        const MsRun refused = signMultiSend(
            clean, static_cast<int>(r.safe_delegated[0]), 1, operation_first,
            std::get<0>(c), place, std::get<1>(c), std::get<2>(c));
        EXPECT_EQ(refused.kind, EIP712_REQ_CANCELLED);
      }
    }
  }
}

// A delegatecall to any contract runs it as the Safe: a clean (or empty)
// multiSend in `data` says nothing about what `to` does with it.
TEST(Eip712Stream, SafeTxDelegatecallToAnAttackerWithACleanBatchWarns) {
  const Bytes harmless = multiSendCall(packedCall(kUsdc, swapCall(100)));
  for (const Bytes& data : {multiSendCall(Bytes{}), harmless}) {
    for (bool operation_first : {false, true}) {
      for (ToPlace place : {TO_FIRST, TO_LAST}) {
        SCOPED_TRACE(data.size());
        SCOPED_TRACE(operation_first);
        SCOPED_TRACE(place);
        const MsRun r =
            signMultiSend(data, 400, 1, operation_first, kAttacker, place);
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        EXPECT_TRUE(r.unchecked.empty());
        EXPECT_TRUE(r.delegated.empty());
        ASSERT_EQ(r.safe_delegated.size(), 1u);
        EXPECT_EQ(r.bodies[r.safe_delegated[0]],
                  delegateText("SafeTx", kAttacker));
      }
    }
  }
  // Declining it signs nothing.
  const MsRun all = signMultiSend(harmless, 400, 1, false, kAttacker);
  ASSERT_EQ(all.safe_delegated.size(), 1u);
  const MsRun r =
      signMultiSend(harmless, (int)all.safe_delegated[0], 1, false, kAttacker);
  EXPECT_EQ(r.kind, EIP712_REQ_CANCELLED);
  EXPECT_EQ(r.titles.size(), all.safe_delegated[0] + 1);
}

// No `to` in the SafeTx: nothing names the code, so the delegatecall is
// warned about when the SafeTx ends.
TEST(Eip712Stream, SafeTxDelegatecallWithoutToWarns) {
  Bytes clean = packedCall(kUsdc, swapCall(100));
  for (bool operation_first : {false, true}) {
    SCOPED_TRACE(operation_first);
    const MsRun r = signMultiSend(multiSendCall(clean), 400, 1, operation_first,
                                  nullptr, TO_ABSENT);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    ASSERT_EQ(r.safe_delegated.size(), 1u);
    EXPECT_EQ(r.bodies[r.safe_delegated[0]],
              "SafeTx gives the contract in 'to' your Safe's full authority. "
              "Not checked.");
    EXPECT_GT(r.safe_delegated[0], r.last_data);
    const MsRun none = signMultiSend(multiSendCall(clean), 400, 0,
                                     operation_first, nullptr, TO_ABSENT);
    EXPECT_TRUE(none.safe_delegated.empty());
  }
}

TEST(Eip712Stream, DecliningADelegatecallWarningSignsNothing) {
  for (const char* title :
       {"Delegatecall", "Delegatecall in batch", "Batch not checked"}) {
    SCOPED_TRACE(title);
    const Bytes data = strcmp(title, "Delegatecall") == 0 ? swapCall(100)
                       : strcmp(title, "Batch not checked") == 0
                           ? legacyMultiSend(attackerApprove())
                           : nestedMultiSend(0);
    const bool raw = strcmp(title, "Delegatecall") != 0;
    const MsRun all = signMultiSend(data, 400, 1, raw);
    ASSERT_EQ(all.kind, EIP712_REQ_DONE);
    const auto at = std::find(all.titles.begin(), all.titles.end(), title);
    ASSERT_NE(at, all.titles.end());
    const int before = (int)(at - all.titles.begin());
    const MsRun r = signMultiSend(data, before, 1, raw);
    EXPECT_EQ(r.kind, EIP712_REQ_CANCELLED);
    EXPECT_EQ(r.titles.size(), (size_t)before + 1);
    EXPECT_EQ(r.titles.back(), title);
  }
}

// ── Safe's own delegatecall targets, chain by chain ─────────────────
// safe-global/safe-deployments 685f22be940739259cfc4148db3df7048f39a4e8,
// src/assets/v1.x.x/<name>.json: each address variant and the chains, among
// the EVM chains KeepKey supports (and zkSync Era), whose networkAddresses
// list it. Elsewhere the address is not Safe's, and a delegatecall to it
// keeps the full-authority warning.
namespace {

const std::vector<uint32_t> kSafeChains = {1,   10,   56,   100,   137,  143,
                                           324, 4663, 8453, 42161, 43114};
const std::vector<uint32_t> kEveryChain = kSafeChains;
const std::vector<uint32_t> kZkSync = {324};

struct SafeDeployment {
  const char* address;
  const char* what;
  std::vector<uint32_t> chains;
};

const std::vector<SafeDeployment> kSafeMultiSendDeployments = {
    {"8D29bE29923b68abfDD21e541b9374737B49cdAD", "1.1.1 MultiSend", {1, 100}},
    {"A238CBeb142c10Ef7Ad8442C6D1f9E89e07e7761", "1.3.0 MultiSend",
     kEveryChain},
    {"998739BFdAAdde7C933B942a68053933098f9EDa", "1.3.0 MultiSend eip155",
     kEveryChain},
    {"0dFcccB95225ffB03c6FBB2559B530C2B7C8A912", "1.3.0 MultiSend zksync",
     kZkSync},
    {"40A2aCCbd92BCA938b02010E17A5b8929b49130D", "1.3.0 MultiSendCallOnly",
     kEveryChain},
    {"A1dabEF33b3B82c7814B6D82A79e50F4AC44102B",
     "1.3.0 MultiSendCallOnly eip155", kEveryChain},
    {"f220D3b4DFb23C4ade8C88E526C1353AbAcbC38F",
     "1.3.0 MultiSendCallOnly zksync", kZkSync},
    {"38869bf66a61cF6bDB996A6aE40D5853Fd43B526", "1.4.1 MultiSend",
     kEveryChain},
    {"309D0B190FeCCa8e1D5D8309a16F7e3CB133E885", "1.4.1 MultiSend zksync",
     kZkSync},
    {"9641d764fc13c8B624c04430C7356C1C7C8102e2", "1.4.1 MultiSendCallOnly",
     kEveryChain},
    {"0408EF011960d02349d50286D20531229BCef773",
     "1.4.1 MultiSendCallOnly zksync", kZkSync},
    {"218543288004CD07832472D464648173c77D7eB7", "1.5.0 MultiSend",
     kEveryChain},
    {"A83c336B20401Af773B6219BA5027174338D1836", "1.5.0 MultiSendCallOnly",
     kEveryChain},
};

const std::vector<SafeDeployment> kSignMessageLibs = {
    {"A65387F16B013cf2Af4605Ad8aA5ec25a2cbA3a2", "1.3.0", kEveryChain},
    {"98FFBBF51bb33A056B08ddf711f289936AafF717", "1.3.0 eip155", kEveryChain},
    {"357147caf9C0cCa67DfA0CF5369318d8193c8407", "1.3.0 zksync", kZkSync},
    {"d53cd0aB83D845Ac265BE939c57F53AD838012c9", "1.4.1", kEveryChain},
    {"Aca1ec0a1A575CDCCF1DC3d5d296202Eb6061888", "1.4.1 zksync", kZkSync},
    {"4FfeF8222648872B3dE295Ba1e49110E61f5b5aa", "1.5.0", kEveryChain},
};

const std::vector<SafeDeployment> kSafeMigrations = {
    {"526643F69b81B008F46d95CD5ced5eC0edFFDaC6", "1.4.1", kEveryChain},
    {"817756C6c555A94BCEE39eB5a102AbC1678b09A7", "1.4.1 zksync", kZkSync},
    {"6439e7ABD8Bb915A5263094784C5CF561c4172AC", "1.5.0", kEveryChain},
};

const std::vector<SafeDeployment> kSafeToL2Setups = {
    {"BD89A1CE4DDe368FFAB0eC35506eEcE0b1fFdc54", "1.4.1", kEveryChain},
    {"199A9df0224031c20Cc27083A4164c9c8F1Bcb39", "1.4.1 zksync", kZkSync},
    {"900C7589200010D6C6eCaaE5B06EBe653bc2D82a", "1.5.0", kEveryChain},
};

const std::vector<SafeDeployment> kSafeToL2Migrations = {
    {"fF83F6335d8930cBad1c0D439A841f01888D9f69", "1.4.1", kEveryChain},
    {"a26620d1f8f1a2433F0D25027F141aaCAFB3E590", "1.4.1 zksync", kZkSync},
};

const std::vector<SafeDeployment> kSafeL2Singletons = {
    {"3E5c63644E683549055b9Be8653de26E0B4CD36E", "1.3.0", kEveryChain},
    {"fb1bffC9d739B8D520DaF37dF666da4C687191EA", "1.3.0 eip155", kEveryChain},
    {"1727c2c531cf966f902E5927b98490fDFb3b2b70", "1.3.0 zksync", kZkSync},
    {"29fcB43b46531BcA003ddC8FCB67FFE91900C762", "1.4.1", kEveryChain},
    {"610fcA2e0279Fa1F8C00c8c2F71dF522AD469380", "1.4.1 zksync", kZkSync},
    {"Edd160fEBBD92E350D4D398fb636302fccd67C7e", "1.5.0", kEveryChain},
};

const std::vector<SafeDeployment> kSafeFallbackHandlers = {
    {"f48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4", "1.3.0", kEveryChain},
    {"017062a1dE2FE6b99BE3d9d37841FeD19F573804", "1.3.0 eip155", kEveryChain},
    {"2f870a80647BbC554F3a0EBD093f11B4d2a7492A", "1.3.0 zksync", kZkSync},
    {"fd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99", "1.4.1", kEveryChain},
    {"9301E98DD367135f21bdF66f342A249c9D5F9069", "1.4.1 zksync", kZkSync},
    {"3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4", "1.5.0", kEveryChain},
};

// The 1.4.1 Safe singleton (not SafeL2): Safe's, but not an L2 singleton.
const char* const kSafe141 = "41675C099F32341bf84BFc5382aF534df5C7461a";

bool deployedOn(const SafeDeployment& d, uint32_t chain) {
  return std::find(d.chains.begin(), d.chains.end(), chain) != d.chains.end();
}

// selector, then each 20-byte address as a word.
Bytes abiCall(const char* selector, std::vector<const char*> addresses) {
  Bytes b = fromHex(selector);
  for (const char* a : addresses) {
    append(&b, Bytes(12, 0));
    append(&b, fromHex(a));
  }
  return b;
}

// signMessage(bytes) of a 32-byte message, as Safe{Wallet} sends it.
Bytes signMessageCall() {
  Bytes b = fromHex("85a5affe");
  append(&b, be32(0x20));
  append(&b, be32(32));
  for (int i = 0; i < 32; i++) b.push_back((uint8_t)(0xa0 + i));
  return b;
}

const char* const kMigrationText =
    "moves your Safe to Safe's standard contracts, with Safe's "
    "SafeMigration.";
std::string migrationText(const char* description, const char* to,
                          const Bytes& data) {
  std::string text = std::string("SafeTx ") + description + " Library " +
                     addressText(fromHex(to).data()) + " Selector 0x" +
                     hexOf(data.data(), 4);
  if (data.size() >= 36) text += " Singleton " + addressText(data.data() + 16);
  if (data.size() == 68) text += " Handler " + addressText(data.data() + 48);
  return squeezed(text);
}

const char* const kToL2SetupText =
    "calls SafeToL2Setup: switches to SafeL2 only off Ethereum.";
const char* const kToL2MigrationText =
    "moves your Safe to Safe's SafeL2, with Safe's SafeToL2Migration.";

}  // namespace

TEST(Eip712Stream, ScreensTitledJoinsOnlyTheOrderedPagesOfOneScreen) {
  const std::vector<std::string> bodies = {"a b", "c", "d", "e"};
  EXPECT_EQ(
      (std::vector<std::string>{"abc", "d"}),
      screensTitled({"Send 1/2", "Send 2/2", "Send", "Other"}, bodies, "Send"));
  const std::vector<std::vector<std::string>> broken = {
      {"Send 1/2", "Different 3/3", "Other", "Other"},  // another title
      {"Send 1/2", "Send 2/3", "Other", "Other"},       // another total
      {"Send 1/3", "Send 3/3", "Other", "Other"},       // a page skipped
      {"Send 2/2", "Other", "Other", "Other"},          // no first page
      {"Send 1/2", "Send 2/2", "Send 2/2", "Other"},    // a page repeated
      {"Other", "Other", "Other", "Send 1/2"},          // never finished
  };
  for (const auto& titles : broken) {
    SCOPED_TRACE(titles[0] + ", " + titles[1] + ", " + titles[2]);
    EXPECT_NONFATAL_FAILURE(screensTitled(titles, bodies, "Send"), "");
  }
  EXPECT_NONFATAL_FAILURE(screensTitled({"Send"}, bodies, "Send"),
                          "Titles and bodies");
}

// A clean batch to every pinned MultiSend reads calm on each chain its
// deployment is listed for, and warns on every other chain.
TEST(Eip712Stream, SafeTxMultiSendExemptOnEveryChainItIsDeployedOn) {
  Bytes clean = packedCall(kDai, approveCall(0, 0x01));
  append(&clean, packedCall(kUsdc, swapCall(100)));
  const Bytes data = multiSendCall(clean);
  size_t exempt = 0, warned = 0;
  for (const SafeDeployment& d : kSafeMultiSendDeployments) {
    for (uint32_t chain : kSafeChains) {
      SCOPED_TRACE(d.what);
      SCOPED_TRACE(chain);
      const MsRun r =
          signMultiSend(data, 400, 1, false, d.address, TO_FIRST, chain);
      ASSERT_EQ(r.kind, EIP712_REQ_DONE);
      EXPECT_TRUE(r.unchecked.empty());
      EXPECT_TRUE(
          screensTitled(r.titles, r.bodies, "Delegatecall in batch").empty());
      if (deployedOn(d, chain)) {
        exempt++;
        EXPECT_TRUE(r.safe_delegated.empty());
      } else {
        warned++;
        ASSERT_EQ(r.safe_delegated.size(), 1u);
        EXPECT_EQ(screensTitled(r.titles, r.bodies, "Delegatecall"),
                  std::vector<std::string>{
                      squeezed(delegateText("SafeTx", d.address))});
      }
    }
  }
  // 8 deployments on all 11 chains, 4 zkSync-only, 1.1.1 on Ethereum and
  // Gnosis.
  EXPECT_EQ(exempt, 8u * 11 + 4 + 2);
  EXPECT_EQ(warned, kSafeMultiSendDeployments.size() * 11 - exempt);
}

// On Base, the owner's main chain: an address that is not one of Safe's
// MultiSends warns whatever the batch, and declining that warning signs
// nothing.
TEST(Eip712Stream, SafeTxDelegatecallToANonPinnedAddressOnBaseWarns) {
  const Bytes harmless = multiSendCall(packedCall(kUsdc, swapCall(100)));
  // An attacker's contract, and a zkSync-only MultiSend address, not Safe's
  // on Base.
  for (const char* to :
       {kAttacker, "0dFcccB95225ffB03c6FBB2559B530C2B7C8A912"}) {
    for (const Bytes& data : {multiSendCall(Bytes{}), harmless}) {
      for (bool operation_first : {false, true}) {
        for (ToPlace place : {TO_FIRST, TO_LAST}) {
          SCOPED_TRACE(to);
          SCOPED_TRACE(data.size());
          SCOPED_TRACE(operation_first);
          SCOPED_TRACE(place);
          const MsRun r =
              signMultiSend(data, 400, 1, operation_first, to, place, 8453);
          ASSERT_EQ(r.kind, EIP712_REQ_DONE);
          ASSERT_EQ(r.safe_delegated.size(), 1u);
          EXPECT_EQ(
              screensTitled(r.titles, r.bodies, "Delegatecall"),
              std::vector<std::string>{squeezed(delegateText("SafeTx", to))});
          const MsRun declined =
              signMultiSend(data, (int)r.safe_delegated[0], 1, operation_first,
                            to, place, 8453);
          EXPECT_EQ(declined.kind, EIP712_REQ_CANCELLED);
          EXPECT_EQ(declined.titles.size(), r.safe_delegated[0] + 1);
        }
      }
    }
  }
}

// A pinned SafeMigration delegatecall gets a description when the SafeTx
// presents to, data and operation in that order. Other orders and unlisted
// deployments get the full-authority warning.
TEST(Eip712Stream, SafeTxSafeLibrariesSayWhatTheyDo) {
  struct Lib {
    const std::vector<SafeDeployment>* deployments;
    Bytes data;
    const char* title;
    const char* text;
  };
  const std::vector<Lib> libs = {
      {&kSafeMigrations, fromHex("07f464a4"), "Safe migration", kMigrationText},
      {&kSafeMigrations, fromHex("68cb3d94"), "Safe migration", kMigrationText},
  };
  for (const Lib& lib : libs) {
    for (const SafeDeployment& d : *lib.deployments) {
      for (uint32_t chain : kSafeChains) {
        // Member order is covered on Base; one order elsewhere.
        for (bool operation_first : {false, true}) {
          for (ToPlace place : {TO_FIRST, TO_LAST}) {
            if (chain != 8453 && (operation_first || place != TO_FIRST))
              continue;
            SCOPED_TRACE(d.address);
            SCOPED_TRACE(chain);
            SCOPED_TRACE(operation_first);
            SCOPED_TRACE(place);
            const MsRun r = signMultiSend(lib.data, 400, 1, operation_first,
                                          d.address, place, chain);
            ASSERT_EQ(r.kind, EIP712_REQ_DONE);
            const std::vector<std::string> said =
                screensTitled(r.titles, r.bodies, "Action 1 of 1");
            if (deployedOn(d, chain) && !operation_first && place == TO_FIRST) {
              EXPECT_TRUE(r.safe_delegated.empty());
              ASSERT_EQ(said.size(), 1u);
              EXPECT_EQ(said[0], migrationText(lib.text, d.address, lib.data));
            } else {
              if (!operation_first && place == TO_FIRST)
                expectUnknown(r, lib.data, d.address, 1);
              else
                EXPECT_TRUE(said.empty());
              EXPECT_TRUE(screensTitled(r.titles, r.bodies, lib.title).empty());
              ASSERT_EQ(r.safe_delegated.size(), 1u);
            }
          }
        }
      }
      // A plain call (operation 0) runs nothing as the Safe: no screen.
      const MsRun call = signMultiSend(lib.data, 400, 0, false, d.address,
                                       TO_FIRST, d.chains[0]);
      ASSERT_EQ(call.kind, EIP712_REQ_DONE);
      EXPECT_TRUE(screensTitled(call.titles, call.bodies, lib.title).empty());
      EXPECT_TRUE(call.safe_delegated.empty());
      expectUnknown(call, lib.data, d.address, 0);
    }
  }
}

// SafeToL2Setup and SafeToL2Migration set the Safe's singleton (and
// fallback handler) from their data: only that exact call, naming Safe's
// own SafeL2 (and handler) on this chain, reads calm.
TEST(Eip712Stream, SafeTxL2MigrationNeedsSafesOwnArguments) {
  const char* base_l2 = kSafeL2Singletons[3].address;  // 1.4.1 SafeL2
  const char* base_handler = kSafeFallbackHandlers[3].address;
  Bytes dirty = abiCall("ef2624ae", {base_l2});
  dirty[4] = 0x01;
  Bytes longer = abiCall("ef2624ae", {base_l2});
  longer.push_back(0);
  struct Case {
    const char* what;
    const std::vector<SafeDeployment>* lib;
    Bytes data;
    const char* text;  // nullptr: warned about
  };
  const std::vector<Case> cases = {
      {"SafeMigration getter", &kSafeMigrations, fromHex("caa12add"), nullptr},
      {"SafeMigration with trailing bytes", &kSafeMigrations,
       fromHex("07f464a400"), nullptr},
      {"migrateSingleton()", &kSafeMigrations, fromHex("f6682ab0"),
       kMigrationText},
      {"migrateWithFallbackHandler()", &kSafeMigrations, fromHex("ed007fc6"),
       kMigrationText},
      {"setupToL2(SafeL2)", &kSafeToL2Setups, abiCall("fe51f643", {base_l2}),
       kToL2SetupText},
      {"migrateToL2(SafeL2)", &kSafeToL2Migrations,
       abiCall("ef2624ae", {base_l2}), kToL2MigrationText},
      {"migrateFromV111(SafeL2, handler)", &kSafeToL2Migrations,
       abiCall("d9a20812", {base_l2, base_handler}), kToL2MigrationText},
      {"setupToL2(attacker)", &kSafeToL2Setups,
       abiCall("fe51f643", {kAttacker}), nullptr},
      {"migrateToL2(attacker)", &kSafeToL2Migrations,
       abiCall("ef2624ae", {kAttacker}), nullptr},
      {"migrateToL2(Safe, not SafeL2)", &kSafeToL2Migrations,
       abiCall("ef2624ae", {kSafe141}), nullptr},
      {"migrateToL2(a handler)", &kSafeToL2Migrations,
       abiCall("ef2624ae", {base_handler}), nullptr},
      {"migrateToL2(zkSync SafeL2)", &kSafeToL2Migrations,
       abiCall("ef2624ae", {kSafeL2Singletons[4].address}), nullptr},
      {"migrateFromV111(SafeL2, attacker)", &kSafeToL2Migrations,
       abiCall("d9a20812", {base_l2, kAttacker}), nullptr},
      {"migrateFromV111(attacker, handler)", &kSafeToL2Migrations,
       abiCall("d9a20812", {kAttacker, base_handler}), nullptr},
      {"migrateToL2, dirty word", &kSafeToL2Migrations, dirty, nullptr},
      {"migrateToL2, one byte more", &kSafeToL2Migrations, longer, nullptr},
      {"setupToL2 sent to SafeToL2Migration", &kSafeToL2Migrations,
       abiCall("fe51f643", {base_l2}), nullptr},
      {"migrateToL2 sent to SafeToL2Setup", &kSafeToL2Setups,
       abiCall("ef2624ae", {base_l2}), nullptr},
      {"no data", &kSafeToL2Migrations, Bytes{}, nullptr},
  };
  for (const Case& c : cases) {
    for (bool operation_first : {false, true}) {
      for (ToPlace place : {TO_FIRST, TO_LAST}) {
        SCOPED_TRACE(c.what);
        SCOPED_TRACE(operation_first);
        SCOPED_TRACE(place);
        const char* to = (*c.lib)[0].address;  // canonical, Base listed
        const MsRun r =
            signMultiSend(c.data, 400, 1, operation_first, to, place, 8453);
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        const std::vector<std::string> said =
            screensTitled(r.titles, r.bodies, "Action 1 of 1");
        if (c.text && !operation_first && place == TO_FIRST) {
          EXPECT_TRUE(r.safe_delegated.empty());
          ASSERT_EQ(said.size(), 1u);
          EXPECT_EQ(said[0], migrationText(c.text, to, c.data));
        } else {
          if (!operation_first && place == TO_FIRST)
            expectUnknown(r, c.data, to, 1);
          else
            EXPECT_TRUE(said.empty());
          EXPECT_TRUE(
              screensTitled(r.titles, r.bodies, "Safe migration").empty());
          ASSERT_EQ(r.safe_delegated.size(), 1u);
          EXPECT_EQ(
              screensTitled(r.titles, r.bodies, "Delegatecall"),
              std::vector<std::string>{squeezed(delegateText("SafeTx", to))});
        }
      }
    }
  }
  const auto eth = signMultiSend(abiCall("fe51f643", {base_l2}), 400, 1, false,
                                 kSafeToL2Setups[0].address, TO_FIRST, 1);
  ASSERT_EQ(eth.kind, EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(eth.titles, eth.bodies, "Action 1 of 1"),
            std::vector<std::string>{
                migrationText(kToL2SetupText, kSafeToL2Setups[0].address,
                              abiCall("fe51f643", {base_l2}))});
  // Each SafeL2 and handler counts only on the chains it is listed for.
  for (const SafeDeployment& l2 : kSafeL2Singletons) {
    for (const SafeDeployment& handler : kSafeFallbackHandlers) {
      for (uint32_t chain : {8453u, 324u}) {
        SCOPED_TRACE(l2.address);
        SCOPED_TRACE(handler.address);
        SCOPED_TRACE(chain);
        const SafeDeployment& lib =
            chain == 324 ? kSafeToL2Migrations[1] : kSafeToL2Migrations[0];
        const MsRun r =
            signMultiSend(abiCall("d9a20812", {l2.address, handler.address}),
                          400, 1, false, lib.address, TO_FIRST, chain);
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        const bool calm = deployedOn(l2, chain) && deployedOn(handler, chain);
        const Bytes data = abiCall("d9a20812", {l2.address, handler.address});
        if (calm)
          EXPECT_EQ(screensTitled(r.titles, r.bodies, "Action 1 of 1"),
                    std::vector<std::string>{
                        migrationText(kToL2MigrationText, lib.address, data)});
        else
          expectUnknown(r, data, lib.address, 1);
        EXPECT_EQ(r.safe_delegated.size(), calm ? 0u : 1u);
      }
    }
  }
}

// Test the native review, separately from the raw SafeTx approval policy.
TEST(Eip712Stream, NativeSafeTokensAndAuthority) {
  const char* base = "833589fcd6edb6e08f4c7c32d4f71b54bda02913";
  const auto review = [&](const Bytes& data, const char* to, uint32_t chain) {
    const MsRun r = signMultiSend(data, 40, 0, false, to, TO_FIRST, chain);
    EXPECT_EQ(r.kind, EIP712_REQ_DONE);
    EXPECT_EQ(screensTitled(r.titles, r.bodies, "Safe transaction").size(), 1u);
    auto actions = screensTitled(r.titles, r.bodies, "Action 1 of 1");
    EXPECT_EQ(actions.size(), 1u);
    return actions.empty() ? std::string() : actions[0];
  };
  auto data = abiCall("a9059cbb", {kDai});
  append(&data, be32(500000000));
  EXPECT_EQ(review(data, base, 8453),
            squeezed("Transfer 500000000 base units To " +
                     addressText(fromHex(kDai).data()) + " unknown token " +
                     addressText(fromHex(base).data())));
  EXPECT_EQ(
      review(data, kUsdc, 1),
      squeezed("Transfer 500 USDC To " + addressText(fromHex(kDai).data()) +
               " Token " + addressText(fromHex(kUsdc).data())));
  for (const auto& row : std::vector<std::pair<const char*, const char*>>{
           {"095ea7b3", "Approve"},
           {"39509351", "Raise allowance by"},
           {"d73dd623", "Raise allowance by"},
           {"66188463", "Lower allowance by"},
           {"a457c2d7", "Lower allowance by"}}) {
    auto allowance = abiCall(row.first, {kDai});
    append(&allowance, be32(500000000));
    const auto body = review(allowance, base, 8453);
    EXPECT_EQ(body.find(squeezed(row.second)), 0u);
    EXPECT_NE(body.find("500000000baseunits"), std::string::npos);
    EXPECT_EQ(body.find("amountorNFTID") != std::string::npos,
              !strcmp(row.first, "095ea7b3"));
  }
  for (const auto& row : std::vector<std::pair<const char*, const char*>>{
           {"e19a9dd9", "Remove guard"},
           {"e068df37", "Remove module guard"},
           {"f08a0323", "Remove fallback handler"}}) {
    Bytes remove = fromHex(row.first);
    remove.resize(36);
    /* The Safe this request is for. */
    EXPECT_EQ(review(remove, "0101010101010101010101010101010101010101", 1)
                  .find(squeezed(row.second)),
              0u);
  }
  for (int active : {0, 1}) {
    auto op = abiCall("a22cb465", {kDai});
    append(&op, be32(active));
    EXPECT_EQ(review(op, base, 8453)
                  .find(squeezed(active ? "Allow operator for ALL NFTs"
                                        : "Remove operator")),
              0u);
  }
  for (bool nft : {false, true}) {
    auto transfer = abiCall(nft ? "42842e0e" : "23b872dd", {kDai, kUsdc});
    append(&transfer, be32(7));
    EXPECT_EQ(review(transfer, base, 8453)
                  .find(squeezed(nft ? "Send NFT" : "Transfer from")),
              0u);
  }
  auto permit = abiCall("87517c45", {base, kDai});
  append(&permit, be32(9));
  append(&permit, be32(1700000000));
  EXPECT_NE(review(permit, kDai, 8453).find("2023-11-1422:13UTC"),
            std::string::npos);
  auto unwrap = fromHex("2e1a7d4d");
  append(&unwrap, be32(1));
  EXPECT_EQ(review(unwrap, kWeth, 1).find("Unwrap"), 0u);
  EXPECT_EQ(review(fromHex("d0e30db0"), kWeth, 1).find("Wrap"), 0u);
}

TEST(Eip712Stream, NativeSafeReportsBoundsBeforeUnknown) {
  Bytes many;
  for (int i = 0; i < 256; ++i) append(&many, packedCall(kDai, {}));
  const char* multi = "38869bf66a61cf6bdb996a6ae40d5853fd43b526";
  Bytes deep;
  for (int i = 0; i < 7; ++i)
    deep = multiSendCall(packedCall(multi, deep, -1, 1));
  for (bool depth : {false, true}) {
    const MsRun r =
        signMultiSend(depth ? deep : multiSendCall(many), 40, 1, false, multi);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    EXPECT_EQ(
        screensTitled(r.titles, r.bodies, "Cannot list"),
        std::vector<std::string>{squeezed(depth ? "Nested too deeply to list"
                                                : "Too many actions to list")});
    EXPECT_EQ(screensTitled(r.titles, r.bodies, "Action 1 of 1").size(), 1u);
    EXPECT_EQ(screensTitled(r.titles, r.bodies, "Data hash").size(), 1u);
    EXPECT_LT(std::find(r.titles.begin(), r.titles.end(), "Cannot list"),
              std::find(r.titles.begin(), r.titles.end(), "Data hash"));
  }
}

// Permit2 stores expiration 0 as block.timestamp when the call runs, which
// for a queued SafeTx may be long after it is signed.
TEST(Eip712Stream, SafePermit2ZeroExpirationIsExecutionRelative) {
  const char* target = "000000000022d473030f116ddee9f6b43ac78ba3";
  Bytes permit = fromHex("87517c45");
  permit.resize(132, 0);
  permit[35] = 1;
  permit[67] = 2;
  permit[99] = 3;
  Bytes dated = permit;
  dated[128] = 0x65;  // 0x65000000: 2023
  char date[40];
  eip712_format_utc(0x65000000, date, sizeof(date));
  Bytes far = permit;
  std::fill(far.end() - 6, far.end(), 0xff);
  for (bool batched : {false, true}) {
    for (const auto& call : {permit, dated, far}) {
      SCOPED_TRACE(batched);
      SCOPED_TRACE(hexOf(call.data(), call.size()));
      std::vector<std::string> titles, bodies;
      if (batched) {
        const MsRun r = signMultiSend(multiSendCall(packedCall(target, call)));
        ASSERT_EQ(r.kind, EIP712_REQ_DONE);
        titles = r.titles;
        bodies = r.bodies;
      } else {
        ASSERT_EQ(
            walkSafeTx(call, false, 400, &titles, &bodies, -1, false, target),
            EIP712_REQ_DONE);
      }
      const std::vector<std::string> said =
          screensTitled(titles, bodies, "Permit2 approval");
      ASSERT_EQ(said.size(), 1u);
      const std::string until = squeezed(
          std::string("3 base units ") +
          (call == far
               ? "with no end date"
               : std::string("until ") +
                     (call == permit ? "the end of the block that executes it"
                                     : date)));
      EXPECT_EQ(said[0],
                "Token0x0000000000000000000000000000000000000001"
                "Spender0x0000000000000000000000000000000000000002" +
                    until);
    }
  }
}

// setApprovalForAll names its target: two in one batch with the same
// operator read differently.
TEST(Eip712Stream, OperatorApprovalNamesTheTarget) {
  Bytes call = approveCall(0, 0);
  const Bytes selector = fromHex("a22cb465");
  std::copy(selector.begin(), selector.end(), call.begin());
  call[67] = 1;
  char op[41], dai[41], usdc[41];
  ethereum_address_checksum(call.data() + 16, op, false, 1);
  ethereum_address_checksum(fromHex(kDai).data(), dai, false, 1);
  ethereum_address_checksum(fromHex(kUsdc).data(), usdc, false, 1);
  const std::string lead =
      squeezed(std::string("Authorize 0x") + op + " setApprovalForAll ");
  const auto in_dai = lead + "0x" + dai, in_usdc = lead + "0x" + usdc;

  Bytes calls = packedCall(kDai, call);
  append(&calls, packedCall(kUsdc, call));
  const MsRun r = signMultiSend(multiSendCall(calls));
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(r.titles, r.bodies, "Operator approval"),
            (std::vector<std::string>{in_dai, in_usdc}));

  std::vector<std::string> titles, bodies;
  ASSERT_EQ(walkSafeTx(call, false, 400, &titles, &bodies, -1, false, kDai),
            EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(titles, bodies, "Operator approval"),
            std::vector<std::string>{in_dai});

  // `to` not read yet: pointed at, not guessed.
  ASSERT_EQ(
      walkSafeTx(call, false, 400, &titles, &bodies, -1, false, kDai, TO_LAST),
      EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(titles, bodies, "Operator approval"),
            std::vector<std::string>{squeezed(lead + "this contract")});
}

TEST(Eip712Stream, DecliningASafeLibraryScreenSignsNothing) {
  struct Case {
    const char* to;
    Bytes data;
    const char* title;
  };
  const std::vector<Case> cases = {
      {kSafeMigrations[2].address, fromHex("68cb3d94"), "Action 1 of 1"},
      {kSafeToL2Migrations[0].address,
       abiCall("ef2624ae", {kSafeL2Singletons[3].address}), "Action 1 of 1"},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.to);
    const MsRun all =
        signMultiSend(c.data, 400, 1, false, c.to, TO_FIRST, 8453);
    ASSERT_EQ(all.kind, EIP712_REQ_DONE);
    const auto at = std::find_if(
        all.titles.begin(), all.titles.end(),
        [&](const std::string& t) { return t.rfind(c.title, 0) == 0; });
    ASSERT_NE(at, all.titles.end());
    const int before = (int)(at - all.titles.begin());
    const MsRun r =
        signMultiSend(c.data, before, 1, false, c.to, TO_FIRST, 8453);
    EXPECT_EQ(r.kind, EIP712_REQ_CANCELLED);
    EXPECT_EQ(r.titles.size(), (size_t)before + 1);
  }
}

// Each approval page inside a SafeTx ends the walk when declined, before any
// later screen: Permit2's approve to Permit2 and to another contract,
// setApprovalForAll, and an unlimited increaseApproval, each batched and as
// the SafeTx's own data.
TEST(Eip712Stream, DecliningASafeApprovalScreenSignsNothing) {
  const char* const permit2 = "000000000022d473030f116ddee9f6b43ac78ba3";
  Bytes permit = fromHex("87517c45");
  permit.resize(132, 0);
  permit[35] = 1;
  permit[67] = 2;
  permit[99] = 3;
  Bytes operator_call = approveCall(0, 0);
  std::copy_n(fromHex("a22cb465").begin(), 4, operator_call.begin());
  operator_call[67] = 1;
  Bytes increase = approveCall(0, 0xff);
  std::copy_n(fromHex("d73dd623").begin(), 4, increase.begin());
  struct Case {
    const char* to;
    Bytes call;
    const char* title;
  };
  const std::vector<Case> cases = {
      {permit2, permit, "Permit2 approval"},
      {kDai, permit, "approve"},
      {kDai, operator_call, "Operator approval"},
      {kDai, increase, "UNLIMITED approval"},
  };
  for (const Case& c : cases) {
    for (bool batched : {false, true}) {
      SCOPED_TRACE(c.title);
      SCOPED_TRACE(batched);
      const Bytes data =
          batched ? multiSendCall(packedCall(c.to, c.call)) : c.call;
      const char* to = batched ? nullptr : c.to;
      const MsRun all = signMultiSend(data, 400, -1, false, to);
      ASSERT_EQ(all.kind, EIP712_REQ_DONE);
      const auto at = std::find_if(
          all.titles.begin(), all.titles.end(),
          [&](const std::string& t) { return t.rfind(c.title, 0) == 0; });
      ASSERT_NE(at, all.titles.end());
      const int before = (int)(at - all.titles.begin());
      const MsRun r = signMultiSend(data, before, -1, false, to);
      EXPECT_EQ(r.kind, EIP712_REQ_CANCELLED);
      ASSERT_EQ(r.titles.size(), (size_t)before + 1);
      EXPECT_EQ(r.titles.back().rfind(c.title, 0), 0u);
      EXPECT_EQ(r.first_data, SIZE_MAX);
    }
  }
}

// MultiSend 1.5.0 runs a call to the zero address as the Safe itself. The
// scan never names 0x0 as a call's target: the batch is not checked, so the
// SafeTx delegatecall to MultiSend keeps its warning. Declining "Batch not
// checked" signs nothing.
TEST(Eip712Stream, MultiSendZeroDestinationIsNotChecked) {
  const char* const multisend150 = "218543288004CD07832472D464648173c77D7eB7";
  const char* const zero = "0000000000000000000000000000000000000000";
  for (uint8_t op : {0, 1}) {
    for (bool chunked : {false, true}) {
      SCOPED_TRACE(op);
      SCOPED_TRACE(chunked);
      Bytes packed = packedCall(zero, swapCall(chunked ? 1500 : 100), -1, op);
      const Bytes data = multiSendCall(packed);
      const MsRun native = signMultiSend(data, 400, 1, false, multisend150);
      ASSERT_EQ(native.kind, EIP712_REQ_DONE);
      ASSERT_EQ(native.safe_delegated.size(), 1u);
      expectUnknown(native, data, multisend150, 1);
      const MsRun r = signMultiSend(data, 400, 1, true, multisend150);
      ASSERT_EQ(r.kind, EIP712_REQ_DONE);
      ASSERT_EQ(r.unchecked.size(), 1u);
      EXPECT_LT(r.unchecked[0], r.first_data);
      EXPECT_TRUE(r.delegated.empty());
      for (const std::string& body : r.bodies)
        EXPECT_EQ(squeezed(body).find(std::string("gives0x") + zero),
                  std::string::npos)
            << body;
      EXPECT_EQ(r.safe_delegated.size(), 1u);

      const MsRun declined =
          signMultiSend(data, (int)r.unchecked[0], 1, true, multisend150);
      EXPECT_EQ(declined.kind, EIP712_REQ_CANCELLED);
      ASSERT_EQ(declined.titles.size(), r.unchecked[0] + 1);
      EXPECT_EQ(declined.titles.back(), "Batch not checked");
      EXPECT_EQ(declined.first_data, SIZE_MAX);
    }
  }
}

// Safe{Wallet}'s upgrade batch delegatecalls SafeMigration from inside a
// MultiSend. The native reader checks the complete SafeToL2Migration
// arguments there too. A getter still receives the full warning.
TEST(Eip712Stream, MultiSendDelegatecallToSafeMigrationIsSaid) {
  const char* const kSafeSelf = "5de41a160aeb1be70874a57fc5e22922cf4836f0";
  const char* const multisend = kSafeMultiSendDeployments[1].address;
  for (const SafeDeployment* lib : {&kSafeMigrations[0], &kSafeMigrations[2]}) {
    SCOPED_TRACE(lib->address);
    Bytes packed = packedCall(lib->address, fromHex("07f464a4"), -1, 1);
    append(&packed, packedCall(kSafeSelf, abiCall("f08a0323", {kSafeSelf})));
    const MsRun r = signMultiSend(multiSendCall(packed), 400, 1, false,
                                  multisend, TO_FIRST, 100);
    ASSERT_EQ(r.kind, EIP712_REQ_DONE);
    EXPECT_TRUE(
        screensTitled(r.titles, r.bodies, "Delegatecall in batch").empty());
    EXPECT_TRUE(r.safe_delegated.empty());
    const std::vector<std::string> said =
        screensTitled(r.titles, r.bodies, "Action 1 of 2");
    ASSERT_EQ(said.size(), 1u);
    EXPECT_EQ(said[0],
              migrationText(kMigrationText, lib->address, fromHex("07f464a4")));
    // Declining it signs nothing.
    const auto at = std::find_if(
        r.titles.begin(), r.titles.end(),
        [&](const std::string& t) { return t.rfind("Action 1 of 2", 0) == 0; });
    const int before = (int)(at - r.titles.begin());
    const MsRun declined = signMultiSend(multiSendCall(packed), before, 1,
                                         false, multisend, TO_FIRST, 100);
    EXPECT_EQ(declined.kind, EIP712_REQ_CANCELLED);
    EXPECT_EQ(declined.titles.size(), (size_t)before + 1);
  }
  const Bytes getter = multiSendCall(
      packedCall(kSafeMigrations[0].address, fromHex("caa12add"), -1, 1));
  const MsRun read =
      signMultiSend(getter, 400, 1, false, multisend, TO_FIRST, 100);
  ASSERT_EQ(read.kind, EIP712_REQ_DONE);
  EXPECT_TRUE(
      screensTitled(read.titles, read.bodies, "Safe migration").empty());
  EXPECT_EQ(screensTitled(read.titles, read.bodies, "Delegatecall"),
            std::vector<std::string>{squeezed(
                delegateText("Action 1 of 1", kSafeMigrations[0].address))});
  expectUnknown(read, fromHex("caa12add"), kSafeMigrations[0].address, 1);
  EXPECT_EQ(read.safe_delegated.size(), 1u);
  const Bytes l2 = multiSendCall(
      packedCall(kSafeToL2Migrations[0].address,
                 abiCall("ef2624ae", {kSafeL2Singletons[3].address}), -1, 1));
  const MsRun r = signMultiSend(l2, 400, 1, false, multisend, TO_FIRST, 100);
  ASSERT_EQ(r.kind, EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(r.titles, r.bodies, "Action 1 of 1"),
            std::vector<std::string>{migrationText(
                kToL2MigrationText, kSafeToL2Migrations[0].address,
                abiCall("ef2624ae", {kSafeL2Singletons[3].address}))});
  EXPECT_TRUE(r.safe_delegated.empty());
}

// SignMessageLib's signMessage(h) makes the Safe accept h as its EIP-1271
// signature for any app. h is an opaque digest (a Permit2 permit, say), so
// a delegatecall to it keeps the full-authority warning on every chain, for
// the SafeTx and inside a batch, and never reads calm.
TEST(Eip712Stream, SafeTxSignMessageLibWarns) {
  const char* const multisend = kSafeMultiSendDeployments[1].address;
  for (const SafeDeployment& d : kSignMessageLibs) {
    for (uint32_t chain : kSafeChains) {
      SCOPED_TRACE(d.address);
      SCOPED_TRACE(chain);
      const MsRun r = signMultiSend(signMessageCall(), 400, 1, false, d.address,
                                    TO_FIRST, chain);
      ASSERT_EQ(r.kind, EIP712_REQ_DONE);
      EXPECT_TRUE(screensTitled(r.titles, r.bodies, "Safe message").empty());
      EXPECT_EQ(screensTitled(r.titles, r.bodies, "Delegatecall"),
                std::vector<std::string>{
                    squeezed(delegateText("SafeTx", d.address))});
      const Bytes batch =
          multiSendCall(packedCall(d.address, signMessageCall(), -1, 1));
      const MsRun b =
          signMultiSend(batch, 400, 1, false, multisend, TO_FIRST, chain);
      ASSERT_EQ(b.kind, EIP712_REQ_DONE);
      EXPECT_TRUE(screensTitled(b.titles, b.bodies, "Safe message").empty());
      const bool pinned = deployedOn(kSafeMultiSendDeployments[1], chain);
      EXPECT_EQ(screensTitled(b.titles, b.bodies, "Delegatecall"),
                std::vector<std::string>{
                    squeezed(pinned ? delegateText("Action 1 of 1", d.address)
                                    : delegateText("SafeTx", multisend))});
      expectUnknown(b, pinned ? signMessageCall() : batch,
                    pinned ? d.address : multisend, 1);
      EXPECT_EQ(b.safe_delegated.size(), 1u);
    }
  }
}

// ── Real Safe transactions ───────────────────────────────────────────
// Executed on chain (safe_chain_txs.inc links each): the device's digest is
// the safeTxHash the Safe emitted, and each reads as expected.
namespace {

struct SafeChainTx {
  CorpusDoc doc;
  const char* safe_tx_hash;
  const char* url;
};

const std::vector<SafeChainTx> kSafeChainTxs = {
#include "safe_chain_txs.inc"
};

struct SafeTxScreens {
  Eip712ReqKind kind;
  std::string digest;
  std::vector<std::string> titles, bodies;
};

SafeTxScreens walkDoc(const CorpusDoc& doc, int extra = 0) {
  std::map<std::string, Struct> types;
  for (const CorpusStruct& s : doc.types) {
    Struct& ack = types[s.name];
    for (const CorpusMember& m : s.members)
      addMember(ack, m.name, corpusField(m.type));
  }
  g_doc = &doc;
  g_missing_value = false;
  g_bindable = -1;
  size_t value_bytes = 0;
  for (const CorpusValue& v : doc.values) value_bytes += strlen(v.hex) / 2;
  SafeTxScreens out;
  kkconfirm_capture_start();
  walk(doc.primary, types, corpusValue,
       4 * doc.leaves + 8 + (int)(value_bytes / 8) + extra);
  out.bodies = kkconfirm_capture_finish();
  out.titles = kkconfirm_captured_titles();
  const Eip712Next* next = eip712_stream_next();
  out.kind = next->kind;
  if (next->kind == EIP712_REQ_DONE) {
    uint8_t pre[66] = {0x19, 0x01};
    memcpy(pre + 2, next->domain_separator, 32);
    memcpy(pre + 34, next->message_hash, 32);
    uint8_t digest[32];
    keccak_256(pre, sizeof(pre), digest);
    out.digest = hexOf(digest, 32);
  }
  EXPECT_FALSE(g_missing_value);
  eip712_stream_abort();
  g_doc = nullptr;  // `doc` may be a temporary
  return out;
}

size_t countTitle(const SafeTxScreens& s, const char* title) {
  return screensTitled(s.titles, s.bodies, title).size();
}

}  // namespace

TEST(Eip712Stream, ExactSafeMessageAndBothDomains) {
  for (bool legacy : {false, true}) {
    for (const Bytes& data : {Bytes{'v', 'o', 't', 'e'}, Bytes(32, 'm'),
                              Bytes(32, 0xff), Bytes(1031, 0), Bytes{}}) {
      const auto encoded = hexOf(data.data(), data.size());
      CorpusDoc doc = {"message",
                       "SafeMessage",
                       {{"EIP712Domain", {{"verifyingContract", "address"}}},
                        {"SafeMessage", {{"message", "bytes"}}}},
                       {{{0, 0}, kDai}, {{1, 0}, encoded.c_str()}},
                       2,
                       "",
                       ""};
      const std::string chain = hexOf(be32(1).data(), 32);
      if (!legacy) {
        auto& domain = doc.types[0].members;
        domain.insert(domain.begin(), CorpusMember{"chainId", "uint256"});
        doc.values[0].path[1] = 1;
        doc.values.push_back({{0, 0}, chain.c_str()});
      }
      const auto out = walkDoc(doc);
      ASSERT_EQ(out.kind, EIP712_REQ_DONE);
      EXPECT_EQ(screensTitled(out.titles, out.bodies, "Safe message"),
                std::vector<std::string>{
                    squeezed("Message for the whole Safe " +
                             addressText(fromHex(kDai).data()) +
                             (legacy ? "Signature is not tied to a network."
                                     : "on Ethereum"))});
      const bool text = !data.empty() && data[0] >= 'a' && data[0] <= 'z';
      uint8_t hash[32];
      keccak_256(data.data(), data.size(), hash);
      const std::string body =
          text ? std::string(data.begin(), data.end())
          : data.size() == 32
              ? "a 32-byte hash. You cannot see here what it approves 0x" +
                    encoded
              : std::to_string(data.size()) + " bytes Keccak256 0x" +
                    hexOf(hash, 32);
      EXPECT_EQ(screensTitled(out.titles, out.bodies,
                              text ? "Message" : "Message hash"),
                std::vector<std::string>{squeezed(body)});
      EXPECT_EQ(countTitle(out, "EIP-712 Domain"), 0u);
      EXPECT_EQ(countTitle(out, "EIP-712 Message"), 0u);
      doc.types[1].members[0].name = "other";
      auto miss = walkDoc(doc);
      ASSERT_EQ(miss.kind, EIP712_REQ_DONE);
      EXPECT_EQ(countTitle(miss, "Safe message"), 0u);
      EXPECT_EQ(countTitle(miss, "EIP-712 Domain"), legacy ? 1u : 2u);
      EXPECT_GT(countTitle(miss, "EIP-712 Message"), 0u);
    }
  }
}

TEST(Eip712Stream, SafeUpgradeNeedsSafesDomainAndPrimaryType) {
  const auto real = std::find_if(
      kSafeChainTxs.begin(), kSafeChainTxs.end(), [](const SafeChainTx& tx) {
        return strcmp(tx.doc.id, "gnosis-safemigration150-l2") == 0;
      });
  ASSERT_NE(real, kSafeChainTxs.end());
  for (bool change_domain : {false, true}) {
    SCOPED_TRACE(change_domain);
    CorpusDoc doc = real->doc;
    if (change_domain) {
      doc.types[0].members.pop_back();  // only chainId
    } else {
      doc.types[1].members[4].name = "customGas";
    }
    const SafeTxScreens screens = walkDoc(doc);
    ASSERT_EQ(screens.kind, EIP712_REQ_DONE);
    EXPECT_EQ(countTitle(screens, "Safe migration"), 0u);
    EXPECT_EQ(countTitle(screens, "Delegatecall"), 1u);
  }
}

TEST(Eip712Stream, RealSafeTxsMatchOnChainHashesAndExpectedReviews) {
  // Canonical batches (two on Base), then Safe's libraries and warnings.
  const std::set<std::string> migrations = {
      "gnosis-safemigration150-l2", "gnosis-safemigration150-l2-handler",
      "polygon-safemigration150-l2-handler"};
  const std::vector<std::string> upgrade = {migrationText(
      kMigrationText, kSafeMigrations[0].address, fromHex("07f464a4"))};
  std::set<uint32_t> batch_chains;
  EXPECT_EQ(kSafeChainTxs.size(), 17u);
  for (const SafeChainTx& tx : kSafeChainTxs) {
    SCOPED_TRACE(tx.doc.id);
    SCOPED_TRACE(tx.url);
    const SafeTxScreens s = walkDoc(tx.doc);
    ASSERT_EQ(s.kind, EIP712_REQ_DONE);
    EXPECT_EQ(s.digest, tx.safe_tx_hash);
    EXPECT_EQ(countTitle(s, "Batch not checked"), 0u);
    EXPECT_EQ(countTitle(s, "UNLIMITED approval"), 0u);
    const std::string id = tx.doc.id;
    if (id == "gnosis-upgrade-batch-unknown-delegatecall") {
      // Only the unpinned fourth action requires the full-authority warning.
      EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 1 of 5"), upgrade);
      EXPECT_EQ(
          screensTitled(s.titles, s.bodies, "Delegatecall"),
          std::vector<std::string>{squeezed(delegateText(
              "Action 4 of 5", "fd90fad33ee8b58f32c00aceead1358e4afc23f9"))});
      EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 4 of 5"),
                std::vector<std::string>{squeezed(
                    "NOT VERIFIED. KeepKey cannot read this action. "
                    "It can take the Safe's funds. "
                    "Contract 0xfD90FAd33ee8b58f32c00aceEad1358e4AFC23f9 "
                    "Selector 0x0dd9692f 100 bytes Operation 1 Value 0 Wei")});
      EXPECT_EQ(
          screensTitled(s.titles, s.bodies, "Data hash"),
          std::vector<std::string>{"Keccak2560xe232997dc235429ae7695ee78caa2ae5"
                                   "d2c24d21b90e7686669d43308ee1014c"});
      continue;
    }
    if (id.rfind("gnosis-signmessagelib", 0) == 0) {
      // SignMessageLib signs an opaque digest the Safe then accepts for any
      // app: warned about, with no calm screen.
      EXPECT_EQ(screensTitled(s.titles, s.bodies, "Delegatecall"),
                std::vector<std::string>{
                    squeezed(delegateText("SafeTx", tx.doc.values[2].hex))});
      EXPECT_EQ(countTitle(s, "Safe message"), 0u);
      EXPECT_EQ(countTitle(s, "Safe migration"), 0u);
      continue;
    }
    EXPECT_EQ(countTitle(s, "Delegatecall"), 0u);
    EXPECT_EQ(countTitle(s, "Delegatecall in batch"), 0u);
    if (migrations.count(id)) {
      EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 1 of 1"),
                std::vector<std::string>{
                    migrationText(kMigrationText, tx.doc.values[2].hex,
                                  fromHex(tx.doc.values[4].hex))});
    } else if (id == "gnosis-upgrade-batch") {
      EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 1 of 3"), upgrade);
    } else {
      for (auto& body : s.bodies)
        EXPECT_EQ(body.find("SafeMigration"), std::string::npos);
      EXPECT_EQ(countTitle(s, "Safe message"), 0u);
    }
    if (id.find("-ms") != std::string::npos) {
      const std::string& chain = tx.doc.values[0].hex;
      batch_chains.insert(
          (uint32_t)strtoul(chain.substr(56).c_str(), nullptr, 16));
    }
  }
  // The real batches omit Ethereum (1), BNB Chain (56) and Robinhood
  // Chain (4663). The deployment tests above exercise those chains.
  EXPECT_EQ(batch_chains,
            (std::set<uint32_t>{10, 100, 137, 143, 324, 8453, 42161, 43114}));
}

// ── SafeTx.value in the chain's coin ─────────────────────────────────
// Safe's exact SafeTx type sends `value` of the chain's native coin.
namespace {

std::deque<std::string> g_hex_store;

const char* keep(const std::string& s) {
  g_hex_store.push_back(s);
  return g_hex_store.back().c_str();
}

std::string word256(const char* decimal) {
  // Big-endian 32 bytes of a decimal string.
  uint8_t w[32] = {0};
  for (const char* p = decimal; *p; p++) {
    unsigned carry = (unsigned)(*p - '0');
    for (int i = 31; i >= 0; i--) {
      const unsigned v = w[i] * 10u + carry;
      w[i] = (uint8_t)v;
      carry = v >> 8;
    }
  }
  return hexOf(w, 32);
}

// The real Base native send, on another chain and with another value.
CorpusDoc safeSendOn(uint32_t chain, const char* value) {
  const SafeChainTx& base = kSafeChainTxs.back();
  EXPECT_STREQ(base.doc.id, "base-native-send");
  CorpusDoc doc = base.doc;
  char chain_hex[65];
  snprintf(chain_hex, sizeof(chain_hex), "%064x", chain);
  for (CorpusValue& v : doc.values) {
    if (v.path == std::vector<uint32_t>{0, 0}) v.hex = keep(chain_hex);
    if (v.path == std::vector<uint32_t>{1, 1}) v.hex = keep(word256(value));
  }
  return doc;
}

std::vector<std::string> sendScreen(const std::string& amount) {
  return {squeezed("Send " + amount +
                   " To 0x957f996D64fD4aB8dC07140aE0fc1ebA281a7808")};
}

}  // namespace

TEST(Eip712Stream, SafeTxPayoutNamesOnlyTheActingSafe) {
  auto doc = safeSendOn(8453, "37");
  for (auto& v : doc.values) {
    if (v.path == std::vector<uint32_t>{1, 0})
      v.hex = "a80fa74ccf66ead317d6c432d1877fa6b3764146";
  }
  const auto s = walkDoc(doc);
  ASSERT_EQ(s.kind, EIP712_REQ_DONE);
  EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 1 of 1"),
            std::vector<std::string>{squeezed(
                "Send 37 Wei To 0xA80fA74CcF66EaD317d6c432D1877Fa6b3764146 "
                "(this Safe)")});
}

TEST(Eip712Stream, SafeTxValueIsShownInTheChainsCoin) {
  // The real one: 0.85 ETH on Base.
  const SafeChainTx& real = kSafeChainTxs.back();
  ASSERT_STREQ(real.doc.id, "base-native-send");
  const auto send = walkDoc(real.doc);
  ASSERT_EQ(send.kind, EIP712_REQ_DONE);
  EXPECT_EQ(
      screensTitled(send.titles, send.bodies, "Safe transaction"),
      std::vector<std::string>{squeezed("0xA80fA74CcF66EaD317d6c432D1877Fa6b376"
                                        "4146 on Base 1 action Nonce 25")});
  EXPECT_EQ(screensTitled(send.titles, send.bodies, "Action 1 of 1"),
            sendScreen("0.85 ETH"));
  EXPECT_EQ(send.titles.size(), 4u);
  const std::vector<std::tuple<uint32_t, const char*, const char*>> cases = {
      {1, "1500000000000000000", "1.5 ETH"},
      {10, "1500000000000000000", "1.5 ETH"},
      {56, "2000000000000000000", "2 BNB"},
      {100, "1000000000000000000", "1 xDAI"},
      {137, "1500000000000000000", "1.5 POL"},
      {42161, "1", "1 Wei"},
      {43114, "1000000000000000000000", "1000 AVAX"},
      // No coin name here: the exact amount in wei.
      {4663, "1500000000000000000", "1500000000000000000 Wei"},
      {8453, "0", "0 Wei"},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(std::get<0>(c));
    SCOPED_TRACE(std::get<1>(c));
    const CorpusDoc doc = safeSendOn(std::get<0>(c), std::get<1>(c));
    const SafeTxScreens s = walkDoc(doc);
    ASSERT_EQ(s.kind, EIP712_REQ_DONE);
    EXPECT_EQ(screensTitled(s.titles, s.bodies, "Action 1 of 1"),
              sendScreen(std::get<2>(c)));
  }
  // The maximum integer plus its unit still fits the formatter.
  const char* maximum =
      "115792089237316195423570985008687907853269984665640564039457584007913129"
      "639935";
  const SafeTxScreens largest = walkDoc(safeSendOn(4663, maximum));
  ASSERT_EQ(largest.kind, EIP712_REQ_DONE);
  std::string shown;
  for (const auto& body : largest.bodies) shown += squeezed(body);
  EXPECT_NE(shown.find(std::string(maximum) + "Wei"), std::string::npos);
  // Any other SafeTx shape keeps the integer: its `value` need not be
  // Safe's.
  std::vector<std::string> titles, bodies;
  ASSERT_EQ(walkSafeTx(swapCall(100), false, 40, &titles, &bodies, 0, false,
                       nullptr, TO_FIRST, 8453),
            EIP712_REQ_DONE);
  EXPECT_NE(std::find(bodies.begin(), bodies.end(), "value\nuint256: 0"),
            bodies.end());
}

// Identical leaf values do not imply identical EIP-712 schemas. Review must
// distinguish array dimensions and nested struct names that affect typeHash.
TEST(Eip712Stream, ContainerSchemaSubstitutionsChangeVisibleReview) {
  for (int shape : {0, 1, 2}) {
    SCOPED_TRACE(shape);
    std::vector<std::vector<std::string>> shown;
    std::vector<std::string> hashes;
    for (int variant : {0, 1}) {
      std::map<std::string, Struct> types;
      Field field =
          shape == 0
              ? mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32)
              : structField(variant ? "Recipient" : "Sender");
      if (shape != 1) {
        field.array_levels_count = 1;
        field.array_levels[0] = shape == 0 && variant == 0 ? 1 : 0;
      }
      addMember(types["Message"], "entry", field);
      if (shape != 0)
        addMember(
            types[variant ? "Recipient" : "Sender"], "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
      static int current_shape;
      current_shape = shape;
      kkconfirm_capture_start();
      EXPECT_GT(walk(
                    "Message", types,
                    [](const std::vector<uint32_t>& path) -> Bytes {
                      if (current_shape != 1 && path.size() == 2)
                        return Bytes{0, 1};
                      return word(1);
                    },
                    10),
                0);
      const auto bodies = kkconfirm_capture_finish();
      ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
      hashes.push_back(hexOf(eip712_stream_next()->message_hash, 32));
      shown.push_back(pixels(kkconfirm_captured_titles(), bodies));
      const std::string declared =
          shape == 0 ? (variant ? "uint256[]" : "uint256[1]")
                     : std::string(variant ? "Recipient" : "Sender") +
                           (shape == 2 ? "[]" : "");
      bool disclosed = false;
      for (const auto& body : bodies)
        disclosed |= body.find(declared + ": ") != std::string::npos;
      EXPECT_TRUE(disclosed) << declared;
      eip712_stream_abort();
    }
    EXPECT_NE(hashes[0], hashes[1]);
    EXPECT_TRUE(shown[0] != shown[1]);
  }
}

TEST(Eip712Stream, RejectingContainerTypesCancelsBeforeLeafValues) {
  for (bool array : {false, true}) {
    std::map<std::string, Struct> types;
    Field entry = structField("Entry");
    if (array) entry.array_levels_count = 1;
    addMember(types["Message"], "entry", entry);
    addMember(types["Entry"], "amount",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    static int value_requests;
    value_requests = 0;
    walk(
        "Message", types,
        [](const std::vector<uint32_t>&) -> Bytes {
          ++value_requests;
          return Bytes{0, 1};
        },
        0);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
    EXPECT_EQ(value_requests, array ? 1 : 0);  // array length only
    EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
    eip712_stream_abort();
  }
}

/* ---- Permit2 in words (SRS-7.16 §3.7) ---- */

TEST(Eip712Stream, Permit2DatesAreUtcFromTheSignedTimestamp) {
  char out[40];
  eip712_format_utc(0, out, sizeof(out));
  EXPECT_STREQ(out, "1970-01-01 00:00 UTC");
  eip712_format_utc(1778393946, out, sizeof(out));
  EXPECT_STREQ(out, "2026-05-10 06:19 UTC");
  eip712_format_utc(951782400, out, sizeof(out));  // leap day 2000
  EXPECT_STREQ(out, "2000-02-29 00:00 UTC");
  eip712_format_utc(253402300799ULL, out, sizeof(out));
  EXPECT_STREQ(out, "9999-12-31 23:59 UTC");
  eip712_format_utc(253402300800ULL, out, sizeof(out));
  EXPECT_STREQ(out, "Unix time 253402300800");
}

void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);

// A PermitSingle walk queues its domain screens until the domain and the type
// hash prove it canonical Permit2. When either proof fails, every queued
// screen is shown, in order, before anything else: nothing is hidden.
TEST(Eip712Stream, NonCanonicalPermit2ShowsQueuedDomainScreensInOrder) {
  static const char* name;
  for (bool canonical_domain : {true, false}) {
    name = canonical_domain ? "Permit2" : "App";
    std::map<std::string, Struct> types;
    addMember(types["EIP712Domain"], "name",
              mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
    addMember(types["EIP712Domain"], "chainId",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    addMember(types["EIP712Domain"], "verifyingContract",
              mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
    addMember(types["PermitSingle"], "spender",
              mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
    // Neither PermitSingle has Permit2's type hash (no details); with the
    // Permit2 domain that check fails, with "App" the domain check does.
    if (!canonical_domain)
      addMember(types["PermitSingle"], "sigDeadline",
                mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
    kkconfirm_capture_start();
    const int used = walk(
        "PermitSingle", types,
        [](const std::vector<uint32_t>& path) -> Bytes {
          if (path[0] == 1) return path.back() == 0 ? Bytes(20, 0x33) : word(9);
          if (path.back() == 0) return Bytes(name, name + strlen(name));
          if (path.back() == 1) return word(1);
          return Bytes{0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xd4,
                       0x73, 0x03, 0x0f, 0x11, 0x6d, 0xde, 0xe9,
                       0xf6, 0xb4, 0x3a, 0xc7, 0x8b, 0xa3};
        },
        8);
    const std::vector<std::string> screens = kkconfirm_capture_finish();
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE) << name;
    EXPECT_STREQ(eip712_stream_next()->primary_type, "PermitSingle") << name;
    // Each address takes two pages; then the message: spender, sigDeadline.
    ASSERT_EQ(used, canonical_domain ? 6 : 7) << name;
    ASSERT_EQ(screens.size(), (size_t)used) << name;
    EXPECT_EQ(screens[0], std::string("name\nstring: ") + name);
    EXPECT_EQ(screens[1], "chainId\nuint256: 1");
    EXPECT_EQ(screens[2] + screens[3],
              "verifyingContract\naddress: "
              "0x000000000022D473030F116dDEE9F6B43aC78BA3");
    EXPECT_EQ(screens[4], "spender\naddress: ") << name;
    EXPECT_EQ(screens[5], "0x" + std::string(40, '3')) << name;
    eip712_stream_abort();
  }
}

namespace {
const uint8_t kUsdcToken[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                                0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                                0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};

// A canonical EIP-2612 (USDC) or DAI Permit document; `amount` is the value
// (EIP-2612) or `allowed` (DAI); `token_domain` drops verifyingContract.
struct PermitDoc {
  bool dai;
  bool token_domain;
  Bytes amount;
  Bytes deadline;
};
const PermitDoc* g_permit_doc;

std::map<std::string, Struct> permit_types(const PermitDoc& d) {
  std::map<std::string, Struct> t;
  Field u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  Field addr = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  addMember(t["EIP712Domain"], "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(t["EIP712Domain"], "chainId", u256);
  if (d.token_domain) addMember(t["EIP712Domain"], "verifyingContract", addr);
  if (d.dai) {
    addMember(t["Permit"], "holder", addr);
    addMember(t["Permit"], "spender", addr);
    addMember(t["Permit"], "nonce", u256);
    addMember(t["Permit"], "expiry", u256);
    addMember(t["Permit"], "allowed",
              mk(EthereumTypedDataStructAck_EthereumDataType_BOOL));
  } else {
    addMember(t["Permit"], "owner", addr);
    addMember(t["Permit"], "spender", addr);
    addMember(t["Permit"], "value", u256);
    addMember(t["Permit"], "nonce", u256);
    addMember(t["Permit"], "deadline", u256);
  }
  return t;
}

Bytes permit_value(const std::vector<uint32_t>& path) {
  const uint32_t i = path.back();
  if (path[0] == 0) {
    if (i == 0) return Bytes{'T', 'o', 'k'};
    if (i == 1) return word(1);
    return Bytes(kUsdcToken, kUsdcToken + 20);
  }
  if (i == 0) return Bytes(20, 0x11);  // owner / holder
  if (i == 1) return Bytes(20, 0x22);  // spender
  if (g_permit_doc->dai) {
    if (i == 2) return word(0);  // nonce
    if (i == 3) return g_permit_doc->deadline;
    return g_permit_doc->amount;
  }
  if (i == 2) return g_permit_doc->amount;
  if (i == 3) return word(0);
  return g_permit_doc->deadline;
}

Bytes deadline_2026() {
  Bytes b(32, 0);
  b[28] = 0x6a;  // 1778393946 = 0x6a00235a
  b[29] = 0x00;
  b[30] = 0x23;
  b[31] = 0x5a;
  return b;
}

// Pages concatenated: a body split across pages reads whole.
std::string join(const std::vector<std::string>& v) {
  std::string out;
  for (const std::string& s : v) out += s;
  return out;
}

// Walks `d`; returns the joined screens, or "" if more were shown than the
// `screens` accepted.
std::string walk_permit(const PermitDoc& d, int screens, int* used) {
  g_permit_doc = &d;
  kkconfirm_capture_start();
  *used = walk("Permit", permit_types(d), permit_value, screens);
  return join(kkconfirm_capture_finish());
}

// Pages of the last walk's "UNLIMITED allowance" warning screens.
int warning_pages() {
  int n = 0;
  for (const std::string& title : kkconfirm_captured_titles())
    if (title.rfind("UNLIMITED allowance", 0) == 0) n++;
  return n;
}
}  // namespace

// Same UNLIMITED threshold, but show the exact non-max amount as well.
// The deadline is for the signature, never an expiry on the allowance.
TEST(Eip712Stream, CanonicalEip2612UnlimitedPermitIsSignedAfterAWarning) {
  Bytes half(32, 0);
  half[0] = 0x80;
  PermitDoc d{false, true, half, deadline_2026()};
  int used = 0;
  auto shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE) << shown;
  EXPECT_NE(shown.find("Allow 0x2222222222222222222222222222222222222222 to "
                       "spend UNLIMITED"),
            std::string::npos)
      << shown;
  EXPECT_NE(shown.find("5789604461865809771178549250434395392663499233282028201"
                       "9728792003956564.819968 USDC"),
            std::string::npos)
      << shown;
  EXPECT_NE(shown.find("from this wallet\nUse signature by 2026-05-10 06:19:06 "
                       "UTC\nAllowance does not expire"),
            std::string::npos)
      << shown;
  EXPECT_NE(shown.find(
                "Nonce 0\nToken 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\non "
                "Ethereum\nApp calls it Tok"),
            std::string::npos)
      << shown;
  EXPECT_EQ(shown.find("uint256:"), std::string::npos);
  EXPECT_GT(warning_pages(), 0);
  const int with_warning = used;
  for (int page = 0; page < with_warning; ++page) {
    walk_permit(d, page, &used);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
  }
  d.amount.assign(32, 0xff);
  d.amount[0] = 0x7f;
  shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(shown.find("UNLIMITED"), std::string::npos) << shown;
  EXPECT_EQ(warning_pages(), 0);
  EXPECT_NE(shown.find(".819967 USDC"), std::string::npos) << shown;
  d.token_domain = false;
  d.amount = half;
  shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE) << shown;
  EXPECT_NE(shown.find("value\nuint256: UNLIMITED"), std::string::npos)
      << shown;
  EXPECT_EQ(warning_pages(), 0);
  eip712_stream_abort();
}

TEST(Eip712Stream, CanonicalDaiAllowedPermitIsSignedAfterAWarning) {
  PermitDoc d{true, true, Bytes{1}, word(0)};
  int used = 0;
  auto shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE) << shown;
  EXPECT_NE(shown.find("to spend UNLIMITED USDC from this wallet\nNo signature "
                       "deadline\nAllowance does not expire"),
            std::string::npos)
      << shown;
  EXPECT_GT(warning_pages(), 0);
  EXPECT_LE(used, 6);
  d.deadline = deadline_2026();
  shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_NE(shown.find("Use signature by 2026-05-10 06:19:06 UTC"),
            std::string::npos)
      << shown;
  d.amount = Bytes{0};
  shown = walk_permit(d, 40, &used);
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_NE(
      shown.find(
          "Stop 0x2222222222222222222222222222222222222222 spending USDC"),
      std::string::npos);
  EXPECT_EQ(shown.find("UNLIMITED"), std::string::npos);
  EXPECT_EQ(warning_pages(), 0);
  d.amount = Bytes{1};
  d.token_domain = false;
  shown = walk_permit(d, 40, &used);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_NE(shown.find("allowed\nbool: UNLIMITED (allowed)"),
            std::string::npos);
  EXPECT_EQ(warning_pages(), 0);
  eip712_stream_abort();
}

namespace {
bool cancel_auth;
Bytes authorization_value(const std::vector<uint32_t>& path) {
  if (!path[0]) return permit_value(path);
  const auto i = path[1];
  if (i == 0) return Bytes(20, 0x11);
  if (cancel_auth || i == 5) return Bytes(32, 0xab);
  if (i == 1) return Bytes(20, 0x22);
  if (i == 2) return word(5);
  return i == 3 ? word(0) : deadline_2026();
}
}  // namespace

namespace {
Bytes user_call;
Bytes user_value(const std::vector<uint32_t>& path) {
  if (!path[0]) return permit_value(path);
  switch (path[1]) {
    case 0:
      return Bytes(20, 0x11);
    case 2:
    case 7:
      return {};
    case 3:
      return user_call;
    case 4: {
      auto gas = word(4);
      gas[15] = 3;
      return gas;
    }
    case 5:
      return word(5);
    default:
      return word(2);
  }
}
}  // namespace

TEST(Eip712Stream, UserOperation) {
  auto types = permit_types({false, true, {}, {}});
  auto& fields = types["PackedUserOperation"];
  auto u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  auto data = mk(EthereumTypedDataStructAck_EthereumDataType_BYTES);
  auto b32 = mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 32);
  addMember(fields, "sender",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(fields, "nonce", u256);
  addMember(fields, "initCode", data);
  addMember(fields, "callData", data);
  addMember(fields, "accountGasLimits", b32);
  addMember(fields, "preVerificationGas", u256);
  addMember(fields, "gasFees", b32);
  addMember(fields, "paymasterAndData", data);
  user_call = {0xb6, 0x1d, 0x27, 0xf6};
  for (auto n : {0, 42, 96, 0}) {
    auto w = word(n);
    user_call.insert(user_call.end(), w.begin(), w.end());
  }
  std::fill(user_call.begin() + 16, user_call.begin() + 36, 0x22);
  for (bool dirty : {false, true}) {
    user_call[4] = dirty;
    kkconfirm_capture_start();
    walk("PackedUserOperation", types, user_value, 64);
    const auto text = squeezed(join(kkconfirm_capture_finish()));
    ASSERT_EQ(EIP712_REQ_DONE, eip712_stream_next()->kind) << text;
    EXPECT_NE(text.find("Maxfee24Wei"), std::string::npos) << text;
    EXPECT_NE(text.find("Account0x" + std::string(40, '1')), std::string::npos);
    EXPECT_EQ(
        text.find("Send42WeiTo0x" + std::string(40, '2')) == std::string::npos,
        dirty);
    EXPECT_EQ(text.find("Keccak256") != std::string::npos, dirty);
    EXPECT_EQ(text.find(squeezed(
                  "NOT VERIFIED. KeepKey cannot read this action. "
                  "It can take the account's funds. 132 bytes Keccak256")) !=
                  std::string::npos,
              dirty);
  }
}

TEST(Eip712Stream, PaymentAuthorization) {
  for (const std::string name :
       {"TransferWithAuthorization", "ReceiveWithAuthorization",
        "CancelAuthorization"}) {
    SCOPED_TRACE(name);
    cancel_auth = name[0] == 'C';
    auto types = permit_types({false, true, {}, {}});
    auto& fields = types[name];
    auto addr = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
    auto u256 = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
    addMember(fields, cancel_auth ? "authorizer" : "from", addr);
    if (!cancel_auth) {
      addMember(fields, "to", addr);
      addMember(fields, "value", u256);
      addMember(fields, "validAfter", u256);
      addMember(fields, "validBefore", u256);
    }
    addMember(fields, "nonce",
              mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 32));
    for (bool extra : {false, true}) {
      if (extra)
        addMember(
            fields, "another",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 32));
      kkconfirm_capture_start();
      int used = walk(name.c_str(), types, authorization_value, 32);
      auto text = join(kkconfirm_capture_finish());
      ASSERT_EQ(EIP712_REQ_DONE, eip712_stream_next()->kind) << text;
      EXPECT_EQ(text.find("nonce\nbytes32:") != std::string::npos, extra);
      if (extra) continue;
      EXPECT_NE(
          text.find(cancel_auth ? "Cancel payment authorization"
                                : "Pay 0.000005 USDC to "
                                  "0x2222222222222222222222222222222222222222"),
          std::string::npos)
          << text;
      EXPECT_EQ(text.find(name[0] == 'R'
                              ? "Only the recipient can use this signature"
                              : "Anyone holding this signature can send it") ==
                    std::string::npos,
                cancel_auth)
          << text;
      EXPECT_NE(text.find("Nonce "
                          "0xababababababababababababababababababababababababab"
                          "ababababababab"),
                std::string::npos)
          << text;
      EXPECT_EQ(text.find("Valid after"), std::string::npos);
      EXPECT_EQ(text.find("1970"), std::string::npos);
      EXPECT_EQ(text.find("Valid before 2026-05-10 06:19:06 UTC") ==
                    std::string::npos,
                cancel_auth);
      for (int i = 0; i < used; i++) {
        walk(name.c_str(), types, authorization_value, i);
        EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
      }
    }
  }
}

// ── Certified typed data: each field shown once (7.17) ─────────────────
// The ERC-7730 runtime walks the message once per field value it needs
// (eip712_stream_resume_for_field). Through 7.16 every walk showed every leaf
// again. Each walk now hashes every leaf and shows none of them; the first
// still shows its warnings and any value too long for a field to capture.
namespace {

Bytes text(const char* s) { return Bytes(s, s + strlen(s)); }

// The message values the definition's fields capture: the runtime tells the
// stream so (eip712_stream_leaf_covered) as each is read.
std::set<std::vector<uint32_t>> g_covered;
// Set: SafeTx.data (path 1.2) is located for an embedded field, as the
// runtime does before handing it over (eip712_stream_cover_safe_data).
bool g_cover_safe_data;

// Answer every request until the walk pauses or ends. False on a failure or
// a cancel.
bool pumpWalk(const std::map<std::string, Struct>& types,
              Bytes (*value)(const std::vector<uint32_t>&)) {
  for (;;) {
    const Eip712Next* next = eip712_stream_next();
    if (next->kind == EIP712_REQ_STRUCT) {
      auto it = types.find(next->struct_name);
      Struct empty{};
      if (!eip712_stream_on_struct(it == types.end() ? &empty : &it->second))
        return false;
    } else if (next->kind == EIP712_REQ_VALUE) {
      std::vector<uint32_t> path(next->member_path,
                                 next->member_path + next->member_path_len);
      EthereumTypedDataValueAck ack = valueAck(value(path), next);
      if (g_cover_safe_data && path == std::vector<uint32_t>{1, 2})
        EXPECT_TRUE(eip712_stream_cover_safe_data());
      if (!eip712_stream_on_value(&ack)) return false;
      if (g_covered.count(path)) eip712_stream_leaf_covered();
    } else {
      return next->kind == EIP712_REQ_DEFINITION ||
             next->kind == EIP712_REQ_DONE;
    }
  }
}

struct Phase {
  std::vector<std::string> titles;
  std::vector<std::string> bodies;
  std::string message_hash;  // a field walk's, once it is done
};

// The domain (phase 0), then `walks` field walks, as the runtime drives
// them. Every screen is accepted.
std::vector<Phase> certifiedWalk(const char* primary,
                                 const std::map<std::string, Struct>& types,
                                 Bytes (*value)(const std::vector<uint32_t>&),
                                 int walks) {
  std::vector<Phase> phases;
  EthereumSignTypedData begin{};
  strcpy(begin.primary_type, primary);
  if (!kkconfirm_preload(200, 0)) {
    ADD_FAILURE() << "Confirmation preload failed";
    return phases;
  }
  for (int i = 0; i <= walks; i++) {
    Phase phase;
    kkconfirm_capture_start();
    const bool started = i == 0 ? eip712_stream_begin(&begin, true)
                                : eip712_stream_resume_for_field();
    const bool paused = started && pumpWalk(types, value);
    phase.titles = kkconfirm_captured_titles();
    phase.bodies = kkconfirm_capture_finish();
    EXPECT_TRUE(paused) << "phase " << i;
    EXPECT_EQ(eip712_stream_next()->kind,
              i == 0 ? EIP712_REQ_DEFINITION : EIP712_REQ_DONE);
    if (i > 0)
      phase.message_hash = hexOf(eip712_stream_next()->message_hash, 32);
    phases.push_back(phase);
    if (!paused) break;
  }
  EXPECT_GE(kkconfirm_drain(), 0) << "a screen was declined";
  return phases;
}

// A CoW Protocol GPv2 Order exactly as swaps.pro asked KeepKey Desktop to
// sign it on 2026-10-29 (25,000 USDC for ETH; keepkey-vault
// docs/clearsign-case-studies/swapspro-20261029/requests/order-cow-usdc.json).
std::map<std::string, Struct> cowTypes() {
  const Field address = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
  const Field string = mk(EthereumTypedDataStructAck_EthereumDataType_STRING);
  const Field u256 =
      mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  std::map<std::string, Struct> types;
  Struct& domain = types["EIP712Domain"];
  addMember(domain, "name", string);
  addMember(domain, "version", string);
  addMember(domain, "chainId", u256);
  addMember(domain, "verifyingContract", address);
  Struct& order = types["Order"];
  addMember(order, "sellToken", address);
  addMember(order, "buyToken", address);
  addMember(order, "receiver", address);
  addMember(order, "sellAmount", u256);
  addMember(order, "buyAmount", u256);
  addMember(order, "validTo",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 4));
  addMember(order, "appData",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_BYTES, 32));
  addMember(order, "feeAmount", u256);
  addMember(order, "kind", string);
  addMember(order, "partiallyFillable",
            mk(EthereumTypedDataStructAck_EthereumDataType_BOOL));
  addMember(order, "sellTokenBalance", string);
  addMember(order, "buyTokenBalance", string);
  return types;
}

Bytes cowValue(const std::vector<uint32_t>& path) {
  static const char* const domain[] = {
      nullptr, nullptr,
      "0000000000000000000000000000000000000000000000000000000000000001",
      "9008d19f58aabd9ed0d60971565aa8510560ab41"};
  static const char* const order[] = {
      "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
      "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "9858effd232b4033e47d90003d41ec34ecaeda94",
      "00000000000000000000000000000000000000000000000000000005d21dba00",
      "00000000000000000000000000000000000000000000000083a995f764012111",
      "6ae3b754",
      "048680e79dfa12d06c2362b19faa34b7c754a3ed153d204656c48f82e84d4e60",
      "0000000000000000000000000000000000000000000000000000000000000000",
      nullptr,
      "00",
      nullptr,
      nullptr};
  const uint32_t m = path[1];
  if (path[0] == 0) {
    if (m == 0) return text("Gnosis Protocol");
    if (m == 1) return text("v2");
    return fromHex(domain[m]);
  }
  if (m == 8) return text("sell");
  if (m == 10 || m == 11) return text("erc20");
  return fromHex(order[m]);
}

}  // namespace

// SafeTx.data that an embedded field decoded is not shown raw, and the
// runtime can tell (a later raw field on it says "Decoded above", not "Shown
// above in full"). Showing it raw, as when an inner call lowers the tier,
// ends the cover.
namespace {
Bytes coveredSafeTxValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return word(1);
  if (path[1] == 0) return fromHex(kUsdc);
  return path[1] == 2 ? swapCall(200) : word(0);
}
}  // namespace

TEST(Eip712Stream, CoveredSafeDataIsReportedUntilShownRaw) {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "chainId",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(types["SafeTx"], "to",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(types["SafeTx"], "value",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(types["SafeTx"], "data",
            mk(EthereumTypedDataStructAck_EthereumDataType_BYTES));
  auto data_screens = [](const std::vector<std::string>& bodies) {
    return std::count_if(
        bodies.begin(), bodies.end(),
        [](const std::string& b) { return b.compare(0, 4, "data") == 0; });
  };
  for (bool cover : {false, true}) {
    SCOPED_TRACE(cover);
    g_cover_safe_data = cover;
    const std::vector<Phase> phases =
        certifiedWalk("SafeTx", types, coveredSafeTxValue, 2);
    g_cover_safe_data = false;
    ASSERT_EQ(phases.size(), 3u);
    EXPECT_EQ(
        data_screens(phases[1].bodies) + data_screens(phases[2].bodies) == 0,
        cover);
    EXPECT_EQ(eip712_stream_safe_data_covered(), cover);
    ASSERT_TRUE(kkconfirm_preload(50, 0));
    kkconfirm_capture_start();
    // Clean up before any assertion, as a fatal one would skip it.
    const bool raw = eip712_stream_show_raw();
    const bool walked = raw && pumpWalk(types, coveredSafeTxValue);
    const auto shown = data_screens(kkconfirm_capture_finish());
    const bool covered = eip712_stream_safe_data_covered();
    EXPECT_GE(kkconfirm_drain(), 0);
    eip712_stream_abort();
    ASSERT_TRUE(raw);
    EXPECT_TRUE(walked);
    EXPECT_GT(shown, 0);
    EXPECT_FALSE(covered);
  }
}

static void expectCowFields(const std::vector<std::string>& titles,
                            const std::vector<std::string>& bodies) {
  ASSERT_EQ(titles.size(), bodies.size());
  std::vector<std::string> fields;
  for (size_t i = 0; i < bodies.size(); ++i) {
    if (titles[i].rfind("EIP-712 Message", 0) != 0) continue;
    // Only the first page of a leaf carries the path above its value.
    const auto end = bodies[i].find('\n');
    if (end != std::string::npos) fields.push_back(bodies[i].substr(0, end));
  }
  EXPECT_EQ((std::vector<std::string>{
                "sellToken", "buyToken", "receiver", "sellAmount", "buyAmount",
                "validTo", "appData", "feeAmount", "kind", "partiallyFillable",
                "sellTokenBalance", "buyTokenBalance"}),
            fields);
}

// Five fields of a CoW order take eight walks (two tokenAmounts read their
// token too). The domain is shown as before; no walk shows a leaf, and every
// walk hashes all twelve to the same digest the reference encoder gives.
TEST(Eip712Stream, CertifiedCowOrderFieldWalksShowNoLeaf) {
  const std::map<std::string, Struct> types = cowTypes();
  const char* message =
      "cbbead21fb30b68c4df989abc39812f18764cd9af35c8930992573650cd1cebb";

  // Plain streaming: every leaf, once.
  kkconfirm_capture_start();
  EXPECT_GE(walk("Order", types, cowValue, 40), 0);
  expectCowFields(kkconfirm_captured_titles(), kkconfirm_capture_finish());
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32), message);
  eip712_stream_abort();

  const std::vector<Phase> phases = certifiedWalk("Order", types, cowValue, 8);
  ASSERT_EQ(phases.size(), 9u);
  EXPECT_FALSE(phases[0].titles.empty());
  for (const std::string& title : phases[0].titles)
    EXPECT_EQ(title.rfind("EIP-712 Domain", 0), 0u) << title;
  for (int i = 1; i <= 8; i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(phases[i].titles, std::vector<std::string>());
    EXPECT_EQ(phases[i].message_hash, message);
  }
  EXPECT_EQ(hexOf(eip712_stream_next()->domain_separator, 32),
            "c078f884a2676e1345748b1feace7b0abee5d00ecadb6e574dcdd109a63e8943");
  eip712_stream_abort();
}

// What a field cannot show is still said, in the first walk only: an
// embedded unlimited approve's warning, and a value longer than a field can
// capture (a raw field then says it was shown above).
namespace {
Bytes warnedValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0)
    return fromHex(
        "0000000000000000000000000000000000000000000000000000000000000001");
  if (path[1] == 0) {  // approve(0x1111...1111, 2^256 - 1)
    Bytes approve = fromHex("095ea7b3");
    approve.insert(approve.end(), 12, 0x00);
    approve.insert(approve.end(), 20, 0x11);
    approve.insert(approve.end(), 32, 0xff);
    return approve;
  }
  Bytes blob(200);
  for (size_t i = 0; i < blob.size(); i++) blob[i] = (uint8_t)i;
  return blob;
}
}  // namespace

TEST(Eip712Stream, CertifiedWalksWarnAndShowLongValuesOnce) {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "chainId",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  const Field bytes = mk(EthereumTypedDataStructAck_EthereumDataType_BYTES);
  addMember(types["Call"], "data", bytes);
  addMember(types["Call"], "blob", bytes);
  const std::vector<Phase> phases =
      certifiedWalk("Call", types, warnedValue, 3);
  ASSERT_EQ(phases.size(), 4u);
  ASSERT_GE(phases[1].titles.size(), 2u);
  EXPECT_EQ(phases[1].titles[0], "UNLIMITED approval");
  // The 68-byte approve fits a field; the 200-byte blob is shown in parts.
  ASSERT_EQ(phases[1].titles.size(), phases[1].bodies.size());
  EXPECT_EQ(0u, phases[1].bodies[1].rfind("blob (1/", 0));
  unsigned parts = 0;
  EXPECT_EQ(hexText(warnedValue({1, 1})),
            joinParts(phases[1], "bytes", &parts, "blob"));
  EXPECT_GT(parts, 1u);
  EXPECT_EQ(phases[2].titles, std::vector<std::string>());
  EXPECT_EQ(phases[3].titles, std::vector<std::string>());
  EXPECT_EQ(phases[2].message_hash, phases[1].message_hash);
  EXPECT_EQ(phases[3].message_hash, phases[1].message_hash);
  eip712_stream_abort();
}

// An unlimited Permit2 amount has no native review once a definition is
// required: its UNLIMITED leaf screen is the device's own warning. It is a
// warning, not a value, so the first field walk shows it whatever its length.
namespace {
std::map<std::string, Struct> permit2Domain() {
  std::map<std::string, Struct> types;
  Struct& domain = types["EIP712Domain"];
  addMember(domain, "name",
            mk(EthereumTypedDataStructAck_EthereumDataType_STRING));
  addMember(domain, "chainId",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(domain, "verifyingContract",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  return types;
}

Bytes permit2DomainValue(uint32_t member) {
  if (member == 0) return text("Permit2");
  if (member == 1) return word(1);
  return fromHex("000000000022d473030f116ddee9f6b43ac78ba3");
}

// Drive the actual stream so the name record, domain, widths, leaf ordering,
// pagination and cancellation are exercised together.
namespace {
struct Single {
  Bytes chain = word(1);
  Bytes token = fromHex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
  Bytes amount = fromHex("000000000000000000000000000000000ee6b280");
  Bytes expires = fromHex("00006a00235a");
  Bytes spender = fromHex("66a9893cc07d91d95644aedd05d03f95e1dba8af");
  Bytes deadline = fromHex(
      "0000000000000000000000000000000000000000000000000000000069d89d62");
  std::vector<std::string> bodies, titles;

  int review(const MetadataNameRecord* record = nullptr, int pages = 12) {
    auto types = permit2Domain();
    auto& details = types["PermitDetails"];
    addMember(details, "token", corpusField("address"));
    addMember(details, "amount", corpusField("uint160"));
    addMember(details, "expiration", corpusField("uint48"));
    addMember(details, "nonce", corpusField("uint48"));
    auto& single = types["PermitSingle"];
    addMember(single, "details", structField("PermitDetails"));
    addMember(single, "spender", corpusField("address"));
    addMember(single, "sigDeadline", corpusField("uint256"));
    kkconfirm_capture_start();
    int used = walk(
        "PermitSingle", types,
        [&](const std::vector<uint32_t>& path) -> Bytes {
          if (!path[0])
            return path[1] == 1 ? chain : permit2DomainValue(path[1]);
          if (path[1]) return path[1] == 1 ? spender : deadline;
          if (!path[2]) return token;
          if (path[2] == 1) return amount;
          return path[2] == 2 ? expires : Bytes(6, 0);
        },
        pages, false, 0, record);
    bodies = kkconfirm_capture_finish();
    titles = kkconfirm_captured_titles();
    if (pages == 12) {
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
      EXPECT_STREQ(eip712_stream_next()->primary_type, "allowance");
    } else {
      EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
    }
    return used;
  }
  void expect(const char* title, const std::string& body) const {
    EXPECT_EQ(screensTitled(titles, bodies, title),
              std::vector<std::string>{squeezed(body)})
        << title;
  }
  void provenance(const std::string& who) const {
    if (who.empty()) {
      EXPECT_TRUE(screensTitled(titles, bodies, "KeepKey ClearSign").empty());
    } else {
      expect(
          "KeepKey ClearSign",
          who + " named by KeepKey Alpha 716 A9531B9D\ncertified by KeepKey");
    }
  }
};

MetadataNameRecord nameRecord(const Single& p, uint32_t chain) {
  MetadataNameRecord r{};
  r.valid = true;
  r.chain_id = chain;
  memcpy(r.address, p.spender.data(), 20);
  strcpy(r.alias, "KeepKey Alpha 716");
  strcpy(r.fp8, "A9531B9D");
  strcpy(r.name, "Uniswap Universal Router");
  return r;
}

const std::string kSpender = "0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af";
const std::string kUsdcShown = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const std::string kPermit2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
const std::string kEnds = "\nExpires 2026-05-10 06:19:06 UTC\nNonce 0";
}  // namespace

TEST(Eip712Stream, Permit2ReviewStatesWhoWhatUntilWhen) {
  Single p;
  auto r = nameRecord(p, 1);
  const int used = p.review(&r);
  p.expect("Permit2", "Allow Uniswap Universal Router " + kSpender +
                          " to spend 250 USDC\nToken " + kUsdcShown + kEnds);
  p.expect("Permit2 details",
           "Use signature by 2026-04-10 06:49:06 UTC\nPermit2 " + kPermit2 +
               "\non Ethereum");
  p.provenance("Spender");
  for (int i = 0; i < used; ++i) p.review(&r, i);
  p.amount.assign(20, 0xff);
  p.review();
  p.expect("UNLIMITED approval", "Allow Uniswap Router " + kSpender +
                                     " to spend UNLIMITED USDC\nToken " +
                                     kUsdcShown + kEnds);
  p.provenance("");
  // A high bit outside the low 64 bits must never show a near date.
  p.deadline = word(0);
  p.deadline[0] = 1;
  p.review();
  p.expect("Permit2 details",
           "Signature has no end date\nPermit2 " + kPermit2 + "\non Ethereum");
}

TEST(Eip712Stream, Permit2ReviewZeroExpirationIsLiveNotExpired) {
  Single p;
  p.expires.assign(6, 0);
  p.amount.assign(20, 0xff);
  p.review();
  p.expect("UNLIMITED approval",
           "Allow Uniswap Router " + kSpender +
               " to spend UNLIMITED USDC\nToken " + kUsdcShown +
               "\nUntil the end of the execution block\nNonce 0");
  for (const auto& b : p.bodies)
    EXPECT_EQ(b.find("1970"), std::string::npos) << b;
}

TEST(Eip712Stream, Permit2ReviewNamesTokensFromCertifiedIdentities) {
  Single p;
  p.chain[30] = 0x21;
  p.chain[31] = 0x05;  // Base
  p.token = fromHex("cbb7c0000ab88b473b1f5afd9ef808440eed33bf");
  const std::string address = "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf";
  auto r = nameRecord(p, 8453);
  r.num_tokens = 1;
  auto& id = r.tokens[0];
  memcpy(id.address, p.token.data(), 20);
  id.decimals = 8;
  strcpy(id.symbol, "cbBTC");
  r.address[19] ^= 1;
  p.review(&r);
  p.expect("Permit2", "Allow " + kSpender + " to spend 2.5 cbBTC\nToken " +
                          address + kEnds);
  p.provenance("Token");
  r.address[19] ^= 1;
  p.review(&r);
  p.expect("Permit2", "Allow Uniswap Universal Router " + kSpender +
                          " to spend 2.5 cbBTC\nToken " + address + kEnds);
  p.provenance("Spender and token");
  p.amount.assign(20, 0xff);
  p.review(&r);
  p.expect("UNLIMITED approval", "Allow Uniswap Universal Router " + kSpender +
                                     " to spend UNLIMITED cbBTC\nToken " +
                                     address + kEnds);
  // Absent, a different token and spender, or a different chain.
  p.amount = Single{}.amount;
  for (int other = 0; other < 3; ++other) {
    auto wrong = r;
    if (other == 1) {
      wrong.tokens[0].address[19] ^= 1;
      wrong.address[19] ^= 1;
    }
    if (other == 2) wrong.chain_id = 1;
    p.review(other ? &wrong : nullptr);
    p.expect("Permit2", "Allow " + kSpender +
                            " to spend 250000000 base units\nunknown token " +
                            address + kEnds);
    p.provenance("");
  }
  Single usdc;
  r.chain_id = 1;
  r.address[19] ^= 1;
  memcpy(id.address, usdc.token.data(), 20);
  id.decimals = 18;
  strcpy(id.symbol, "FAKE");
  usdc.review(&r);
  usdc.expect("Permit2", "Allow Uniswap Router " + kSpender +
                             " to spend 250 USDC\nToken " + kUsdcShown + kEnds);
  usdc.provenance("");
}

// PermitBatch, one PermitDetails with amount 2^160 - 1.
Bytes permitBatchValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return permit2DomainValue(path[1]);
  if (path[1] == 0 && path.size() == 2) return Bytes{0, 1};  // details[]
  if (path[1] == 0) {
    switch (path[3]) {
      case 0:
        return fromHex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
      case 1:
        return Bytes(20, 0xff);
      default:
        return fromHex("00006ae3b754");
    }
  }
  if (path[1] == 1) return Bytes(20, 0x22);  // spender
  return word(9);                            // sigDeadline
}

// PermitTransferFrom (UniswapX), TokenPermissions.amount 2^256 - 1.
Bytes permitTransferValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return permit2DomainValue(path[1]);
  if (path[1] == 0)
    return path[2] == 0 ? fromHex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
                        : Bytes(32, 0xff);
  if (path[1] == 1) return Bytes(20, 0x22);  // spender
  return word(7);                            // nonce, deadline
}

void expectUnlimitedOnceIn(const std::vector<Phase>& phases, const char* body) {
  ASSERT_EQ(phases.size(), 3u);
  EXPECT_EQ(phases[1].titles, std::vector<std::string>{"UNLIMITED approval"});
  EXPECT_EQ(phases[1].bodies, std::vector<std::string>{body});
  EXPECT_EQ(phases[2].titles, std::vector<std::string>());
  EXPECT_EQ(phases[2].message_hash, phases[1].message_hash);
}
}  // namespace

namespace {
bool batch_transfer;
Bytes transfer_witness_value(const std::vector<uint32_t>& path) {
  if (!path[0]) return permit2DomainValue(path[1]);
  if (path[1] == 4) return word(193);
  if (!path[1] && batch_transfer) {
    if (path.size() == 2) return Bytes{0, 2};
    return permitTransferValue({1, 0, path[3]});
  }
  return permitTransferValue(path);
}
}  // namespace

TEST(Eip712Stream, OneTimeSpendingWithAndWithoutWitness) {
  for (bool batch : {false, true}) {
    batch_transfer = batch;
    for (bool witness : {false, true}) {
      std::string name = batch ? "PermitBatch" : "Permit";
      if (witness) name += "Witness";
      name += "TransferFrom";
      SCOPED_TRACE(name);
      auto types = permit2Domain();
      auto addr = mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS);
      auto num = mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
      auto& item = types["TokenPermissions"];
      addMember(item, "token", addr);
      addMember(item, "amount", num);
      Field perm = structField("TokenPermissions");
      perm.array_levels_count = batch;
      auto& transfer = types[name];
      addMember(transfer, "permitted", perm);
      addMember(transfer, "spender", addr);
      addMember(transfer, "nonce", num);
      addMember(transfer, "deadline", num);
      if (witness) {
        addMember(transfer, "witness", structField("Quote"));
        addMember(types["Quote"], "id", num);
      }
      for (bool bad : {false, true}) {
        if (bad) strcpy(item.members[1].name, "units");
        kkconfirm_capture_start();
        int used = walk(name.c_str(), types, transfer_witness_value, 40);
        auto text = join(kkconfirm_capture_finish());
        ASSERT_EQ(EIP712_REQ_DONE, eip712_stream_next()->kind) << text;
        EXPECT_EQ(text.find("UNLIMITED USDC once") == std::string::npos, bad)
            << text;
        EXPECT_EQ(text.find("verifyingContract\naddress:") != std::string::npos,
                  bad);
        if (witness)
          EXPECT_NE(text.find("witness.id\nuint256: 193"), std::string::npos);
        if (!bad) {
          EXPECT_NE(
              text.find("Nonce 7\nUse signature by 1970-01-01 00:00:07 UTC"),
              std::string::npos);
          EXPECT_EQ(text.find("2 of 2") != std::string::npos, batch);
          for (int i = 0; i < used; ++i) {
            walk(name.c_str(), types, transfer_witness_value, i);
            EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
          }
        }
      }
    }
  }
}

TEST(Eip712Stream, CertifiedPermitBatchWarnsUnlimitedOnce) {
  std::map<std::string, Struct> types = permit2Domain();
  Struct& details = types["PermitDetails"];
  addMember(details, "token",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(details, "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 20));
  addMember(details, "expiration",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 6));
  addMember(details, "nonce",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 6));
  Field list = structField("PermitDetails");
  list.array_levels_count = 1;
  list.array_levels[0] = 0;
  Struct& batch = types["PermitBatch"];
  addMember(batch, "details", list);
  addMember(batch, "spender",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(batch, "sigDeadline",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  kkconfirm_capture_start();
  int used = walk("PermitBatch", types, permitBatchValue, 20);
  auto body = join(kkconfirm_capture_finish());
  ASSERT_EQ(EIP712_REQ_DONE, eip712_stream_next()->kind) << body;
  EXPECT_NE(body.find("Allow 0x2222222222222222222222222222222222222222 to "
                      "spend UNLIMITED USDC"),
            std::string::npos)
      << body;
  EXPECT_NE(body.find("Use signature by 1970-01-01 00:00:09 UTC"),
            std::string::npos);
  EXPECT_NE(body.find("1 of 1"), std::string::npos);
  for (int i = 0; i < used; ++i) {
    walk("PermitBatch", types, permitBatchValue, i);
    EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
  }
  expectUnlimitedOnceIn(
      certifiedWalk("PermitBatch", types, permitBatchValue, 2),
      "details[0].amount\nuint160: UNLIMITED");
  eip712_stream_abort();
}

TEST(Eip712Stream, CertifiedPermitTransferFromWarnsUnlimitedOnce) {
  std::map<std::string, Struct> types = permit2Domain();
  Struct& permissions = types["TokenPermissions"];
  addMember(permissions, "token",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(permissions, "amount",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  Struct& transfer = types["PermitTransferFrom"];
  addMember(transfer, "permitted", structField("TokenPermissions"));
  addMember(transfer, "spender",
            mk(EthereumTypedDataStructAck_EthereumDataType_ADDRESS));
  addMember(transfer, "nonce",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  addMember(transfer, "deadline",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  expectUnlimitedOnceIn(
      certifiedWalk("PermitTransferFrom", types, permitTransferValue, 2),
      "permitted.amount\nuint256: UNLIMITED");
  eip712_stream_abort();
}

// A definition whose display reads no message value never starts a field
// walk: the runtime resumes the message itself at the end of the program,
// and every leaf is shown, as plain streaming shows it.
TEST(Eip712Stream, CertifiedMessageWithoutFieldWalksIsStreamed) {
  const std::map<std::string, Struct> types = cowTypes();
  std::vector<Phase> phases = certifiedWalk("Order", types, cowValue, 0);
  ASSERT_EQ(phases.size(), 1u);
  ASSERT_TRUE(kkconfirm_preload(40, 0));
  kkconfirm_capture_start();
  const bool completed =
      eip712_stream_definition_accepted() && pumpWalk(types, cowValue);
  const std::vector<std::string> titles = kkconfirm_captured_titles();
  const auto bodies = kkconfirm_capture_finish();
  EXPECT_GE(kkconfirm_drain(), 0);
  ASSERT_TRUE(completed);
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  expectCowFields(titles, bodies);
  for (const std::string& title : titles)
    EXPECT_EQ(title.rfind("EIP-712 Message", 0), 0u) << title;
  eip712_stream_abort();
}

// ── Certified typed data: every value shown once (7.17) ────────────────
// A value a definition field captures is shown by that field. Every other
// message value is shown raw once, in one last walk after the fields, in
// message order; a value the first field walk already showed (a warning, or
// one too long to capture) is not shown again. The last walk must hash what
// the field walks hashed, and declining any of its screens cancels.
namespace {

std::map<std::string, Struct> mailTypes() {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "chainId",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  const Field u256 =
      mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  addMember(types["Mail"], "first", u256);
  addMember(types["Mail"], "second", u256);
  return types;
}

Bytes mailValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return word(1);
  return word(path[1] == 0 ? 42 : 7);
}

Bytes mailValueChanged(const std::vector<uint32_t>& path) {
  if (path[0] == 1 && path[1] == 1) return word(8);
  return mailValue(path);
}

std::string plainHash(const char* primary,
                      const std::map<std::string, Struct>& types,
                      Bytes (*value)(const std::vector<uint32_t>&)) {
  kkconfirm_capture_start();
  EXPECT_GT(walk(primary, types, value, 60), 0);
  kkconfirm_capture_finish();
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  const std::string hash = hexOf(eip712_stream_next()->message_hash, 32);
  eip712_stream_abort();
  return hash;
}

struct Rest {
  bool walked;
  Eip712ReqKind kind;  // where the walk ended
  std::vector<std::string> titles;
  std::vector<std::string> bodies;
};

// After the definition's last field, as the runtime ends its display.
// `accept` screens are accepted; the one after them is declined.
Rest restWalk(const std::map<std::string, Struct>& types,
              Bytes (*value)(const std::vector<uint32_t>&), int accept = 40) {
  Rest rest{};
  if (!kkconfirm_preload(accept, 0)) {
    ADD_FAILURE() << "Confirmation preload failed";
    rest.kind = EIP712_REQ_FAIL;
    return rest;
  }
  kkconfirm_capture_start();
  EXPECT_TRUE(eip712_stream_show_rest());
  rest.walked = eip712_stream_next()->kind != EIP712_REQ_DONE;
  pumpWalk(types, value);
  rest.kind = eip712_stream_next()->kind;
  rest.titles = kkconfirm_captured_titles();
  rest.bodies = kkconfirm_capture_finish();
  kkconfirm_drain();
  return rest;
}

}  // namespace

// An inner array's count has no screen of its own, in any walk. When the
// definition's fields showed every other value, nothing is left for the last
// walk, and it does not start.
namespace {
Bytes gridValue(const std::vector<uint32_t>& path) {
  if (path[0] == 0) return word(1);
  if (path.size() == 2) return Bytes{0, 1};  // values[]
  if (path.size() == 3) return Bytes{0, 2};  // values[0][]
  return word(static_cast<uint8_t>(5 + path[3]));
}
}  // namespace

TEST(Eip712Stream, InnerArrayCountsLeaveNothingForTheLastWalk) {
  std::map<std::string, Struct> types;
  const Field u256 =
      mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
  addMember(types["EIP712Domain"], "chainId", u256);
  Field grid = u256;
  grid.array_levels_count = 2;
  grid.array_levels[0] = 0;
  grid.array_levels[1] = 0;
  addMember(types["Grid"], "values", grid);

  g_covered = {{1, 0}, {1, 0, 0, 0}, {1, 0, 0, 1}};
  const auto phases = certifiedWalk("Grid", types, gridValue, 1);
  g_covered.clear();
  ASSERT_EQ(2u, phases.size());
  const Rest rest = restWalk(types, gridValue);
  EXPECT_FALSE(rest.walked);
  EXPECT_EQ(EIP712_REQ_DONE, rest.kind);
  EXPECT_TRUE(rest.bodies.empty());
  eip712_stream_abort();

  // Control: with a value left unshown, the last walk shows it alone.
  g_covered = {{1, 0}, {1, 0, 0, 0}};
  certifiedWalk("Grid", types, gridValue, 1);
  g_covered.clear();
  const Rest one = restWalk(types, gridValue);
  EXPECT_TRUE(one.walked);
  EXPECT_EQ(EIP712_REQ_DONE, one.kind);
  EXPECT_EQ(one.bodies, std::vector<std::string>{"values[0][1]\nuint256: 6"});
  eip712_stream_abort();
}

TEST(Eip712Stream, RawWalkDisclosesNestedStructTypes) {
  std::string previous;
  for (const char* name : {"Sender", "Recipient"}) {
    SCOPED_TRACE(name);
    std::map<std::string, Struct> types;
    const Field u256 =
        mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32);
    addMember(types["EIP712Domain"], "chainId", u256);
    addMember(types["Message"], "entry", structField(name));
    addMember(types[name], "amount", u256);
    const auto message = plainHash("Message", types, mailValue);
    if (!previous.empty()) EXPECT_NE(previous, message);
    previous = message;

    // A trusted definition already binds the nested type.
    certifiedWalk("Message", types, mailValue, 1);
    const Rest trusted = restWalk(types, mailValue);
    EXPECT_EQ(EIP712_REQ_DONE, trusted.kind);
    EXPECT_EQ(trusted.bodies,
              std::vector<std::string>{"entry.amount\nuint256: 42"});
    eip712_stream_abort();

    // A downgrade must disclose both the type and the previously covered value.
    g_covered = {{1, 0, 0}};
    const auto phases = certifiedWalk("Message", types, mailValue, 1);
    g_covered.clear();
    ASSERT_EQ(2u, phases.size());
    EXPECT_TRUE(phases[1].bodies.empty());
    ASSERT_TRUE(kkconfirm_preload(40, 0));
    kkconfirm_capture_start();
    EXPECT_TRUE(eip712_stream_show_raw());
    EXPECT_TRUE(pumpWalk(types, mailValue));
    const auto titles = kkconfirm_captured_titles();
    const auto bodies = kkconfirm_capture_finish();
    kkconfirm_drain();
    EXPECT_EQ(titles,
              (std::vector<std::string>{"EIP-712 type", "EIP-712 Message"}));
    EXPECT_EQ(bodies, (std::vector<std::string>{
                          std::string("entry\n") + name + ": struct",
                          "entry.amount\nuint256: 42"}));
    ASSERT_EQ(EIP712_REQ_DONE, eip712_stream_next()->kind);
    EXPECT_EQ(message, hexOf(eip712_stream_next()->message_hash, 32));
    eip712_stream_abort();
  }
}

TEST(Eip712Stream, RawWalkShowsTheSignedValueAfterAnUnlimitedPermitWarning) {
  for (bool dai : {false, true}) {
    SCOPED_TRACE(dai ? "DAI" : "EIP-2612");
    const PermitDoc doc{dai, true, dai ? Bytes{1} : Bytes(32, 0xff),
                        deadline_2026()};
    const auto types = permit_types(doc);
    const char* warning = dai ? "allowed\nbool: UNLIMITED (allowed)"
                              : "value\nuint256: UNLIMITED";
    const char* raw =
        dai ? "allowed\nbool: true"
            : "value\nuint256: "
              "115792089237316195423570985008687907853269984665640"
              "564039457584007913129639935";

    // First accept the raw walk, then decline the signed value's last page.
    std::vector<std::string> through_value;
    for (bool decline : {false, true}) {
      // Cleared on every exit, fatal assertions included.
      struct PermitDocScope {
        explicit PermitDocScope(const PermitDoc* d) { g_permit_doc = d; }
        ~PermitDocScope() { g_permit_doc = nullptr; }
      } permit_doc_scope(&doc);
      const auto phases = certifiedWalk("Permit", types, permit_value, 2);
      ASSERT_EQ(phases.size(), 3u);
      ASSERT_FALSE(phases[1].titles.empty());
      ASSERT_FALSE(phases[1].bodies.empty());
      EXPECT_EQ(phases[1].titles.front(), "UNLIMITED approval");
      EXPECT_EQ(phases[1].bodies.front(), warning);
      EXPECT_TRUE(phases[2].bodies.empty());

      const int accept =
          decline ? static_cast<int>(through_value.size()) - 1 : 40;
      ASSERT_TRUE(kkconfirm_preload(accept, 0));
      kkconfirm_capture_start();
      const bool done =
          eip712_stream_show_raw() && pumpWalk(types, permit_value);
      const auto titles = kkconfirm_captured_titles();
      const auto bodies = kkconfirm_capture_finish();
      kkconfirm_drain();
      EXPECT_EQ(done, !decline);
      if (decline) {
        EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
        EXPECT_EQ(bodies, through_value);
      } else {
        ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
        EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32),
                  phases[1].message_hash);
        const auto fields = screensTitled(titles, bodies, "EIP-712 Message");
        ASSERT_EQ(fields.size(), 5u);
        EXPECT_EQ(fields[dai ? 4 : 2], squeezed(raw));
        EXPECT_EQ(join(bodies).find("UNLIMITED"), std::string::npos);
        // EIP-2612 puts the nonce after the value. DAI ends with allowed.
        const auto end =
            dai ? bodies.end()
                : std::find(bodies.begin(), bodies.end(), "nonce\nuint256: 0");
        if (!dai) {
          ASSERT_NE(end, bodies.end());
        }
        through_value.assign(bodies.begin(), end);
        ASSERT_FALSE(through_value.empty());
      }
      eip712_stream_abort();
    }
  }
}

TEST(Eip712Stream, CertifiedRestWalkShowsAValueNoFieldShowsOnce) {
  const std::map<std::string, Struct> types = mailTypes();
  const std::string message = plainHash("Mail", types, mailValue);
  g_covered = {{1, 0}};  // the definition shows `first` only
  const std::vector<Phase> phases = certifiedWalk("Mail", types, mailValue, 1);
  g_covered.clear();
  ASSERT_EQ(phases.size(), 2u);
  EXPECT_EQ(phases[1].titles, std::vector<std::string>());
  const Rest rest = restWalk(types, mailValue);
  EXPECT_TRUE(rest.walked);
  EXPECT_EQ(rest.titles, std::vector<std::string>{"EIP-712 Message"});
  EXPECT_EQ(rest.bodies, std::vector<std::string>{"second\nuint256: 7"});
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  // What is signed is what plain streaming signs.
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32), message);
  eip712_stream_abort();
}

TEST(Eip712Stream, CertifiedRestWalkIsSkippedWhenFieldsShowEveryValue) {
  const std::map<std::string, Struct> types = mailTypes();
  const std::string message = plainHash("Mail", types, mailValue);
  g_covered = {{1, 0}, {1, 1}};
  const std::vector<Phase> phases = certifiedWalk("Mail", types, mailValue, 2);
  g_covered.clear();
  ASSERT_EQ(phases.size(), 3u);
  const Rest rest = restWalk(types, mailValue);
  EXPECT_FALSE(rest.walked);
  EXPECT_EQ(rest.bodies, std::vector<std::string>());
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32), message);
  eip712_stream_abort();
}

TEST(Eip712Stream, CertifiedRestWalkDeclinedCancels) {
  const std::map<std::string, Struct> types = mailTypes();
  g_covered = {{1, 0}};
  certifiedWalk("Mail", types, mailValue, 1);
  const Rest rest = restWalk(types, mailValue, 0);
  g_covered.clear();
  EXPECT_EQ(rest.bodies, std::vector<std::string>{"second\nuint256: 7"});
  EXPECT_EQ(eip712_stream_next()->kind, EIP712_REQ_CANCELLED);
  eip712_stream_abort();
}

TEST(Eip712Stream, CertifiedRestWalkMustHashWhatTheFieldsHashed) {
  const std::map<std::string, Struct> types = mailTypes();
  g_covered = {{1, 0}};
  certifiedWalk("Mail", types, mailValue, 1);
  restWalk(types, mailValueChanged);
  g_covered.clear();
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_FAIL);
  EXPECT_STREQ(eip712_stream_next()->error,
               "Certified EIP-712 value was not found");
  eip712_stream_abort();
}

// The CoW order's definition shows its amounts, tokens, receiver, expiry and
// fee; the other five values are shown raw, once each, in message order.
TEST(Eip712Stream, CertifiedCowOrderRestWalkShowsTheUnlabelledValues) {
  const std::map<std::string, Struct> types = cowTypes();
  const std::string message = plainHash("Order", types, cowValue);
  g_covered = {{1, 0}, {1, 1}, {1, 2}, {1, 3}, {1, 4}, {1, 5}, {1, 7}};
  certifiedWalk("Order", types, cowValue, 8);
  const Rest rest = restWalk(types, cowValue);
  g_covered.clear();
  std::vector<std::string> paths;  // a continuation page names no path
  for (const std::string& body : rest.bodies)
    if (body.find('\n') != std::string::npos)
      paths.push_back(body.substr(0, body.find('\n')));
  EXPECT_EQ(paths,
            (std::vector<std::string>{"appData", "kind", "partiallyFillable",
                                      "sellTokenBalance", "buyTokenBalance"}));
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32), message);
  eip712_stream_abort();
}

// A warning and a long value were shown by the first field walk: the last
// walk shows only what is left, here the approve's bytes, never the warning
// or the blob again.
TEST(Eip712Stream, CertifiedRestWalkRepeatsNothingTheFirstWalkShowed) {
  std::map<std::string, Struct> types;
  addMember(types["EIP712Domain"], "chainId",
            mkSized(EthereumTypedDataStructAck_EthereumDataType_UINT, 32));
  const Field bytes = mk(EthereumTypedDataStructAck_EthereumDataType_BYTES);
  addMember(types["Call"], "data", bytes);
  addMember(types["Call"], "blob", bytes);
  const std::vector<Phase> phases =
      certifiedWalk("Call", types, warnedValue, 1);
  ASSERT_EQ(phases.size(), 2u);
  ASSERT_FALSE(phases[1].titles.empty());
  EXPECT_EQ(phases[1].titles[0], "UNLIMITED approval");
  const Rest rest = restWalk(types, warnedValue);
  ASSERT_FALSE(rest.bodies.empty());
  EXPECT_EQ(rest.bodies[0].rfind("data", 0), 0u) << rest.bodies[0];
  std::string shown;
  for (size_t i = 0; i < rest.bodies.size(); i++) {
    EXPECT_EQ(rest.titles[i].rfind("EIP-712 Message", 0), 0u);
    shown += rest.bodies[i];
  }
  // The whole approve call, spender and amount included, exactly once.
  const std::string approve = hexText(warnedValue({1, 0}));
  const size_t at = shown.find(approve);
  EXPECT_NE(at, std::string::npos) << shown;
  if (at != std::string::npos)
    EXPECT_EQ(shown.find(approve, at + 1), std::string::npos) << shown;
  EXPECT_EQ(shown.find("blob"), std::string::npos) << shown;
  ASSERT_EQ(eip712_stream_next()->kind, EIP712_REQ_DONE);
  EXPECT_EQ(hexOf(eip712_stream_next()->message_hash, 32),
            phases[1].message_hash);
  eip712_stream_abort();
}

// setup()'s module call is recognised only as Safe's SafeToL2Setup calling
// setupToL2 with Safe's SafeL2, each pinned on the transaction's chain
// (safe-deployments 685f22be). zkSync's own deployments count only on 324.
TEST(Eip712Stream, SafeToL2SetupIsPinnedPerChain) {
  auto addr = [](const char* hex) {
    std::vector<uint8_t> out(20);
    EXPECT_EQ(40u, strlen(hex)) << hex;
    for (size_t i = 0; i < 20 && 2 * i + 1 < strlen(hex); i++) {
      EXPECT_TRUE(isxdigit((unsigned char)hex[2 * i]) &&
                  isxdigit((unsigned char)hex[2 * i + 1]))
          << hex;
      out[i] = (uint8_t)std::stoul(std::string(hex + 2 * i, 2), nullptr, 16);
    }
    return out;
  };
  auto call = [](const std::vector<uint8_t>& singleton) {
    std::vector<uint8_t> out(36, 0);
    const uint8_t selector[4] = {0xfe, 0x51, 0xf6, 0x43};
    memcpy(out.data(), selector, 4);
    memcpy(out.data() + 16, singleton.data(), 20);
    return out;
  };
  const auto setup141 = addr("bd89a1ce4dde368ffab0ec35506eece0b1ffdc54");
  const auto setup150 = addr("900c7589200010d6c6ecaae5b06ebe653bc2d82a");
  const auto setup141zk = addr("199a9df0224031c20cc27083a4164c9c8f1bcb39");
  const auto l2141 = addr("29fcb43b46531bca003ddc8fcb67ffe91900c762");
  const auto l2150 = addr("edd160febbd92e350d4d398fb636302fccd67c7e");
  const auto l2141zk = addr("610fca2e0279fa1f8c00c8c2f71df522ad469380");
  const auto safe141 = addr("41675c099f32341bf84bfc5382af534df5c7461a");
  for (uint64_t chain :
       {1ull, 10ull, 56ull, 100ull, 137ull, 8453ull, 42161ull}) {
    EXPECT_TRUE(
        eip712_safe_setup_to_l2(chain, setup141.data(), call(l2141).data()))
        << chain;
    EXPECT_TRUE(
        eip712_safe_setup_to_l2(chain, setup150.data(), call(l2150).data()))
        << chain;
    EXPECT_FALSE(
        eip712_safe_setup_to_l2(chain, setup141zk.data(), call(l2141).data()))
        << chain;
    EXPECT_FALSE(
        eip712_safe_setup_to_l2(chain, setup141.data(), call(safe141).data()))
        << chain;
    EXPECT_FALSE(
        eip712_safe_setup_to_l2(chain, l2141.data(), call(l2141).data()))
        << chain;
  }
  EXPECT_TRUE(
      eip712_safe_setup_to_l2(324, setup141zk.data(), call(l2141zk).data()));
  EXPECT_FALSE(
      eip712_safe_setup_to_l2(1, setup141zk.data(), call(l2141zk).data()));
  // A chain with no pinned deployment, and one that only aliases chain 1.
  EXPECT_FALSE(eip712_safe_setup_to_l2(5, setup141.data(), call(l2141).data()));
  EXPECT_FALSE(eip712_safe_setup_to_l2((1ull << 32) | 1, setup141.data(),
                                       call(l2141).data()));
  auto dirty = call(l2141);
  dirty[4] = 1;
  EXPECT_FALSE(eip712_safe_setup_to_l2(1, setup141.data(), dirty.data()));
  auto other = call(l2141);
  std::copy_n(fromHex("ef2624ae").begin(), 4, other.begin());
  const char method[] = "migrateToL2(address)";
  uint8_t digest[32];
  keccak_256(reinterpret_cast<const uint8_t*>(method), sizeof(method) - 1,
             digest);
  ASSERT_EQ(0, memcmp(digest, other.data(), 4));
  EXPECT_FALSE(eip712_safe_setup_to_l2(1, setup141.data(), other.data()));
  EXPECT_FALSE(eip712_safe_setup_to_l2(1, nullptr, call(l2141).data()));
  EXPECT_FALSE(eip712_safe_setup_to_l2(1, setup141.data(), nullptr));
}

TEST(Eip712Constants, MatchCanonicalPreimages) {
#define EIP712_FIXED(name, text, digest)                                   \
  do {                                                                     \
    static_assert(sizeof(digest) == 33, "expected a complete Keccak-256"); \
    uint8_t actual[32];                                                    \
    keccak_256(reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1,   \
               actual);                                                    \
    EXPECT_EQ(0, memcmp(actual, digest, sizeof(actual))) << #name;         \
  } while (false);
#include "keepkey/firmware/eip712_fixed.def"
#undef EIP712_FIXED
}
