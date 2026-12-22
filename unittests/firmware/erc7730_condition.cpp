#include <gtest/gtest.h>

extern "C" {
#include "keepkey/firmware/erc7730_condition.h"
}

#include <cstring>

namespace {

const Erc7730AbiNode kNodes[] = {
    {ERC7730_ABI_TUPLE, 0, 1, 3, 0},
    {ERC7730_ABI_UINT, 256, 0, 0, 0},
    {ERC7730_ABI_BYTES, 0, 0, 0, 0},
    {ERC7730_ABI_ADDRESS, 0, 0, 0, 0},
};
const Erc7730AbiProgram kProgram{kNodes, 4, 0};

}  // namespace

TEST(Erc7730Condition, EvaluatesAlwaysNeverAndEmptiness) {
  Erc7730Condition condition{1, UINT16_MAX, UINT16_MAX, 0};
  bool visible = false;
  EXPECT_TRUE(
      erc7730_condition_evaluate_basic(&condition, nullptr, nullptr, &visible));
  EXPECT_TRUE(visible);
  condition.opcode = 2;
  EXPECT_TRUE(
      erc7730_condition_evaluate_basic(&condition, nullptr, nullptr, &visible));
  EXPECT_FALSE(visible);

  Erc7730AbiCapture capture{};
  capture.node = 2;
  capture.data[0] = 1;
  constexpr uint8_t is_empty = 4, is_not_empty = 5;
  for (unsigned length : {0u, 1u}) {
    capture.length = length;
    for (auto opcode : {is_empty, is_not_empty}) {
      condition = {opcode, 0, UINT16_MAX, 0};
      const bool expected = opcode == is_empty ? length == 0 : length != 0;
      visible = !expected;
      ASSERT_TRUE(erc7730_condition_evaluate_basic(&condition, &kProgram,
                                                   &capture, &visible));
      EXPECT_EQ(expected, visible)
          << "opcode " << unsigned(opcode) << " length " << length;
    }
  }
}

TEST(Erc7730Condition, ComparesCapturedValuesToTypedLiterals) {
  Erc7730AbiCapture capture{};
  capture.node = 1;
  capture.length = 32;
  capture.data[31] = 7;
  Erc7730Literal literal{};
  literal.kind = 1;
  literal.length = 1;
  literal.value[0] = 7;
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.value[0] = 8;
  EXPECT_FALSE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));

  capture.node = 3;
  memset(capture.data, 0, sizeof(capture.data));
  for (size_t i = 0; i < 20; i++) capture.data[12 + i] = i;
  literal.kind = 5;
  literal.length = 20;
  for (size_t i = 0; i < 20; i++) literal.value[i] = i;
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
}

TEST(Erc7730Condition, EveryEncodingOfUnsignedZeroComparesEqual) {
  Erc7730AbiCapture capture{};
  capture.node = 1;
  capture.length = 32;  // uint256 zero word
  Erc7730Literal literal{};
  literal.kind = 1;
  literal.length = 1;  // compiler form of zero: [0x00]
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.length = 0;  // empty literal
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));

  capture.data[31] = 1;
  EXPECT_FALSE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.length = 1;
  EXPECT_FALSE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.value[0] = 1;
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));

  // Multi-byte values still compare exactly after normalization.
  capture.data[30] = 1;  // 0x0101
  EXPECT_FALSE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.length = 2;
  literal.value[0] = 1;
  literal.value[1] = 1;
  EXPECT_TRUE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
  literal.value[1] = 0;
  EXPECT_FALSE(erc7730_capture_equals_literal(&kProgram, &capture, &literal));
}

TEST(Erc7730Condition, ComparesCanonicalSignedIntegers) {
  Erc7730AbiNode node{};
  node.kind = ERC7730_ABI_INT;
  node.size = 256;
  Erc7730AbiProgram program{&node, 1, 0};
  Erc7730AbiCapture capture{};
  capture.node = 0;
  capture.length = 32;
  memset(capture.data, 0xff, sizeof(capture.data));
  capture.data[31] = 0xfe;
  Erc7730Literal literal{};
  literal.kind = 2;
  literal.length = 1;
  literal.value[0] = 0xfe;
  EXPECT_TRUE(erc7730_capture_equals_literal(&program, &capture, &literal));
  literal.value[0] = 0xfd;
  EXPECT_FALSE(erc7730_capture_equals_literal(&program, &capture, &literal));
}

TEST(Erc7730Condition, RejectsMembershipWithoutAuthenticatedSet) {
  Erc7730Condition condition{6, 0, 0, 0};
  Erc7730AbiCapture capture{};
  capture.node = 1;
  capture.length = 32;
  bool visible = true;
  EXPECT_FALSE(erc7730_condition_evaluate_basic(&condition, &kProgram, &capture,
                                                &visible));
}
