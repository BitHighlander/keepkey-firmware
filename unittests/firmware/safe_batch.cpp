#include <gtest/gtest.h>

#include <algorithm>
#include <vector>

extern "C" {
#include "keepkey/firmware/safe_batch.h"
}

namespace {
std::vector<uint8_t> batch(unsigned count = 2) {
  std::vector<uint8_t> out(68);
  out[0] = 0x8d;
  out[1] = 0x80;
  out[2] = 0xff;
  out[3] = 0x0a;
  out[35] = 32;
  for (unsigned i = 0; i < count; i++) {
    out.push_back(0);
    out.insert(out.end(), 20, static_cast<uint8_t>(i + 1));
    out.insert(out.end(), 31, 0);
    out.push_back(i + 1);
    out.insert(out.end(), 31, 0);
    out.push_back(4);
    out.insert(out.end(), {0xaa, 0xbb, 0xcc, static_cast<uint8_t>(i)});
  }
  const uint32_t size = out.size() - 68;
  for (unsigned i = 0; i < 4; i++) out[67 - i] = size >> (i * 8);
  while ((out.size() - 68) % 32) out.push_back(0);
  return out;
}

bool accepts(const std::vector<uint8_t>& data, size_t chunk,
             uint16_t wanted = 0, SafeBatch* selected = nullptr) {
  SafeBatch b{};
  if (!safe_batch_begin(&b, data.size(), wanted)) return false;
  for (size_t i = 0; i < data.size(); i += chunk) {
    if (!safe_batch_feed(&b, data.data() + i, std::min(chunk, data.size() - i)))
      return false;
  }
  if (!safe_batch_finish(&b)) return false;
  if (selected) *selected = b;
  return true;
}
}  // namespace

TEST(SafeBatch, LocatesEachCallAcrossEveryChunkBoundary) {
  const auto bytes = batch();
  constexpr size_t header = 1 + 20 + 32 + 32;  // operation, to, value, length
  constexpr size_t payload = 4;
  for (size_t size = 1; size <= bytes.size(); ++size) {
    SCOPED_TRACE(size);
    for (uint16_t index : {0, 1}) {
      SCOPED_TRACE(index);
      SafeBatch b{};
      ASSERT_TRUE(accepts(bytes, size, index, &b));
      const size_t start = 68 + index * (header + payload);
      EXPECT_EQ(2, b.count);
      EXPECT_EQ(start + header, b.offset);
      EXPECT_EQ(payload, b.length);
      EXPECT_TRUE(
          std::equal(b.to, b.to + sizeof(b.to), bytes.begin() + start + 1));
      EXPECT_TRUE(std::equal(b.value, b.value + sizeof(b.value),
                             bytes.begin() + start + 1 + sizeof(b.to)));
      ASSERT_EQ(payload, b.prefix_length);
      EXPECT_TRUE(std::equal(b.prefix, b.prefix + payload,
                             bytes.begin() + start + header));
    }
    EXPECT_FALSE(accepts(bytes, size, 2));
  }
}

TEST(SafeBatch, RefusesDelegatecallsEvenAfterTheSelectedCall) {
  for (size_t position : {68u, 68u + 89u}) {
    auto bytes = batch();
    bytes[position] = 1;
    EXPECT_FALSE(accepts(bytes, 1));
  }
}

TEST(SafeBatch, HeaderBoundsCannotWrapAtUint32Limit) {
  SafeBatch b{};
  ASSERT_TRUE(safe_batch_begin(&b, UINT32_MAX, 0));
  // Equivalent parser position after streaming a large preceding payload.
  b.received = b.next = UINT32_MAX - 40u;
  b.packed_end = UINT32_MAX;
  const uint8_t call = 0;
  EXPECT_FALSE(safe_batch_feed(&b, &call, 1));
  EXPECT_FALSE(safe_batch_finish(&b));
}

TEST(SafeBatch, RefusesTruncationTrailingBytesDirtyPaddingAndHugeLengths) {
  const auto original = batch();
  for (size_t size = 0; size < original.size(); size++) {
    std::vector<uint8_t> truncated(original.begin(), original.begin() + size);
    EXPECT_FALSE(accepts(truncated, 7));
  }
  for (size_t at :
       std::vector<size_t>{0, 4, 35, 36, 67, 68 + 53, original.size() - 1}) {
    auto bad = original;
    bad[at] ^= 1;
    EXPECT_FALSE(accepts(bad, 7));
  }
  auto trailing = original;
  trailing.insert(trailing.end(), 32, 0);
  EXPECT_FALSE(accepts(trailing, 7));
  EXPECT_FALSE(accepts(batch(0), 1));
  EXPECT_TRUE(accepts(batch(SAFE_BATCH_MAX_CALLS), 1024));
  EXPECT_FALSE(accepts(batch(SAFE_BATCH_MAX_CALLS + 1), 1024));
}

namespace {
/* One CALL of `size` data bytes, packed as MultiSend's multiSend(bytes). */
std::vector<uint8_t> single_call(uint32_t size) {
  std::vector<uint8_t> out(SAFE_BATCH_PREFIX);
  const uint8_t selector[4] = {0x8d, 0x80, 0xff, 0x0a};
  std::copy(selector, selector + 4, out.begin());
  out[35] = 32;
  out.push_back(0);
  out.insert(out.end(), 20, 0x11);
  out.insert(out.end(), 32, 0);  // value
  out.insert(out.end(), 28, 0);  // dataLength, high bytes
  for (int shift = 24; shift >= 0; shift -= 8) out.push_back(size >> shift);
  out.insert(out.end(), size, 0x5a);
  const uint32_t packed = out.size() - SAFE_BATCH_PREFIX;
  for (unsigned i = 0; i < 4; i++)
    out[SAFE_BATCH_PREFIX - 1 - i] = packed >> (i * 8);
  while ((out.size() - SAFE_BATCH_PREFIX) % 32) out.push_back(0);
  return out;
}
}  // namespace

// A call's length word is read a byte at a time. Before its last byte the
// partial word must never be taken for the call's end: a first call with
// dataLength 0x9800..0x98ff has 0x98 == 152 == its own header byte 83 + 1.
TEST(SafeBatch, APartialLengthWordIsNotTheEndOfTheCall) {
  for (uint32_t size : {0x9800u, 0x98ffu, 0x9700u, 0u, 1u}) {
    SCOPED_TRACE(size);
    const auto bytes = single_call(size);
    ASSERT_EQ(bytes.size() % 32, SAFE_BATCH_PREFIX % 32);
    for (size_t chunk : {size_t{1}, size_t{85}, bytes.size()}) {
      SafeBatch b{};
      ASSERT_TRUE(safe_batch_begin(&b, bytes.size(), 0));
      for (size_t i = 0; i < bytes.size(); i += chunk)
        ASSERT_TRUE(safe_batch_feed(&b, bytes.data() + i,
                                    std::min(chunk, bytes.size() - i)));
      ASSERT_TRUE(safe_batch_finish(&b));
      EXPECT_EQ(b.count, 1);
      EXPECT_EQ(b.offset, SAFE_BATCH_PREFIX + 85u);
      EXPECT_EQ(b.length, size);
    }
  }
}

// A call whose dataLength runs past the packed length is refused, however
// little past it.
TEST(SafeBatch, RefusesACallLongerThanThePackedBytes) {
  auto bytes = single_call(40);
  const size_t length_low = SAFE_BATCH_PREFIX + 84;
  ASSERT_EQ(bytes[length_low], 40);
  bytes[length_low] = 41;
  EXPECT_FALSE(accepts(bytes, 1));
  EXPECT_FALSE(accepts(bytes, bytes.size()));
}
