// 1,000 consecutive execute() calls to the Base Universal Router the Uniswap
// app sends to (0xd6145b2D3F379919E8CdEda7B97e37c4b2Ca9c40, UR 2.1.2, all
// callers, base.blockscout.com 2026-10-04): the D-021 sample. Packed by
// scripts/uniswap/gen_ur_vectors.py pack; scripts/uniswap/v4_classify.py
// reproduces the D-021 counts from the same file.
#include <cstdint>
#include <fstream>
#include <set>
#include <utility>
#include <string>
#include <vector>
namespace urs {
struct Call {
  std::string tx;
  bool ok;                     // status on chain
  std::vector<uint8_t> value;  // msg.value, 32 bytes big-endian
  std::vector<uint8_t> calldata;
};
// Records: hash(32) | status(1) | msg.value(32) | length(4, big-endian) |
// calldata.
inline std::vector<Call> read_calls(std::istream& input) {
  // The checked-in D-021 corpus occupies about 1.1 MiB. Charge the header
  // and payload against a 2 MiB budget before allocating each payload.
  size_t remaining = 2 * 1024 * 1024;
  std::vector<Call> rows;
  std::set<std::string> hashes;
  static const char* d = "0123456789abcdef";
  for (size_t i = 0; i < 1000; ++i) {
    uint8_t h[69];
    if (remaining < sizeof(h) ||
        !input.read(reinterpret_cast<char*>(h), sizeof(h)) || h[32] > 1)
      return {};
    remaining -= sizeof(h);
    size_t len = ((size_t)h[65] << 24) | ((size_t)h[66] << 16) |
                 ((size_t)h[67] << 8) | h[68];
    if (len < 4 || len > remaining) return {};
    remaining -= len;
    Call c;
    c.tx = "0x";
    for (size_t k = 0; k < 32; k++) {
      c.tx += d[h[k] >> 4];
      c.tx += d[h[k] & 15];
    }
    if (!hashes.insert(c.tx).second) return {};
    c.ok = h[32] != 0;
    c.value.assign(h + 33, h + 65);
    c.calldata.resize(len);
    if (!input.read(reinterpret_cast<char*>(c.calldata.data()), len)) return {};
    rows.push_back(std::move(c));
  }
  if (input.peek() != std::istream::traits_type::eof() || input.bad())
    return {};
  return rows;
}

inline const std::vector<Call>& calls() {
  static const std::vector<Call> v = [] {
    std::ifstream f(UR_SAMPLE_PATH, std::ios::binary);
    return read_calls(f);
  }();
  return v;
}
}  // namespace urs
