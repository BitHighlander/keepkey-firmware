// Plans and reviews of every D-021 sample call, every vector, and 2,304
// mutated V4 calls, as the independent Python model reads them
// (scripts/uniswap/gen_ur_vectors.py expect). One line per call:
//   key [base-key n off:byte...] D 0
//   key [...] D 1 n {kind tin tout rcpt amount limit payer expiration}*n
//     H nh hook* S 0
//   key [...] D 1 ... S 1 exact_in in_eth out_eth tin tout amount_in
//     amount_out rcpt rcpt_is_sender has_permit ptoken pamount pexp
//     has_fee bips fee_amount fee_rcpt
#include <cstdint>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
extern "C" {
#include "keepkey/firmware/uniswap_ur.h"
}
namespace ure {
struct Step {
  int kind;
  std::string tin, tout, rcpt, amount, limit;
  int payer;
  uint64_t exp;
};
struct Expect {
  std::string key, base;  // base: the sample hash or v4x key being edited
  std::vector<std::pair<size_t, uint8_t>> edits;
  bool decoded = false, reviewed = false;
  std::vector<Step> steps;
  std::vector<std::string> hooks;
  std::vector<std::string> review;  // the S 1 fields, in order
};

constexpr size_t kCalls = 1476;
constexpr size_t kEditedCalls = 2304;

// Require a canonical unsigned decimal. Never truncate an offset or a byte.
inline bool decimal(const std::string& text, size_t* out) {
  if (text.empty() || (text.size() > 1 && text.front() == '0')) return false;
  size_t value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
    size_t digit = c - '0';
    if (value > (SIZE_MAX - digit) / 10) return false;
    value = value * 10 + digit;
  }
  *out = value;
  return true;
}

inline bool read_row(std::istream& in, Expect& e) {
  std::string t;
  size_t n;
  auto count = [&] { return (in >> t) && decimal(t, &n); };
  if (!(in >> e.key)) return false;
  if (e.key.compare(0, 3, "mut") == 0) {
    if (!(in >> e.base) || !count() || n < 1 || n > 3) return false;
    for (size_t i = 0; i < n; i++) {
      if (!(in >> t)) return false;
      const size_t c = t.find(':');
      size_t at, byte;
      if (c == std::string::npos || !decimal(t.substr(0, c), &at) ||
          !decimal(t.substr(c + 1), &byte) || byte > UINT8_MAX)
        return false;
      e.edits.push_back({at, (uint8_t)byte});
    }
  }
  auto flag = [&](const char* tag, bool& bit) {
    if (!(in >> t) || t != tag || !(in >> t) || (t != "0" && t != "1"))
      return false;
    bit = t == "1";
    return true;
  };
  if (!flag("D", e.decoded)) return false;
  if (e.decoded) {
    if (!count() || n > UR_MAX_STEPS) return false;
    for (size_t i = 0; i < n; i++) {
      Step s;
      if (!(in >> s.kind >> s.tin >> s.tout >> s.rcpt >> s.amount >> s.limit >>
            s.payer >> s.exp))
        return false;
      e.steps.push_back(s);
    }
    if (!(in >> t) || t != "H" || !count() || n > UR_MAX_HOOKS) return false;
    for (size_t i = 0; i < n; i++) {
      if (!(in >> t)) return false;
      e.hooks.push_back(t);
    }
    if (!flag("S", e.reviewed)) return false;
    if (e.reviewed) {
      e.review.resize(17);
      for (auto& field : e.review)
        if (!(in >> field)) return false;
    }
  }
  return !(in >> t) && in.eof();
}

// Keep the checked-in corpus all-or-nothing. Bound the line before reading
// any counts or growing a container, including for a missing newline.
inline std::vector<Expect> read_all(std::istream& f) {
  std::vector<Expect> rows;
  std::set<std::string> keys;
  size_t edited = 0;
  char line[4096];
  while (f.getline(line, sizeof(line))) {
    if (f.eof() || (size_t)f.gcount() != std::strlen(line) + 1 ||
        rows.size() >= kCalls + kEditedCalls)
      return {};
    std::istringstream in(line);
    Expect e;
    if (!read_row(in, e) || !keys.insert(e.key).second) return {};
    if (!e.base.empty()) {
      if (e.key != "mut" + std::to_string(edited) || !keys.count(e.base) ||
          (e.base.compare(0, 2, "0x") && e.base.compare(0, 3, "v4x")))
        return {};
      ++edited;
    }
    rows.push_back(std::move(e));
  }
  if (!f.eof() || f.bad() || rows.size() != kCalls + kEditedCalls ||
      edited != kEditedCalls)
    return {};
  return rows;
}

inline const std::vector<Expect>& all() {
  static const std::vector<Expect> v = [] {
    std::ifstream f(UR_EXPECTED_PATH);
    return read_all(f);
  }();
  return v;
}
}  // namespace ure
