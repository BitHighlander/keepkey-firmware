// Opt-in review diagnostic, SolanaReplay.DISABLED_DumpCertifiedReviews. Set
// KK_SOL_REPLAY_IN and KK_SOL_REPLAY_OUT and run, as one command:
// ./bin/firmware-unit --gtest_also_run_disabled_tests --gtest_filter=*ED_Dump*
// This exercises the review builders without checking the schema signature.
// The issuer "Solana TEST ONLY" and fingerprint "00000000" are synthetic.
//
// Input, one case per line, tab separated:
//   C name msg_hex signer_index payload_hex cert_hex root_pub_hex
//   T name mint_hex symbol decimals sig_hex           (token definitions)
// Case names are unique and not empty; every T row names a case. Only
// payload_hex, cert_hex, symbol and sig_hex may be empty, so a T row may end
// in a tab; every other field is required.
// Output has four tab-separated columns per row, the first being the case
// name. The other three columns, in emission order, are
//   ix       index   type=<n> external=<0|1> data_len=<n>  (per instruction)
//   applies  0|1     <empty>                              (schema matched)
//   text     title   body                                 (text screen)
//   bytes    title   lowercase hex                         (paged bytes)
//   review   0|1     <empty>                              (review completed)
// Titles and text bodies escape backslash, newline and tab as \\, \n and \t.
// A zero result is recorded for inspection, including for negative cases.
extern "C" {
#include "keepkey/firmware/clearsign_root.h"
#include "keepkey/firmware/solana.h"
}

#include "gtest/gtest.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {
bool replay_symbol(const std::string& text, SolanaTokenInfo* token) {
  if (text.size() >= sizeof(token->symbol) ||
      text.find('\0') != std::string::npos)
    return false;
  memcpy(token->symbol, text.c_str(), text.size() + 1);
  token->has_symbol = true;
  return true;
}

bool replay_number(const std::string& text, uint32_t* out) {
  if (text.empty()) return false;
  uint32_t value = 0;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    const uint32_t digit = ch - '0';
    if (value > (UINT32_MAX - digit) / 10) return false;
    value = value * 10 + digit;
  }
  *out = value;
  return true;
}

// Tab-separated columns, keeping empty ones (a trailing one too).
std::vector<std::string> replay_columns(const std::string& line) {
  std::vector<std::string> cols;
  for (size_t start = 0;;) {
    const size_t tab = line.find('\t', start);
    cols.push_back(line.substr(start, tab - start));
    if (tab == std::string::npos) return cols;
    start = tab + 1;
  }
}

std::vector<uint8_t> unhex(const std::string& h) {
  std::vector<uint8_t> o;
  for (size_t i = 0; i + 1 < h.size(); i += 2)
    o.push_back((uint8_t)strtol(h.substr(i, 2).c_str(), nullptr, 16));
  return o;
}
std::string hex(const uint8_t* p, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += d[p[i] >> 4];
    s += d[p[i] & 15];
  }
  return s;
}
std::string esc(const std::string& s) {
  std::string o;
  for (char c : s) {
    if (c == '\\')
      o += "\\\\";
    else if (c == '\n')
      o += "\\n";
    else if (c == '\t')
      o += "\\t";
    else
      o += c;
  }
  return o;
}

struct Out {
  std::string name;
  std::ofstream* f;
};
bool emit(void* ctx, const char* title, const char* body, const uint8_t* bytes,
          uint16_t n) {
  Out* o = (Out*)ctx;
  if (bytes) {
    *o->f << o->name << "\tbytes\t" << esc(title) << "\t" << hex(bytes, n)
          << "\n";
  } else {
    *o->f << o->name << "\ttext\t" << esc(title) << "\t" << esc(body) << "\n";
  }
  return true;
}

}  // namespace

TEST(SolanaReplay, ColumnsKeepEmptyFields) {
  EXPECT_EQ((std::vector<std::string>{"T", "name", "00", "SYM", "6", ""}),
            replay_columns("T\tname\t00\tSYM\t6\t"));
  EXPECT_EQ((std::vector<std::string>{"C", "", "x"}), replay_columns("C\t\tx"));
  EXPECT_EQ(std::vector<std::string>{""}, replay_columns(""));
}

TEST(SolanaReplay, TokenSymbolMustFitWithoutTruncation) {
  SolanaTokenInfo token{};
  const std::string limit(sizeof(token.symbol) - 1, 'A');
  token.symbol[limit.size()] = '!';
  ASSERT_TRUE(replay_symbol(limit, &token));
  EXPECT_TRUE(token.has_symbol);
  EXPECT_EQ(0, memcmp(token.symbol, limit.c_str(), sizeof(token.symbol)));
  EXPECT_FALSE(replay_symbol(limit + "B", &token));
  EXPECT_FALSE(replay_symbol(std::string("A\0B", 3), &token));
  EXPECT_EQ(0, memcmp(token.symbol, limit.c_str(), sizeof(token.symbol)));
}

TEST(SolanaReplay, DISABLED_DumpCertifiedReviews) {
  const char* in = getenv("KK_SOL_REPLAY_IN");
  const char* out = getenv("KK_SOL_REPLAY_OUT");
  ASSERT_TRUE(in && *in && out && *out)
      << "Set KK_SOL_REPLAY_IN and KK_SOL_REPLAY_OUT for the replay diagnostic";
  std::ifstream f(in);
  ASSERT_TRUE(f) << in;
  std::string line;
  std::map<std::string, std::vector<std::vector<std::string>>> tokens;
  std::vector<std::vector<std::string>> cases;
  while (std::getline(f, line)) {
    if (line.empty()) continue;
    const std::vector<std::string> cols = replay_columns(line);
    ASSERT_TRUE((cols[0] == "T" && cols.size() == 6) ||
                (cols[0] == "C" && cols.size() == 7));
    for (size_t i : {2u, 4u, 5u, 6u}) {
      if (cols[0] == "T" && (i == 4 || i == 6)) continue;
      ASSERT_EQ(0u, cols[i].size() % 2);
      ASSERT_EQ(std::string::npos,
                cols[i].find_first_not_of("0123456789ABCDEFabcdef"));
    }
    if (cols[0] == "T") tokens[cols[1]].push_back(cols);
    if (cols[0] == "C") cases.push_back(cols);
  }
  ASSERT_TRUE(f.eof() && !f.bad()) << in;
  ASSERT_FALSE(cases.empty());
  // A token row is matched to its case by name alone.
  std::set<std::string> names;
  for (const auto& c : cases) {
    ASSERT_FALSE(c[1].empty()) << "A case without a name";
    ASSERT_TRUE(names.insert(c[1]).second) << "Duplicate case " << c[1];
  }
  for (const auto& t : tokens)
    ASSERT_EQ(1u, names.count(t.first)) << "Token rows for no case " << t.first;
  std::ofstream o(out);
  ASSERT_TRUE(o) << out;
  for (const auto& c : cases) {
    const std::string name = c[1];
    const auto raw = unhex(c[2]);
    uint32_t signer_ix;
    ASSERT_TRUE(replay_number(c[3], &signer_ix));
    const auto payload = unhex(c[4]);
    const auto cert = unhex(c[5]);
    const auto root = unhex(c[6]);
    struct ResetRoot {
      ~ResetRoot() { clearsign_root_set_test_root(nullptr); }
    } reset;
    ASSERT_EQ(33u, root.size());
    clearsign_root_set_test_root(root.data());

    static SolanaParsedTx tx;
    memset(&tx, 0, sizeof(tx));
    ASSERT_NE(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_MALFORMED)
        << name;
    ASSERT_LT(signer_ix, tx.num_required_sigs);
    ASSERT_LT(signer_ix, tx.num_accounts);
    const uint8_t* signer = tx.accounts[signer_ix];

    static SolanaSignTx msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_clearsign_certificate = true;
    ASSERT_LE(cert.size(), sizeof(msg.clearsign_certificate.bytes));
    ASSERT_LE(tokens[name].size(),
              sizeof(msg.token_info) / sizeof(msg.token_info[0]));
    msg.clearsign_certificate.size = cert.size();
    if (!cert.empty())
      memcpy(msg.clearsign_certificate.bytes, cert.data(), cert.size());
    for (const auto& t : tokens[name]) {
      SolanaTokenInfo* ti = &msg.token_info[msg.token_info_count++];
      const auto mint = unhex(t[2]);
      const auto sig = unhex(t[5]);
      ASSERT_EQ(32u, mint.size());
      ASSERT_LE(sig.size(), sizeof(ti->signature.bytes));
      ti->has_mint = true;
      ti->mint.size = 32;
      memcpy(ti->mint.bytes, mint.data(), 32);
      ASSERT_TRUE(replay_symbol(t[3], ti)) << name;
      ti->has_decimals = true;
      ASSERT_TRUE(replay_number(t[4], &ti->decimals));
      ti->has_signature = true;
      ti->signature.size = sig.size();
      if (!sig.empty()) memcpy(ti->signature.bytes, sig.data(), sig.size());
      ti->has_signer_key_id = true;
      ti->signer_key_id = METADATA_KEYID_DELEGATE;
    }

    for (uint8_t i = 0; i < tx.num_instructions; i++) {
      const SolanaParsedInstruction* pi = &tx.instructions[i];
      o << name << "\tix\t" << (int)i << "\ttype=" << (int)pi->type
        << " external=" << pi->external << " data_len=" << pi->data_len << "\n";
    }
    static SolanaInstrSchema schema;
    Out sink{name, &o};
    bool ok = false;
    if (solana_isSchemaBundle(payload.data(), payload.size())) {
      SolanaBundleMatch m;
      ok = solana_schemaBundleAppliesCertified(payload.data(), payload.size(),
                                               &tx, signer, &schema, &m);
      o << name << "\tapplies\t" << ok << "\t\n";
      if (ok) {
        ok = solana_buildBundleReview(&msg, &tx, payload.data(), payload.size(),
                                      &m, &schema, signer, "Solana TEST ONLY",
                                      "00000000", emit, &sink);
      }
    } else {
      uint8_t idx = 0;
      ok = solana_parseInstrSchema(payload.data(), payload.size(), &schema) &&
           solana_schemaAppliesCertified(&schema, &tx, signer, &idx);
      o << name << "\tapplies\t" << ok << "\t\n";
      if (ok) {
        ok = solana_buildIntentReview(&msg, &tx, &schema, idx, signer,
                                      "Solana TEST ONLY", "00000000", true,
                                      emit, &sink);
      }
    }
    o << name << "\treview\t" << ok << "\t\n";
  }
  o.close();
  ASSERT_TRUE(o) << out;
}
