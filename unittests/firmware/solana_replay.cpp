// Dumps the certified review of real transactions, produced by the same
// firmware functions the device runs (solana_buildIntentReview /
// solana_buildBundleReview). Set KK_SOL_REPLAY_IN and KK_SOL_REPLAY_OUT to run.
//
// Input, one case per line, tab separated:
//   C name msg_hex signer_index payload_hex cert_hex root_pub_hex
//   T name mint_hex symbol decimals sig_hex           (token definitions)
// Output: "name<TAB>kind<TAB>title<TAB>body" per screen (\n escaped as \\n;
// paged bytes as kind=bytes with hex).
extern "C" {
#include "keepkey/firmware/clearsign_root.h"
#include "keepkey/firmware/solana.h"
}

#include "gtest/gtest.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {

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
    if (c == '\n')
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

TEST(SolanaReplay, DumpCertifiedReviews) {
  const char* in = getenv("KK_SOL_REPLAY_IN");
  const char* out = getenv("KK_SOL_REPLAY_OUT");
  if (!in && !out) {
    printf("Skipping replay without KK_SOL_REPLAY_IN and KK_SOL_REPLAY_OUT\n");
    return;
  }
  ASSERT_TRUE(in && out);
  std::ifstream f(in);
  ASSERT_TRUE(f) << in;
  std::string line;
  std::map<std::string, std::vector<std::vector<std::string>>> tokens;
  std::vector<std::vector<std::string>> cases;
  while (std::getline(f, line)) {
    std::vector<std::string> cols;
    std::stringstream ss(line);
    std::string c;
    while (std::getline(ss, c, '\t')) cols.push_back(c);
    if (cols.empty()) continue;
    if (cols[0] == "T") tokens[cols[1]].push_back(cols);
    if (cols[0] == "C") cases.push_back(cols);
  }
  ASSERT_TRUE(f.eof() && !f.bad()) << in;
  ASSERT_FALSE(cases.empty());
  std::ofstream o(out);
  ASSERT_TRUE(o) << out;
  for (const auto& c : cases) {
    const std::string name = c[1];
    const auto raw = unhex(c[2]);
    const size_t signer_ix = (size_t)atoi(c[3].c_str());
    const auto payload = unhex(c[4]);
    const auto cert = unhex(c[5]);
    const auto root = unhex(c[6]);
    struct ResetRoot {
      ~ResetRoot() { clearsign_root_set_test_root(nullptr); }
    } reset;
    clearsign_root_set_test_root(root.data());

    static SolanaParsedTx tx;
    memset(&tx, 0, sizeof(tx));
    ASSERT_NE(solana_inspectTx(raw.data(), raw.size(), &tx),
              SOL_TX_REVIEW_MALFORMED)
        << name;
    ASSERT_LT(signer_ix, (size_t)tx.num_accounts);
    const uint8_t* signer = tx.accounts[signer_ix];

    static SolanaSignTx msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_clearsign_certificate = true;
    msg.clearsign_certificate.size = cert.size();
    memcpy(msg.clearsign_certificate.bytes, cert.data(), cert.size());
    for (const auto& t : tokens[name]) {
      SolanaTokenInfo* ti = &msg.token_info[msg.token_info_count++];
      const auto mint = unhex(t[2]);
      const auto sig = unhex(t[5]);
      ti->has_mint = true;
      ti->mint.size = 32;
      memcpy(ti->mint.bytes, mint.data(), 32);
      ti->has_symbol = true;
      strncpy(ti->symbol, t[3].c_str(), sizeof(ti->symbol) - 1);
      ti->has_decimals = true;
      ti->decimals = (uint32_t)atoi(t[4].c_str());
      ti->has_signature = true;
      ti->signature.size = sig.size();
      memcpy(ti->signature.bytes, sig.data(), sig.size());
      ti->has_signer_key_id = true;
      ti->signer_key_id = 0x80;
    }

    // The attestation the device verifies first.
    // (signature check is exercised by the emulator replay; here only decode.)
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
