// KKSOLSC1 version 4 (U16, I8, OPAQUE_FIXED, STRING, OPAQUE_TAIL) and KKSOLSCM
// (one through four schemas under one signature). Certified tier only.
extern "C" {
#include "keepkey/firmware/signed_metadata.h"
#include "keepkey/firmware/solana.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/sha2.h"
}
#include "gtest/gtest.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

struct Arg {
  uint8_t type;
  std::string label;
  uint8_t extra = 0;  // TOKEN_AMOUNT mint account, OPAQUE_FIXED width
  uint8_t role = 0;
};

const uint8_t kProg[32] = {0x71};   // a native-less program
const uint8_t kProgB[32] = {0x72};  // a second program
const uint8_t kSystem[32] = {0};
const uint8_t kCompute[32] = {0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32,
                              0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b, 0xe7,
                              0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b,
                              0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00};

void text(std::vector<uint8_t>& p, const std::string& s) {
  p.push_back((uint8_t)s.size());
  p.insert(p.end(), s.begin(), s.end());
}

std::vector<uint8_t> schema(uint8_t version, const uint8_t* program,
                            std::vector<uint8_t> disc, const std::string& prog,
                            const std::string& instr,
                            const std::vector<Arg>& args,
                            const std::vector<std::string>& accounts) {
  std::vector<uint8_t> p = {'K', 'K', 'S', 'O', 'L', 'S', 'C', '1', version};
  p.insert(p.end(), program, program + 32);
  p.push_back((uint8_t)disc.size());
  p.insert(p.end(), disc.begin(), disc.end());
  text(p, prog);
  text(p, instr);
  p.push_back((uint8_t)args.size());
  for (const Arg& a : args) {
    p.push_back(a.type);
    text(p, a.label);
    if (a.type == SOL_SCHEMA_ARG_TOKEN_AMOUNT ||
        a.type == SOL_SCHEMA_ARG_OPAQUE_FIXED) {
      p.push_back(a.extra);
    }
    if (version >= 3) p.push_back(a.role);
  }
  p.push_back((uint8_t)accounts.size());
  for (size_t i = 0; i < accounts.size(); i++) {
    p.push_back((uint8_t)i);
    text(p, accounts[i]);
  }
  if (version >= 3) p.push_back(0);  // no template
  return p;
}

std::vector<uint8_t> bundle(const std::vector<std::vector<uint8_t>>& entries) {
  std::vector<uint8_t> p = {
      'K', 'K', 'S', 'O', 'L', 'S', 'C', 'M', (uint8_t)entries.size()};
  for (const auto& e : entries) {
    p.push_back((uint8_t)(e.size() & 0xff));
    p.push_back((uint8_t)(e.size() >> 8));
    p.insert(p.end(), e.begin(), e.end());
  }
  return p;
}

struct Ix {
  uint8_t program;  // index into keys
  std::vector<uint8_t> accounts;
  std::vector<uint8_t> data;
};

// Legacy message. keys[0] is the (only) signer; the programs are readonly.
std::vector<uint8_t> message(const std::vector<std::vector<uint8_t>>& keys,
                             uint8_t readonly_unsigned,
                             const std::vector<Ix>& ixs) {
  std::vector<uint8_t> m = {1, 0, readonly_unsigned, (uint8_t)keys.size()};
  for (const auto& k : keys) m.insert(m.end(), k.begin(), k.end());
  m.insert(m.end(), 32, 0xBB);  // blockhash
  m.push_back((uint8_t)ixs.size());
  for (const Ix& ix : ixs) {
    m.push_back(ix.program);
    m.push_back((uint8_t)ix.accounts.size());
    m.insert(m.end(), ix.accounts.begin(), ix.accounts.end());
    m.push_back((uint8_t)ix.data.size());
    m.insert(m.end(), ix.data.begin(), ix.data.end());
  }
  return m;
}

std::vector<uint8_t> key(uint8_t fill) {
  return std::vector<uint8_t>(32, fill);
}
std::vector<uint8_t> key(const uint8_t* k) {
  return std::vector<uint8_t>(k, k + 32);
}

struct Screen {
  std::string title, body;
  bool paged;
};
bool collect(void* ctx, const char* title, const char* body,
             const uint8_t* bytes, uint16_t n) {
  auto* v = static_cast<std::vector<Screen>*>(ctx);
  v->push_back({title, bytes ? std::string((const char*)bytes, n) : body,
                bytes != nullptr});
  return true;
}

std::vector<uint8_t> le32(uint32_t n) {
  return {(uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16),
          (uint8_t)(n >> 24)};
}
void cat(std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
  a.insert(a.end(), b.begin(), b.end());
}

static SolanaSignTx msg0;  // no token definitions

// A createPool-shaped instruction: 8-byte disc, three Borsh strings.
const std::vector<uint8_t> kPoolDisc = {1, 2, 3, 4, 5, 6, 7, 8};
std::vector<uint8_t> pool_schema() {
  return schema(4, kProg, kPoolDisc, "Test DBC", "Create pool",
                {{SOL_SCHEMA_ARG_STRING, "Name"},
                 {SOL_SCHEMA_ARG_STRING, "Symbol"},
                 {SOL_SCHEMA_ARG_STRING, "URI"}},
                {"Config", "Creator"});
}
std::vector<uint8_t> pool_data(const std::string& a, const std::string& b,
                               const std::string& c) {
  std::vector<uint8_t> d = kPoolDisc;
  for (const std::string* s : {&a, &b, &c}) {
    cat(d, le32((uint32_t)s->size()));
    d.insert(d.end(), s->begin(), s->end());
  }
  return d;
}
SolanaParsedTx inspect(const std::vector<uint8_t>& raw) {
  static SolanaParsedTx tx;
  memset(&tx, 0, sizeof(tx));
  EXPECT_NE(solana_inspectTx(raw.data(), raw.size(), &tx),
            SOL_TX_REVIEW_MALFORMED);
  return tx;
}

}  // namespace

TEST(SolanaV4, ParsesTheNewTypesAndRefusesThemBeforeVersion4) {
  const std::vector<Arg> args = {{SOL_SCHEMA_ARG_U16, "Market"},
                                 {SOL_SCHEMA_ARG_I8, "Offset"},
                                 {SOL_SCHEMA_ARG_OPAQUE_FIXED, "Cipher", 36},
                                 {SOL_SCHEMA_ARG_STRING, "Name"},
                                 {SOL_SCHEMA_ARG_OPAQUE_TAIL, "Params"}};
  SolanaInstrSchema s;
  auto v4 = schema(4, kProg, {9}, "P", "I", args, {});
  ASSERT_TRUE(solana_parseInstrSchema(v4.data(), v4.size(), &s));
  EXPECT_EQ(s.args[2].width, 36);
  EXPECT_EQ(s.args[4].type, SOL_SCHEMA_ARG_OPAQUE_TAIL);
  // One argument fits v1's limit and reaches each type check independently.
  for (const Arg& arg : args) {
    const auto single = schema(4, kProg, {9}, "P", "I", {arg}, {});
    ASSERT_TRUE(solana_parseInstrSchema(single.data(), single.size(), &s))
        << arg.label;
    for (uint8_t v : {1, 2, 3}) {
      const auto old = schema(v, kProg, {9}, "P", "I", {arg}, {});
      EXPECT_FALSE(solana_parseInstrSchema(old.data(), old.size(), &s))
          << arg.label << " in version " << (int)v;
    }
  }
  // The tail swallows the rest, so it must be last.
  auto tail_first = schema(
      4, kProg, {9}, "P", "I",
      {{SOL_SCHEMA_ARG_OPAQUE_TAIL, "Params"}, {SOL_SCHEMA_ARG_U8, "After"}},
      {});
  EXPECT_FALSE(
      solana_parseInstrSchema(tail_first.data(), tail_first.size(), &s));
  // Fixed opaque width: 1..64.
  for (uint8_t w : {0, 65}) {
    auto bad = schema(4, kProg, {9}, "P", "I",
                      {{SOL_SCHEMA_ARG_OPAQUE_FIXED, "C", w}}, {});
    EXPECT_FALSE(solana_parseInstrSchema(bad.data(), bad.size(), &s)) << (int)w;
  }
  // Unknown type 13.
  auto unknown = schema(4, kProg, {9}, "P", "I", {{13, "X"}}, {});
  EXPECT_FALSE(solana_parseInstrSchema(unknown.data(), unknown.size(), &s));
  // Opaque bytes cannot sit in a sentence.
  auto b = schema(4, kProg, {9}, "P", "I",
                  {{SOL_SCHEMA_ARG_OPAQUE_FIXED, "C", 4}}, {});
  b.back() = 3;
  b.push_back('{');
  b.push_back('0');
  b.push_back('}');
  EXPECT_FALSE(solana_parseInstrSchema(b.data(), b.size(), &s));
}

TEST(SolanaV4, ArgOffsetsDemandExactConsumption) {
  auto sch = pool_schema();
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  uint16_t off[SOL_SCHEMA_MAX_ARGS];
  auto ok = pool_data("Name", "SYM", "https://x.io/m.json");
  ASSERT_TRUE(solana_schemaArgOffsets(&s, ok.data(), ok.size(), off));
  EXPECT_EQ(off[0], 8);
  EXPECT_EQ(off[1], 8 + 4 + 4);
  EXPECT_EQ(off[2], 8 + 4 + 4 + 4 + 3);
  auto longer = ok;
  longer.push_back(0);  // a trailing byte could carry an unshown effect
  EXPECT_FALSE(solana_schemaArgOffsets(&s, longer.data(), longer.size(), off));
  auto shorter = ok;
  shorter.pop_back();
  EXPECT_FALSE(
      solana_schemaArgOffsets(&s, shorter.data(), shorter.size(), off));
  auto nonprint = pool_data("Na\x01me", "SYM", "u");
  EXPECT_FALSE(
      solana_schemaArgOffsets(&s, nonprint.data(), nonprint.size(), off));
  auto del = pool_data("Na\x7fme", "SYM", "u");
  EXPECT_FALSE(solana_schemaArgOffsets(&s, del.data(), del.size(), off));
  // A length that overruns the data, or exceeds the 100-byte cap.
  auto overrun = kPoolDisc;
  cat(overrun, le32(0xFFFFFFFF));
  EXPECT_FALSE(
      solana_schemaArgOffsets(&s, overrun.data(), overrun.size(), off));
  auto big = pool_data(std::string(101, 'a'), "S", "u");
  EXPECT_FALSE(solana_schemaArgOffsets(&s, big.data(), big.size(), off));
  auto edge = pool_data(std::string(100, 'a'), "S", "u");
  EXPECT_TRUE(solana_schemaArgOffsets(&s, edge.data(), edge.size(), off));
  auto empty = pool_data("", "", "");
  EXPECT_TRUE(solana_schemaArgOffsets(&s, empty.data(), empty.size(), off));
}

TEST(SolanaV4, CertifiedReviewShowsEveryStringInFull) {
  auto sch = pool_schema();
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  const auto raw = message(
      {key(0x11), key(0x22), key(0x33), key(kSystem), key(kProg)}, 2,
      {Ix{4, {1, 0}, pool_data("Cat Coin", "CAT", "https://x.io/cat.json")}});
  auto tx = inspect(raw);
  uint8_t idx = 99;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                       "Test", "abcd1234", true, collect,
                                       &got));
  std::string all;
  for (const Screen& sc : got) all += sc.title + "|" + sc.body + "\n";
  EXPECT_NE(all.find("Name|Cat Coin"), std::string::npos) << all;
  for (const auto& sc : got)
    if (sc.title == "Name") EXPECT_TRUE(sc.paged);
  EXPECT_NE(all.find("Symbol|\"CAT\""), std::string::npos) << all;
  EXPECT_NE(all.find("URI|\"https://x.io/cat.json\""), std::string::npos)
      << all;
  // The instruction references key 1 (0x22) before the signer (0x11).
  EXPECT_NE(all.find("\nConfig|3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3\n"),
            std::string::npos)
      << all;
  EXPECT_NE(
      all.find("\nCreator|29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2\n"),
      std::string::npos)
      << all;
  EXPECT_EQ(all.find("..."), std::string::npos) << all;
}

// Audit 2026-12-09 T1 (a targeted Solana fuzz harness): a STRING placed in
// the certified sentence let the transaction's own text read as KeepKey's
// ("Create pool named X. You receive 1000 USDC. Network fee up to 0 SOL").
// The parser refuses that template. Strings with spaces go through the byte
// pager on their own labelled screen, without added quotes.
TEST(SolanaV4, HostStringNeverInsideTheCertifiedSentence) {
  auto with_template = [](std::vector<uint8_t> sch, const std::string& t) {
    sch.pop_back();  // "no template"
    sch.push_back((uint8_t)t.size());
    sch.insert(sch.end(), t.begin(), t.end());
    return sch;
  };
  const auto base =
      schema(4, kProg, {1, 2, 3, 4, 5, 6, 7, 8}, "Test DBC", "Create pool",
             {{SOL_SCHEMA_ARG_STRING, "Name"}}, {"Config"});
  SolanaInstrSchema s;
  for (const char* t : {"Create pool named {0}", "{0}", "Pool {0} at {a0}"}) {
    const auto sch = with_template(base, t);
    EXPECT_FALSE(solana_parseInstrSchema(sch.data(), sch.size(), &s)) << t;
  }
  // This sentence leaves the string out. The byte pager shows the original
  // string under its certified label.
  const auto sch = with_template(base, "Create a pool");
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  const std::string evil = "X. You receive 1000 USDC. Network fee up to 0 SOL";
  std::vector<uint8_t> d = {1, 2, 3, 4, 5, 6, 7, 8};
  cat(d, le32((uint32_t)evil.size()));
  d.insert(d.end(), evil.begin(), evil.end());
  const auto raw =
      message({key(0x11), key(0x22), key(kProg)}, 1, {Ix{2, {1}, d}});
  auto tx = inspect(raw);
  uint8_t idx = 99;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                       "Test", "abcd1234", true, collect,
                                       &got));
  ASSERT_FALSE(got.empty());
  EXPECT_EQ(got[0].title, "Test DBC");
  EXPECT_EQ(got[0].body, "Create a pool");
  size_t named = 0;
  for (const Screen& sc : got) {
    if (sc.title == "Name") {
      EXPECT_TRUE(sc.paged);
      EXPECT_EQ(sc.body, evil);
      named++;
    } else {
      EXPECT_EQ(sc.body.find("You receive 1000"), std::string::npos)
          << sc.title << "|" << sc.body;
    }
  }
  EXPECT_EQ(named, 1u);
}

// No address is ever shortened in a sentence: each placeholder costs its full
// 44 characters, so a template that could not hold them is refused.
TEST(SolanaV4, SentenceAddressesAreWholeAndBudgeted) {
  auto with_template = [](std::vector<uint8_t> sch, const std::string& t) {
    sch.pop_back();
    sch.push_back((uint8_t)t.size());
    sch.insert(sch.end(), t.begin(), t.end());
    return sch;
  };
  const auto base =
      schema(4, kProg, {9}, "P", "Link", {{SOL_SCHEMA_ARG_PUBKEY, "Peer"}},
             {"Pool", "Owner"});
  SolanaInstrSchema s;
  // 6 x 44 = 264 fits the 280-character sentence; 7 x 44 = 308 does not.
  auto six = with_template(base, "{a0}{a1}{0}{a0}{a1}{0}");
  EXPECT_TRUE(solana_parseInstrSchema(six.data(), six.size(), &s));
  auto seven = with_template(base, "{a0}{a1}{0}{a0}{a1}{0}{a0}");
  EXPECT_FALSE(solana_parseInstrSchema(seven.data(), seven.size(), &s));

  const auto sch = with_template(base, "Link {0} to pool {a0} of {a1}");
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  std::vector<uint8_t> d = {9};
  d.insert(d.end(), 32, 0x44);
  const auto raw = message({key(0x11), key(0x22), key(0x33), key(kProg)}, 1,
                           {Ix{3, {1, 2}, d}});
  auto tx = inspect(raw);
  uint8_t idx = 99;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                       "Test", "abcd1234", true, collect,
                                       &got));
  auto b58 = [](uint8_t fill) {
    uint8_t k[32];
    memset(k, fill, sizeof(k));
    char out[64] = {0};
    size_t n = sizeof(out);
    if (!b58enc(out, &n, k, sizeof(k))) {
      ADD_FAILURE() << "b58enc";
      return std::string();
    }
    return std::string(out);
  };
  ASSERT_FALSE(got.empty());
  EXPECT_EQ(got[0].body,
            "Link " + b58(0x44) + " to pool " + b58(0x22) + " of " + b58(0x33));
  for (const Screen& sc : got) {
    EXPECT_EQ(sc.body.find("..."), std::string::npos) << sc.body;
    EXPECT_NE(sc.title, "Peer");  // already whole in the sentence
  }
}

TEST(SolanaV4, TailIsShownAsLengthAndFullDigest) {
  auto sch = schema(
      4, kProg, {7}, "P", "Configure",
      {{SOL_SCHEMA_ARG_U8, "Mode"}, {SOL_SCHEMA_ARG_OPAQUE_TAIL, "Parameters"}},
      {"Config"});
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  std::vector<uint8_t> data = {7, 3};
  for (int i = 0; i < 40; i++) data.push_back((uint8_t)i);
  for (size_t n : {40u, 0u}) {
    SCOPED_TRACE(n);
    data.resize(2 + n);
    const auto raw =
        message({key(0x11), key(0x22), key(kProg)}, 1, {Ix{2, {1}, data}});
    auto tx = inspect(raw);
    uint8_t idx = 99;
    ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
    std::vector<Screen> got;
    ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                         "Test", "abcd1234", true, collect,
                                         &got));
    uint8_t hash[32];
    sha256_Raw(data.data() + 2, n, hash);
    bool length = false, digest = false;
    for (const Screen& sc : got) {
      if (sc.title == "Parameters" &&
          sc.body == std::to_string(n) + " bytes, not decoded")
        length = true;
      if (sc.title == "SHA-256" && sc.paged &&
          sc.body == std::string((const char*)hash, sizeof(hash)))
        digest = true;
    }
    EXPECT_TRUE(length);
    EXPECT_TRUE(digest);
  }
}

TEST(SolanaV4, FixedOpaqueAndSignedOffsetsMatchToken2022Shape) {
  // Token-2022 ConfidentialTransfer ConfigureAccount: [27,2] + 36-byte
  // decryptable zero balance + u64 counter + i8 proof offset.
  auto sch = schema(4, SOL_TOKEN_2022_PROGRAM, {27, 2}, "Token-2022",
                    "Enable private bal",
                    {{SOL_SCHEMA_ARG_OPAQUE_FIXED, "Zero balance", 36},
                     {SOL_SCHEMA_ARG_U64, "Max credits"},
                     {SOL_SCHEMA_ARG_I8, "Proof offset"}},
                    {"Token account", "Mint"});
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  std::vector<uint8_t> data = {27, 2};
  for (int i = 0; i < 36; i++) data.push_back((uint8_t)(0xA0 + i));
  cat(data, {0, 0, 2, 0, 0, 0, 0, 0});  // 131072
  data.push_back(0xFF);                 // -1
  ASSERT_EQ(data.size(), 47u);
  const auto raw =
      message({key(0x11), key(0x22), key(0x33), key(SOL_TOKEN_2022_PROGRAM)}, 1,
              {Ix{3, {1, 2, 0}, data}});
  auto tx = inspect(raw);
  uint8_t idx = 99;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                       "Test", "abcd1234", true, collect,
                                       &got));
  bool cipher = false, offset = false, credits = false;
  for (const Screen& sc : got) {
    if (sc.title == "Zero balance" && sc.paged &&
        sc.body == std::string((const char*)data.data() + 2, 36))
      cipher = true;
    if (sc.title == "Proof offset" && sc.body == "-1") offset = true;
    if (sc.title == "Max credits" && sc.body == "131072") credits = true;
  }
  EXPECT_TRUE(cipher && offset && credits);
  // One byte more or less: not this instruction, so no schema applies.
  for (int delta : {-1, 1}) {
    auto d = data;
    if (delta < 0)
      d.pop_back();
    else
      d.push_back(0);
    const auto r =
        message({key(0x11), key(0x22), key(0x33), key(SOL_TOKEN_2022_PROGRAM)},
                1, {Ix{3, {1, 2, 0}, d}});
    auto t = inspect(r);
    EXPECT_FALSE(solana_schemaAppliesCertified(&s, &t, t.accounts[0], &idx));
  }
}

TEST(SolanaV4, U16ReadsLittleEndian) {
  auto sch =
      schema(4, kProg, {5}, "P", "Open", {{SOL_SCHEMA_ARG_U16, "Market"}}, {});
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(sch.data(), sch.size(), &s));
  const auto raw =
      message({key(0x11), key(kProg)}, 1, {Ix{1, {0}, {5, 0x34, 0x12}}});
  auto tx = inspect(raw);
  uint8_t idx = 99;
  ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
  SolanaSchemaTokenCache cache = {nullptr, nullptr};
  char v[32];
  ASSERT_TRUE(solana_schemaArgValue(&msg0, true, &tx, &tx.instructions[idx],
                                    &s.args[0], tx.instructions[idx].data + 1,
                                    &cache, v, sizeof(v)));
  EXPECT_STREQ(v, "4660");
}

// ---- KKSOLSCM ----

namespace {
std::vector<uint8_t> a_schema() {
  return schema(4, kProg, {0xA1}, "Bundle P", "Deposit",
                {{SOL_SCHEMA_ARG_U8, "Coin"}, {SOL_SCHEMA_ARG_U64, "Units"}},
                {"Custody"});
}
std::vector<uint8_t> b_schema() {
  return schema(4, kProg, {0xB2}, "Bundle P", "Sync", {}, {"Account"});
}
std::vector<uint8_t> a_data(uint8_t coin, uint64_t units) {
  std::vector<uint8_t> d = {0xA1, coin};
  for (int i = 0; i < 8; i++) d.push_back((uint8_t)(units >> (8 * i)));
  return d;
}
std::vector<uint8_t> two_ix_msg(std::vector<uint8_t> second_data = {0xB2}) {
  return message({key(0x11), key(0x22), key(0x33), key(kCompute), key(kProg)},
                 2,
                 {Ix{3, {}, {2, 0x40, 0x0d, 0x03, 0}},  // SetComputeUnitLimit
                  Ix{4, {1}, a_data(1, 12500000)}, Ix{4, {2}, second_data}});
}
}  // namespace

TEST(SolanaV4, CertifiedCreateAccountNamesFunderAccountAndOwner) {
  const auto blob = b_schema();
  SolanaInstrSchema s;
  ASSERT_TRUE(solana_parseInstrSchema(blob.data(), blob.size(), &s));
  std::vector<uint8_t> create(4);
  cat(create, le32(1000000000));
  create.resize(20);
  create[13] = 2;  // 512 bytes
  cat(create, key(0x44));
  for (uint8_t payer : {0, 1}) {
    auto raw =
        message({key(0x11), key(0x22), key(0x33), key(kSystem), key(kProg)}, 2,
                {Ix{3, {payer, 2}, create}, Ix{4, {2}, {0xB2}}});
    raw[0] = 3;  // device, external payer and new account sign
    auto tx = inspect(raw);
    uint8_t idx;
    ASSERT_TRUE(solana_schemaAppliesCertified(&s, &tx, tx.accounts[0], &idx));
    std::vector<Screen> got;
    ASSERT_TRUE(solana_buildIntentReview(&msg0, &tx, &s, idx, tx.accounts[0],
                                         "Test", "abcd1234", true, collect,
                                         &got));
    std::vector<std::string> funding;
    for (const auto& sc : got)
      if (sc.title == "Account space" || sc.title == "New account" ||
          sc.title == "Funded by" || sc.title == "Funding" ||
          sc.title == "Owned by program")
        funding.push_back(sc.title + "|" + sc.body);
    std::vector<std::string> want = {
        "New account|4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4"};
    want.push_back("Account space|512 bytes");
    if (payer)
      want.push_back("Funded by|3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3");
    want.push_back(payer ? "Funding|1.000000000 SOL"
                         : "Funding|You pay 1.000000000 SOL");
    want.push_back(
        "Owned by program|5bV6jUfhDHCQVA1WfKBUnXUsboJgoKgkzkKcxr3joew5");
    EXPECT_EQ(want, funding);
  }
}

TEST(SolanaBundle, ReusedAddressLettersStayWithTheirInstruction) {
  auto entry = schema(3, kProg, {9}, "Sample", "Link", {}, {"Peer"});
  const std::string sentence =
      "{a0} to {a0} via {a0} from {a0} to {a0} via {a0} with {a0}";
  entry.back() = (uint8_t)sentence.size();
  entry.insert(entry.end(), sentence.begin(), sentence.end());
  const auto payload = bundle({entry});
  const auto raw = message({key(0x11), key(0x22), key(0x33), key(kProg)}, 1,
                           {Ix{3, {1}, {9}}, Ix{3, {2}, {9}}});
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildBundleReview(
      &msg0, &tx, payload.data(), payload.size(), &m, &scratch, tx.accounts[0],
      "Test", "abcd1234", collect, &got));
  std::vector<std::string> details;
  for (const auto& page : got) {
    if (page.title == "Sample") {
      EXPECT_NE(std::string::npos, page.body.find("address A"));
      details.push_back("summary");
    }
    if (page.title == "Peer") details.push_back(page.body);
  }
  ASSERT_EQ(4u, details.size());
  for (size_t i = 0; i < 2; ++i) {
    char address[64];
    size_t n = sizeof(address);
    ASSERT_TRUE(b58enc(address, &n, tx.accounts[i + 1], 32));
    EXPECT_EQ("summary", details[i * 2]);
    EXPECT_EQ(std::string("Address A\n") + address, details[i * 2 + 1]);
  }
}

TEST(SolanaBundle, TwoDescribedInstructionsAreBothReviewed) {
  const auto payload = bundle({a_schema(), b_schema()});
  ASSERT_TRUE(solana_isSchemaBundle(payload.data(), payload.size()));
  const auto raw = two_ix_msg();
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  EXPECT_EQ(m.num_matched, 2);
  EXPECT_EQ(m.entry[0], SOL_BUNDLE_NONE);
  EXPECT_EQ(m.entry[1], 0);
  EXPECT_EQ(m.entry[2], 1);
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildBundleReview(
      &msg0, &tx, payload.data(), payload.size(), &m, &scratch, tx.accounts[0],
      "Test", "abcd1234", collect, &got));
  std::string all;
  for (const Screen& sc : got) all += sc.title + "|" + sc.body + "\n";
  EXPECT_NE(all.find("Bundle P|Deposit"), std::string::npos) << all;
  EXPECT_NE(all.find("Bundle P|Sync"), std::string::npos) << all;
  EXPECT_NE(all.find("Units|12500000\n"), std::string::npos) << all;
  EXPECT_NE(all.find("Custody|3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3\n"),
            std::string::npos)
      << all;
  EXPECT_NE(all.find("Account|4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4\n"),
            std::string::npos)
      << all;
  EXPECT_NE(all.find("Network fee up to"), std::string::npos) << all;
  // One fee screen and one provenance screen, not one per instruction.
  size_t fees = 0, prov = 0;
  for (const Screen& sc : got) {
    if (sc.body.find("Network fee up to") != std::string::npos) fees++;
    if (sc.title == "KeepKey ClearSign") prov++;
  }
  EXPECT_EQ(fees, 1u);
  EXPECT_EQ(prov, 1u);
}

TEST(SolanaBundle, LimitsFollowInstructionOrder) {
  const auto spend =
      schema(4, kProg, {0xA1}, "P", "Deposit",
             {{SOL_SCHEMA_ARG_U8, "Coin"},
              {SOL_SCHEMA_ARG_LAMPORTS, "Cost", 0, METADATA_ROLE_SPEND_MAX}},
             {"Custody"});
  const auto receive = schema(
      4, kProg, {0xB2}, "P", "Redeem",
      {{SOL_SCHEMA_ARG_LAMPORTS, "Return", 0, METADATA_ROLE_RECEIVE_MIN}},
      {"Account"});
  const auto payload = bundle({receive, spend});
  const auto raw = two_ix_msg({0xB2, 7, 0, 0, 0, 0, 0, 0, 0});
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildBundleReview(
      &msg0, &tx, payload.data(), payload.size(), &m, &scratch, tx.accounts[0],
      "Test", "abcd1234", collect, &got));
  ASSERT_GE(got.size(), 4u);
  EXPECT_EQ("Limits|You spend at most\n0.012500000 SOL",
            got[1].title + "|" + got[1].body);
  EXPECT_EQ("Limits|You receive at least\n0.000000007 SOL",
            got[3].title + "|" + got[3].body);
}

TEST(SolanaBundle, AnInstructionNoEntryDescribesRefusesTheWholeTransaction) {
  const auto payload = bundle({a_schema(), b_schema()});
  // The final program instruction (after the compute-budget one) carries an
  // unknown discriminator.
  const auto raw = two_ix_msg({0xC3});
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  EXPECT_FALSE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
}

TEST(SolanaBundle, AnInstructionDescribedByTwoEntriesIsRefused) {
  const auto payload = bundle({a_schema(), a_schema(), b_schema()});
  const auto raw = two_ix_msg();
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  EXPECT_FALSE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
}

TEST(SolanaBundle, SeveralProgramsAndAnEntryTheTransactionOmits) {
  auto c = schema(4, kProgB, {0xC3}, "Other P", "Close", {}, {"Account"});
  const auto payload = bundle({a_schema(), c, b_schema()});
  // Entry 1 (kProgB) matches nothing: allowed.
  const auto raw = two_ix_msg();
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  EXPECT_EQ(m.num_matched, 2);
  EXPECT_EQ(m.entry[2], 2);
}

TEST(SolanaBundle, NativeInstructionsAreNeverDescribedByAnEntry) {
  // An entry for the System program cannot stand in for the Transfer decoder.
  auto sys = schema(4, kSystem, {2, 0, 0, 0}, "System", "Transfer",
                    {{SOL_SCHEMA_ARG_U64, "Lamports"}}, {"From", "To"});
  const auto payload = bundle({a_schema(), sys});
  const auto raw =
      message({key(0x11), key(0x22), key(0x33), key(kSystem), key(kProg)}, 2,
              {Ix{4, {1}, a_data(1, 5)},
               Ix{3, {0, 2}, {2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}}});
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  EXPECT_EQ(m.num_matched, 1);  // the Transfer stays native (static companion)
  EXPECT_EQ(m.entry[1], SOL_BUNDLE_NONE);
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildBundleReview(
      &msg0, &tx, payload.data(), payload.size(), &m, &scratch, tx.accounts[0],
      "Test", "abcd1234", collect, &got));
  for (const auto& sc : got)
    if (sc.title == "Limits" &&
        sc.body ==
            "Also sends 0.000000001 SOL to\n"
            "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4")
      return;
  FAIL() << "Missing native transfer";
}

TEST(SolanaBundle, TokenAccountRentAndClosure) {
  const auto payload = bundle({a_schema(), b_schema()});
  const auto raw = message(
      {key(0x11), key(0x22), key(0x33), key(0x44), key(kSystem), key(kProg),
       key(SOL_ATA_PROGRAM), key(SOL_TOKEN_PROGRAM), key(SOL_MEMO_PROGRAM)},
      6,
      {Ix{6, {0, 2, 0, 3, 4, 7}, {1}}, Ix{5, {1}, a_data(1, 5)},
       Ix{7, {2, 0, 0}, {9}}, Ix{8, {}, {'o', 'k'}}});
  auto tx = inspect(raw);
  SolanaInstrSchema scratch;
  SolanaBundleMatch m;
  ASSERT_TRUE(solana_schemaBundleAppliesCertified(
      payload.data(), payload.size(), &tx, tx.accounts[0], &scratch, &m));
  std::vector<Screen> got;
  ASSERT_TRUE(solana_buildBundleReview(
      &msg0, &tx, payload.data(), payload.size(), &m, &scratch, tx.accounts[0],
      "Test", "abcd1234", collect, &got));
  ASSERT_GE(got.size(), 2u);
  EXPECT_EQ("Limits", got[1].title);
  EXPECT_EQ("Network fee up to 0.000005000 SOL", got[1].body);
  std::vector<std::string> effects;
  for (const auto& sc : got)
    if (sc.title == "Side effects" || sc.title == "Memo")
      effects.push_back(sc.title + "|" + sc.body);
  EXPECT_EQ((std::vector<std::string>{
                "Side effects|May open your token account for mint\n"
                "5bV6jUfhDHCQVA1WfKBUnXUsboJgoKgkzkKcxr3joew5\nYou pay its "
                "rent deposit if new",
                "Side effects|Closes token account\n"
                "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4\nall its SOL "
                "returns to you",
                "Memo|ok"}),
            effects);
}

TEST(SolanaBundle, BadFramingIsRefused) {
  const auto good = bundle({a_schema(), b_schema()});
  SolanaInstrSchema s;
  EXPECT_TRUE(solana_parseBundleEntry(good.data(), good.size(), 1, &s));
  EXPECT_FALSE(solana_parseBundleEntry(good.data(), good.size(), 2, &s));
  auto trailing = good;
  trailing.push_back(0);
  EXPECT_FALSE(
      solana_parseBundleEntry(trailing.data(), trailing.size(), 0, &s));
  auto truncated = good;
  truncated.pop_back();
  EXPECT_FALSE(
      solana_parseBundleEntry(truncated.data(), truncated.size(), 0, &s));
  auto zero = good;
  zero[8] = 0;
  EXPECT_FALSE(solana_parseBundleEntry(zero.data(), zero.size(), 0, &s));
  std::vector<std::vector<uint8_t>> entries;
  for (uint8_t i = 1; i <= SOL_BUNDLE_MAX_ENTRIES; ++i)
    entries.push_back(schema(4, kProg, {i}, "P", "Link", {}, {"Peer"}));
  const auto full = bundle(entries);
  ASSERT_TRUE(solana_parseBundleEntry(full.data(), full.size(),
                                      SOL_BUNDLE_MAX_ENTRIES - 1, &s));
  entries.push_back(a_schema());
  const auto many = bundle(entries);
  EXPECT_FALSE(solana_parseBundleEntry(many.data(), many.size(), 0, &s));
  // An entry that is not a schema.
  auto junk = bundle({a_schema()});
  junk[12] ^= 0xFF;
  EXPECT_FALSE(solana_parseBundleEntry(junk.data(), junk.size(), 0, &s));
  // A single schema is not a bundle.
  const auto single = a_schema();
  EXPECT_FALSE(solana_isSchemaBundle(single.data(), single.size()));
}

// Row 90: the Token-2022 confidential-balance key derivation signs
// "solana-conf-bal/v1" (standard) or that text followed by a seed. Both are
// named as a private-key request; nothing else is.
TEST(SolanaMessage, ConfidentialKeyMessageIsNamedByPrefix) {
  const std::string base = "solana-conf-bal/v1";
  auto warn = [](const std::string& m) {
    return solana_knownMessageWarning((const uint8_t*)m.data(), m.size());
  };
  ASSERT_NE(warn(base), nullptr);
  EXPECT_STREQ(warn(base),
               "Private-balance key. Anyone holding this signature can read "
               "all balances under this key. Never share it.");
  EXPECT_STREQ(warn(base + "seed-1"), warn(base));
  EXPECT_NE(warn(base + std::string("\x00\xff\x01", 3)), nullptr);
  EXPECT_EQ(warn("solana-conf-bal/v2"), nullptr);
  EXPECT_EQ(warn("solana-conf-bal/v"), nullptr);
  EXPECT_EQ(warn(" solana-conf-bal/v1"), nullptr);
  EXPECT_EQ(warn("hello"), nullptr);
  EXPECT_EQ(solana_knownMessageWarning(nullptr, 18), nullptr);
}
