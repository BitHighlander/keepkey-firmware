extern "C" {
#include "keepkey/board/layout.h"
#include "keepkey/board/memory.h"
#include "keepkey/firmware/app_layout.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/contact_book.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/firmware/ton.h"
#include "pb_decode.h"
#include "pb_encode.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/curves.h"
#include "trezor/crypto/ed25519-donna/ed25519.h"
#include "trezor/crypto/memzero.h"
}
#include "gtest/gtest.h"
#include "kkconfirm_driver.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iterator>
#include <string>
#include <vector>

void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);
void kk_test_set_message_hook(
    std::function<void(MessageType, const void*)> hook);

namespace {
struct TonVector {
  const char* address;
  uint64_t amount;
  uint32_t seqno;
  uint32_t expiry;
  bool bounce;
  const char* memo;
  int32_t workchain;
  const char* hash;
};
#include "ton_vectors.h"
// ton_vectors.h lists the oracle's vectors first, then Desktop's
// (ton_desktop.inc).
constexpr size_t kOracleVectors = 96;
static_assert(sizeof(TON_VECTORS) / sizeof(*TON_VECTORS) == kOracleVectors + 13,
              "include both core and Desktop vectors");

TonSignTx request(const TonVector& v) {
  TonSignTx m = TonSignTx_init_default;
  m.has_raw_tx = m.has_to_address = m.has_amount = m.has_seqno = true;
  m.has_expire_at = m.has_bounce = m.has_memo = m.has_workchain = true;
  m.raw_tx.size = 32;
  if (strlen(v.hash) != 2 * m.raw_tx.size) {
    ADD_FAILURE() << "Invalid TON hash length";
    return m;
  }
  for (size_t i = 0; i < 32; i++) {
    unsigned byte = 0;
    EXPECT_TRUE(isxdigit((unsigned char)v.hash[2 * i]) &&
                isxdigit((unsigned char)v.hash[2 * i + 1]))
        << v.hash;
    EXPECT_EQ(1, sscanf(v.hash + 2 * i, "%2x", &byte));
    m.raw_tx.bytes[i] = byte;
  }
  if (strlen(v.address) >= sizeof(m.to_address) ||
      strlen(v.memo) >= sizeof(m.memo)) {
    ADD_FAILURE() << "TON vector does not fit the request";
    return m;
  }
  strcpy(m.to_address, v.address);
  strcpy(m.memo, v.memo);
  m.amount = v.amount;
  m.seqno = v.seqno;
  m.expire_at = v.expiry;
  m.bounce = v.bounce;
  m.workchain = v.workchain;
  return m;
}

bool from_desktop(const TonVector& v) {
  return &v >= TON_VECTORS + kOracleVectors;
}

const TonVector& desktop_vector(const char* memo) {
  for (const auto& v : TON_VECTORS)
    if (from_desktop(v) && strcmp(v.memo, memo) == 0) return v;
  ADD_FAILURE() << "no Desktop vector with memo " << memo;
  return TON_VECTORS[0];
}

// @ton/ton 15.4.0 WalletContractV4.create with explicit walletId 698983191.
// The workchain, test flag and bounce flag only affect the address encoding.
TEST(TonAddress, WalletV4R2MatchesIndependentStateInit) {
  ed25519_public_key key = {};
  for (size_t i = 0; i < sizeof(key); ++i) key[i] = i;
  const std::string hash =
      "7c380f242a59749f692f522934c3dd60ff1def38555349861702bb1ca9258623";
  char friendly[TON_ADDRESS_MAX_LEN], raw[TON_RAW_ADDRESS_MAX_LEN];
  ASSERT_TRUE(ton_get_address(key, true, false, 0, friendly, sizeof(friendly),
                              raw, sizeof(raw)));
  EXPECT_STREQ("EQB8OA8kKll0n2kvUik0w91g_x3vOFVTSYYXArscqSWGI573", friendly);
  EXPECT_EQ("0:" + hash, raw);
  ASSERT_TRUE(ton_get_address(key, false, true, -1, friendly, sizeof(friendly),
                              raw, sizeof(raw)));
  EXPECT_STREQ("0f98OA8kKll0n2kvUik0w91g_x3vOFVTSYYXArscqSWGI4fw", friendly);
  EXPECT_EQ("-1:" + hash, raw);
}

TEST(TonTransfer, MatchesIndependentCellHashesAtInlineAndReferenceBoundaries) {
  for (const auto& v : TON_VECTORS) {
    auto m = request(v);
    EXPECT_TRUE(ton_verify_transfer(&m)) << v.hash;
    // Workchain and bounce are optional on the wire: the address carries the
    // workchain, and an absent bounce means bounce.
    m.has_workchain = false;
    m.workchain = 0;
    EXPECT_TRUE(ton_verify_transfer(&m)) << v.hash;
    if (v.bounce) {
      m.has_bounce = false;
      m.bounce = false;
      EXPECT_TRUE(ton_verify_transfer(&m)) << v.hash;
    }
  }
}

TEST(TonTransfer, RejectsEveryUnboundDisplayFieldAndIncompleteClaims) {
  for (const auto& v : TON_VECTORS) {
    SCOPED_TRACE(v.hash);
    const auto original = request(v);
    auto m = original;
    m.amount ^= 1;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.seqno ^= 1;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.expire_at ^= 1;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.bounce = !m.bounce;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.workchain = m.workchain == 0 ? -1 : 0;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.memo[0] = m.memo[0] == 'A' ? 'B' : 'A';
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.raw_tx.bytes[31] ^= 1;
    EXPECT_FALSE(ton_verify_transfer(&m));
    m = original;
    m.to_address[47] = m.to_address[47] == 'A' ? 'B' : 'A';
    EXPECT_FALSE(ton_verify_transfer(&m));
    for (auto clear : {&TonSignTx::has_raw_tx, &TonSignTx::has_to_address,
                       &TonSignTx::has_amount, &TonSignTx::has_seqno,
                       &TonSignTx::has_expire_at}) {
      m = original;
      m.*clear = false;
      EXPECT_FALSE(ton_verify_transfer(&m));
    }
  }
}

// A host that names a different, well-formed recipient (valid checksum) or a
// different amount for the hash Desktop built is refused: the claim must be
// the transfer that is signed, not merely a parseable one.
TEST(TonTransfer, RefusesAHostThatLiesAboutRecipientOrAmount) {
  int checked = 0;
  for (const auto& v : TON_VECTORS) {
    for (const auto& other : TON_VECTORS) {
      if (v.workchain != other.workchain || v.bounce != other.bounce ||
          strcmp(v.memo, other.memo) != 0 ||
          strcmp(v.address + 2, other.address + 2) == 0 ||
          strncmp(v.address, other.address, 2) != 0)
        continue;
      auto m = request(v);
      strcpy(m.to_address, other.address);
      EXPECT_FALSE(ton_verify_transfer(&m)) << v.hash << " " << other.address;
      checked++;
    }
    auto m = request(v);
    m.amount = v.amount ? v.amount * 2 : 1000000000;
    EXPECT_FALSE(ton_verify_transfer(&m)) << v.hash;
  }
  EXPECT_GT(checked, 0);
}

TEST(TonTransfer, RejectsNulInWireMemoEvenWhenPrefixMatchesHash) {
  auto m = request(desktop_vector("Hello TON!"));
  m.has_memo = false;
  // Encode the memo separately so the writer cannot trim it at the NUL.
  const char memo[] = "Hello TON!\0hidden";
  const size_t prefix = strlen(memo);
  for (size_t len : {prefix, prefix + 1, sizeof(memo) - 1}) {
    SCOPED_TRACE(len);
    uint8_t wire[TonSignTx_size];
    auto writer = pb_ostream_from_buffer(wire, sizeof(wire));
    ASSERT_TRUE(pb_encode(&writer, TonSignTx_fields, &m));
    ASSERT_TRUE(pb_encode_tag(&writer, PB_WT_STRING, TonSignTx_memo_tag));
    ASSERT_TRUE(
        pb_encode_string(&writer, reinterpret_cast<const uint8_t*>(memo), len));
    auto reader = pb_istream_from_buffer(wire, writer.bytes_written);
    TonSignTx decoded{};
    const bool ok = pb_decode(&reader, TonSignTx_fields, &decoded);
    if (len == prefix) {
      ASSERT_TRUE(ok);
      EXPECT_TRUE(ton_verify_transfer(&decoded));
    } else {
      EXPECT_FALSE(ok);
    }
  }
}

TEST(TonTransfer, AcceptsBothBase64AlphabetsForTheSameRecipient) {
  bool checked = false;
  for (const auto& v : TON_VECTORS) {
    if (!strchr(v.address, '-') || !strchr(v.address, '_')) continue;
    auto m = request(v);
    ASSERT_TRUE(ton_verify_transfer(&m));
    for (auto& c : m.to_address) {
      if (c == '-') c = '+';
      if (c == '_') c = '/';
    }
    EXPECT_TRUE(ton_verify_transfer(&m));
    m.to_address[2] = '!';
    EXPECT_FALSE(ton_verify_transfer(&m));
    checked = true;
  }
  EXPECT_TRUE(checked);
}

namespace {
// `address` (48 Base64 characters) with its 34-byte tag, workchain and
// account changed by `edit`, then given a correct CRC16: a well-formed
// friendly address. Empty if `address` is not Base64.
std::string reencoded(const char* address,
                      const std::function<void(uint8_t raw[36])>& edit) {
  static const char abc[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string b64 = address;
  if (b64.size() != 48) return "";
  for (auto& c : b64) c = c == '-' ? '+' : c == '_' ? '/' : c;
  uint8_t raw[36];
  for (size_t i = 0; i < 12; i++) {
    uint32_t w = 0;
    for (size_t j = 0; j < 4; j++) {
      const auto* p = strchr(abc, b64[4 * i + j]);
      if (!p || !*p) return "";
      w = w << 6 | (p - abc);
    }
    raw[3 * i] = w >> 16;
    raw[3 * i + 1] = w >> 8;
    raw[3 * i + 2] = w;
  }
  edit(raw);
  uint16_t crc = 0;
  for (size_t i = 0; i < 34; i++) {
    crc ^= (uint16_t)raw[i] << 8;
    for (int k = 0; k < 8; k++)
      crc = crc & 0x8000 ? crc << 1 ^ 0x1021 : crc << 1;
  }
  raw[34] = crc >> 8;
  raw[35] = crc;
  std::string out(48, '\0');
  for (size_t i = 0; i < 12; i++) {
    const uint32_t w = raw[3 * i] << 16 | raw[3 * i + 1] << 8 | raw[3 * i + 2];
    for (size_t j = 0; j < 4; j++)
      out[4 * i + j] = abc[(w >> (18 - 6 * j)) & 63];
  }
  return out;
}
}  // namespace

TEST(TonTransfer, RefusesTestnetAndUnrenderableMemos) {
  const auto& v = desktop_vector("Hello TON!");
  auto m = request(v);
  ASSERT_TRUE(ton_verify_transfer(&m));
  // Testnet tag (0x80) on an otherwise identical, correctly checksummed
  // address: never eligible for this mainnet wallet.
  const std::string testnet =
      reencoded(v.address, [](uint8_t raw[36]) { raw[0] |= 0x80; });
  ASSERT_EQ(48u, testnet.size());
  strcpy(m.to_address, testnet.c_str());
  EXPECT_FALSE(ton_verify_transfer(&m));

  // @ton/core 0.63.1, using storeUint(0, 32).storeBuffer(memo) for
  // each exact byte sequence. Only the text filter should refuse them.
  auto bad = v;
  bad.memo = "Hello\nTON!";
  bad.hash = "1431bb09e6f8d93e65983d3af30f0c4d6a712d48fb12bb26d71df442f1e85745";
  m = request(bad);
  EXPECT_FALSE(ton_verify_transfer(&m));
  bad.memo = "Hello\xc3TON!";
  bad.hash = "e789acda9fe9d02a366f30fab7727767f7faf63ce3d5f2bdae1f4524f5ed05cd";
  m = request(bad);
  EXPECT_FALSE(ton_verify_transfer(&m));
}

// Contact-book key: workchain:lowercase-hash of the signed account,
// the same for the bounceable and non-bounceable forms of one address.
TEST(TonTransfer, ContactKeyIsTheSignedWorkchainAndAccount) {
  for (const auto& v : TON_VECTORS) {
    char key[70] = {0};
    ASSERT_TRUE(ton_contact_address(v.address, key)) << v.address;
    const std::string prefix = v.workchain == -1 ? "-1:" : "0:";
    EXPECT_EQ(prefix, std::string(key).substr(0, prefix.size()));
    EXPECT_EQ(prefix.size() + 64, strlen(key));
  }
  const std::string aa(64, 'a');
  char key[70];
  ASSERT_TRUE(ton_contact_address(
      "EQCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqseb", key));
  EXPECT_EQ("0:" + aa, std::string(key));
  ASSERT_TRUE(ton_contact_address(
      "UQCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqppe", key));
  EXPECT_EQ("0:" + aa, std::string(key));
  ASSERT_TRUE(ton_contact_address(
      "Uf-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmUW", key));
  EXPECT_EQ("-1:" + aa, std::string(key));
  // A broken checksum has no key.
  EXPECT_FALSE(ton_contact_address(
      "EQCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqseA", key));
  // Workchain 1, correctly checksummed: only 0 and -1 are supported.
  const char* base = "EQCqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqseb";
  const std::string one = reencoded(base, [](uint8_t raw[36]) { raw[1] = 1; });
  ASSERT_EQ(48u, one.size());
  EXPECT_FALSE(ton_contact_address(one.c_str(), key)) << one;
  // Control: the same re-encoding keeping workchain 0 is the same account.
  const std::string zero = reencoded(base, [](uint8_t raw[36]) { raw[1] = 0; });
  EXPECT_EQ(base, zero);
  ASSERT_TRUE(ton_contact_address(zero.c_str(), key));
  EXPECT_EQ("0:" + aa, std::string(key));
}

class TonSignTxHandler : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = nullptr;
  std::vector<std::string> titles, bodies;

  void SetUp() override {
    previous = emulator_flash_base;
    emulator_flash_base = flash.data();
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    storage_init();
    LoadDevice load = {};
    load.has_mnemonic = true;
    strcpy(load.mnemonic, "all all all all all all all all all all all all");
    storage_loadDevice(&load);
    fsm_test_clearLastFailure();
  }
  void TearDown() override {
    kk_test_set_message_hook(nullptr);
    contact_book_clear();
    kkconfirm_drain();
    storage_wipe();
    storage_reset();
    emulator_flash_base = previous;
  }

  // Approve by default, or decline a zero-based prompt. Watch for any
  // TonSignedTx response, even if the handler also reports a failure.
  bool sign(TonSignTx* m, TonSignedTx* out, int decline_at = -1) {
    m->address_n_count = 3;
    m->address_n[0] = 0x80000000 | 44;
    m->address_n[1] = 0x80000000 | 607;
    m->address_n[2] = 0x80000000;
    bool got = false;
    const bool decline = decline_at >= 0;
    if (!kkconfirm_preload(decline ? decline_at : 30, decline ? 1 : 0)) {
      ADD_FAILURE() << "TON preload";
      return false;
    }
    kk_test_set_message_hook([&](MessageType type, const void* msg) {
      if (type == MessageType_MessageType_TonSignedTx) {
        memcpy(out, msg, sizeof(*out));
        got = true;
      }
    });
    kkconfirm_capture_start();
    fsm_test_clearLastFailure();
    fsm_msgTonSignTx(m);
    bodies = kkconfirm_capture_finish();
    titles = kkconfirm_captured_titles();
    kk_test_set_message_hook(nullptr);
    const int unused = kkconfirm_drain();
    if (decline) {
      EXPECT_EQ(0, unused);
    }
    return got;
  }

  // Everything the user read, with page breaks removed.
  std::string shown() const {
    std::string all;
    for (const auto& b : bodies)
      for (char c : b)
        if (c != '\n') all += c;
    return all;
  }

  bool verifies(const TonSignTx& m, const TonSignedTx& sig) {
    HDNode node;
    if (!storage_getRootNode(ED25519_NAME, true, &node)) return false;
    for (size_t i = 0; i < m.address_n_count; i++)
      if (!hdnode_private_ckd(&node, m.address_n[i])) return false;
    hdnode_fill_public_key(&node);
    const bool ok =
        sig.has_signature && sig.signature.size == 64 &&
        ed25519_sign_open(m.raw_tx.bytes, m.raw_tx.size, &node.public_key[1],
                          sig.signature.bytes) == 0;
    memzero(&node, sizeof(node));
    return ok;
  }
};

// The cure for blind TON transfers: a transfer whose fields rebuild raw_tx is
// signed without AdvancedMode, after screens that show every bound field in
// full (recipient never shortened).
TEST_F(TonSignTxHandler, VerifiedTransferIsReviewedInFullAndSigned) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const auto& v = desktop_vector("deposit id 4417 \"x\" \\ ~");
  TonSignTx m = request(v);
  TonSignedTx sig = {};
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_EQ(0, fsm_test_lastFailureCode());
  EXPECT_TRUE(verifies(m, sig));
  const std::string all = shown();
  EXPECT_NE(std::string::npos, all.find(v.address)) << all;
  EXPECT_NE(std::string::npos, all.find("0.05 TON")) << all;
  EXPECT_NE(std::string::npos,
            all.find(R"(deposit\x20id\x204417\x20"x"\x20\x5C\x20\x7E)"))
      << all;
  EXPECT_NE(std::string::npos, all.find("Seqno: 12")) << all;
  EXPECT_NE(std::string::npos, all.find("Expires: 1764460800")) << all;
  EXPECT_NE(std::string::npos, all.find("Bounce: yes")) << all;
  EXPECT_EQ(std::string::npos, all.find("Blind")) << all;
  for (const auto& t : titles) EXPECT_EQ(std::string::npos, t.find("Blind"));

  // bounce=false is shown as such (Desktop sends it for uninitialized
  // recipients even when the address is bounceable).
  const auto* w = std::find_if(
      std::begin(TON_VECTORS), std::end(TON_VECTORS), [](const TonVector& t) {
        return !t.bounce && t.address[0] == 'E' && from_desktop(t);
      });
  ASSERT_NE(std::end(TON_VECTORS), w);
  m = request(*w);
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_NE(std::string::npos, shown().find("Bounce: no"));
  EXPECT_TRUE(verifies(m, sig));
}

// An absent bounce flag means bounce, whatever its backing field holds; an
// absent memo is no memo, whatever its backing string holds. The review says
// what is signed.
TEST_F(TonSignTxHandler, AbsentBounceAndMemoAreReviewedAsSigned) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const auto* e = std::find_if(
      std::begin(TON_VECTORS), std::end(TON_VECTORS), [](const TonVector& t) {
        return t.bounce && !t.memo[0] && from_desktop(t);
      });
  ASSERT_NE(std::end(TON_VECTORS), e);
  const std::vector<std::string> no_memo = {"TON Transfer", "TON Fees",
                                            "TON WalletV4R2"};
  TonSignTx m = request(*e);
  m.has_bounce = false;
  m.bounce = false;
  TonSignedTx sig = {};
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_TRUE(verifies(m, sig));
  EXPECT_EQ(no_memo, titles);
  EXPECT_NE(std::string::npos, shown().find("Bounce: yes")) << shown();

  m = request(*e);
  m.has_memo = false;
  strcpy(m.memo, "Hello");
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_TRUE(verifies(m, sig));
  EXPECT_EQ(no_memo, titles);
  EXPECT_EQ(std::string::npos, shown().find("Hello")) << shown();
}

// Desktop's 120-byte memo is paged. Its pages together are the whole memo,
// escaped; declining a later page cancels as declining the first does.
TEST_F(TonSignTxHandler, DecliningALongMemoContinuationPageSignsNothing) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const auto* v = std::find_if(
      std::begin(TON_VECTORS), std::end(TON_VECTORS), [](const TonVector& t) {
        return from_desktop(t) && strlen(t.memo) == 120;
      });
  ASSERT_NE(std::end(TON_VECTORS), v);
  std::string escaped;  // printable ASCII as is; space, \, ~ and others as \xNN
  for (const char* c = v->memo; *c; c++) {
    char token[5];
    const uint8_t b = (uint8_t)*c;
    if (b >= 0x21 && b < 0x7e && b != '\\')
      snprintf(token, sizeof(token), "%c", b);
    else
      snprintf(token, sizeof(token), "\\x%02X", b);
    escaped += token;
  }

  TonSignTx m = request(*v);
  TonSignedTx sig = {};
  ASSERT_TRUE(sign(&m, &sig));
  ASSERT_EQ(titles.size(), bodies.size());
  std::string memo;
  std::vector<size_t> pages;
  for (size_t i = 0; i < titles.size(); i++)
    if (titles[i].rfind("TON Memo ", 0) == 0) pages.push_back(i);
  ASSERT_GE(pages.size(), 2u);
  for (size_t p = 0; p < pages.size(); p++) {
    EXPECT_EQ(pages[0] + p, pages[p]);
    EXPECT_EQ("TON Memo " + std::to_string(p + 1) + "/" +
                  std::to_string(pages.size()),
              titles[pages[p]]);
    memo += bodies[pages[p]];
  }
  EXPECT_EQ(escaped, memo);

  for (size_t p = 1; p < pages.size(); p++) {
    SCOPED_TRACE(p);
    m = request(*v);
    TonSignedTx declined = {};
    EXPECT_FALSE(sign(&m, &declined, static_cast<int>(pages[p])));
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    ASSERT_EQ(pages[p] + 1, titles.size());
    EXPECT_EQ(titles.back(), "TON Memo " + std::to_string(p + 1) + "/" +
                                 std::to_string(pages.size()));
    EXPECT_FALSE(declined.has_signature);

    m = request(*v);
    ASSERT_TRUE(sign(&m, &sig));
    EXPECT_TRUE(verifies(m, sig));
  }
}

TEST_F(TonSignTxHandler, DecliningCertifiedContactStopsSigningAndAllowsRetry) {
  // Single-entry proof for the Desktop deposit recipient. The test attestor
  // is the secp256k1 generator, immediately after the 38-byte manifest.
  static const uint8_t proof[] =
      "KKABPRF1\x01\0\0\0\x01\x01"
      "\x3d\x1a\x68\x15\x6f\x98\xdc\xc5\x5c\x8e\x61\x2c\xce\x12\xac\x0d"
      "\x3c\x54\x17\xc5\xa2\x41\x29\x66\x5f\x5c\xf4\xba\xed\x24\xba\xfb"
      "\x02\x79\xbe\x66\x7e\xf9\xdc\xbb\xac\x55\xa0\x62\x95\xce\x87\x0b"
      "\x07\x02\x9b\xfc\xdb\x2d\xce\x28\xd9\x59\xf2\x81\x5b\x16\xf8\x17\x98"
      "\x90\x7d\xf6\x64\x94\x34\x7e\x6e\x41\x74\x6f\x0b\x2d\x53\xb5\x55"
      "\x16\x75\x9c\x7d\x90\x42\x25\x23\xc8\x10\xc3\xb7\x53\xbb\xe2\xe7"
      "\x7e\x71\x9c\xfb\x1a\x7e\x2f\xc0\x76\xc8\xb5\xbf\x4f\x6e\xb9\xde"
      "\x4d\xe3\x76\x90\x97\xa1\x89\x0b\xac\xa6\x70\x36\x0d\x3b\xea\x17"
      "\x08ton:-239\x04\x42"
      "0:6365f49c853e1084398709b77c5e7526061c1b9c4ec6555c0129f526099df9d9"
      "\x05"
      "Alice\0\0";
  constexpr size_t manifest_end = sizeof("KKABPRF1") - 1 + 38;
  const auto* attestor = proof + manifest_end;
  ASSERT_TRUE(contact_book_process_proof(proof, sizeof(proof) - 1, attestor));
  contact_book_begin();
  const auto& v = desktop_vector("deposit id 4417 \"x\" \\ ~");
  auto m = request(v);
  TonSignedTx sig{};
  ASSERT_FALSE(sign(&m, &sig, 0));
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(std::vector<std::string>{"Certified contact"}, titles);
  EXPECT_EQ(std::vector<std::string>{"Alice\nton:-239"}, bodies);
  EXPECT_EQ(nullptr, contact_book_label());

  m = request(v);
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_TRUE(verifies(m, sig));
  EXPECT_NE(std::string::npos, shown().find(v.address));
}

TEST_F(TonSignTxHandler, DecliningAnyTransferPromptStopsSigningAndAllowsRetry) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const auto& v = desktop_vector("deposit id 4417 \"x\" \\ ~");
  const std::vector<std::string> prompts = {"TON Transfer", "TON Memo",
                                            "TON Fees", "TON WalletV4R2"};
  std::vector<std::string> expected;
  for (const auto& prompt : prompts) {
    SCOPED_TRACE(prompt);
    auto m = request(v);
    TonSignedTx sig = {};
    ASSERT_FALSE(sign(&m, &sig, static_cast<int>(expected.size())));
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    expected.push_back(prompt);
    EXPECT_EQ(expected, titles);

    // Resubmit in the same session. Every prompt must be shown again.
    m = request(v);
    ASSERT_TRUE(sign(&m, &sig));
    EXPECT_EQ(0, fsm_test_lastFailureCode());
    EXPECT_EQ(prompts, titles);
    EXPECT_TRUE(verifies(m, sig));
  }
}

// A host that lies about the recipient or amount for the hash it sends is
// refused before any screen, even with AdvancedMode on.
TEST_F(TonSignTxHandler, LyingTransferFieldsAreRefusedBeforeAnyScreen) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  const auto& v = desktop_vector("deposit id 4417 \"x\" \\ ~");
  const char* other = nullptr;
  for (const auto& w : TON_VECTORS)
    if (from_desktop(w) && w.workchain == v.workchain &&
        strcmp(w.address + 2, v.address + 2))
      other = w.address;
  ASSERT_NE(nullptr, other);

  TonSignTx m = request(v);
  strcpy(m.to_address, other);
  TonSignedTx sig = {};
  EXPECT_FALSE(sign(&m, &sig));
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_TRUE(bodies.empty());

  m = request(v);
  m.amount += 1;
  EXPECT_FALSE(sign(&m, &sig));
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_TRUE(bodies.empty());

  // Even one claim on its own must keep this off the blind path.
  m = request(v);
  m.has_workchain = false;
  const auto claims = {&TonSignTx::has_to_address, &TonSignTx::has_amount,
                       &TonSignTx::has_seqno,      &TonSignTx::has_expire_at,
                       &TonSignTx::has_bounce,     &TonSignTx::has_memo};
  for (auto flag : claims) m.*flag = false;
  for (auto flag : claims) {
    auto partial = m;
    partial.*flag = true;
    EXPECT_FALSE(sign(&partial, &sig));
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    EXPECT_TRUE(bodies.empty());
  }
}

// Without transfer fields (or with a raw_tx that is not a cell hash) the blind
// path is unchanged: AdvancedMode only, and only the byte count is shown.
TEST_F(TonSignTxHandler, BlindPathIsUnchanged) {
  const auto& v = desktop_vector("Hello TON!");
  TonSignTx m{};
  m.has_raw_tx = true;
  m.raw_tx = request(v).raw_tx;
  TonSignedTx sig = {};
  // Workchain alone is a network hint, not a transfer claim.
  for (bool hint : {false, true}) {
    m.has_workchain = hint;
    m.workchain = hint ? v.workchain : 0;
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
    EXPECT_FALSE(sign(&m, &sig));
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
    ASSERT_TRUE(sign(&m, &sig));
    EXPECT_TRUE(verifies(m, sig));
    EXPECT_EQ(std::vector<std::string>{"Sign 32-byte TON transaction?"},
              bodies);
  }

  // 64 bytes is not a WalletV4R2 cell hash: any fields sent with it are
  // ignored, never shown, exactly as before, under either policy.
  m = request(v);
  m.raw_tx.size = 64;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  TonSignedTx refused = {};
  EXPECT_FALSE(sign(&m, &refused));
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(refused.has_signature);
  for (const auto& body : bodies)
    EXPECT_EQ(std::string::npos, body.find(v.address)) << body;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(sign(&m, &sig));
  EXPECT_EQ(std::vector<std::string>{"Sign 64-byte TON transaction?"}, bodies);
  EXPECT_TRUE(verifies(m, sig));
}

TEST_F(TonSignTxHandler, GetAddressShowsNetworkOrFullDerivationPath) {
  const uint32_t h = 0x80000000;
  const uint32_t path[] = {h | 44, h | 607, h | 1, h, h, h};
  struct Case {
    bool testnet;
    size_t count;
    const char* label;
    bool paged;
  };
  for (const auto& c : {Case{false, 6, "TON Account #1", true},
                        Case{true, 6, "TON Testnet Account #1", true},
                        Case{false, 3, "m/44'/607'/1'", false}}) {
    SCOPED_TRACE(c.label);
    TonGetAddress m{};
    m.address_n_count = c.count;
    std::copy_n(path, c.count, m.address_n);
    m.has_testnet = m.has_show_display = m.show_display = true;
    m.testnet = c.testnet;
    ASSERT_TRUE(kkconfirm_preload(c.paged ? 3 : 1, 0));
    TonAddress result{};
    kk_test_set_message_hook([&](MessageType type, const void* msg) {
      if (type == MessageType_MessageType_TonAddress)
        result = *static_cast<const TonAddress*>(msg);
    });
    kkconfirm_capture_start();
    fsm_msgTonGetAddress(&m);
    bodies = kkconfirm_capture_finish();
    kk_test_set_message_hook(nullptr);
    EXPECT_EQ(0, kkconfirm_drain());
    ASSERT_TRUE(result.has_address);
    EXPECT_EQ(48u, strlen(result.address));
    if (c.paged) {
      EXPECT_EQ((std::vector<std::string>{"Account", "Address", "Address QR"}),
                kkconfirm_captured_titles());
      EXPECT_EQ(
          (std::vector<std::string>{c.label, result.address, result.address}),
          bodies);
    } else {
      EXPECT_EQ(std::vector<std::string>{c.label}, kkconfirm_captured_titles());
      EXPECT_EQ(std::vector<std::string>{result.address}, bodies);
    }
  }
}

// Any workchain gets an accurate address. The friendly form holds one signed
// byte, so beyond that only the raw form exists. Screens warn and show it in
// full.
TEST_F(TonSignTxHandler, GetAddressWarnsAndNeverMisstatesTheWorkchain) {
  const uint32_t h = 0x80000000;
  const uint32_t path[] = {h | 44, h | 607, h | 1, h, h, h};
  std::string account;  // ":" and the 64-digit hash, equal for every workchain
  for (const int32_t wc : {0, -1, 1, 127, -128, 128, 255, 256, -129, -257, 9999,
                           10000, INT32_MAX, INT32_MIN}) {
    for (const bool show : {true, false}) {
      SCOPED_TRACE(::testing::Message() << wc << " show=" << show);
      TonGetAddress m{};
      m.address_n_count = 6;
      std::copy_n(path, 6, m.address_n);
      m.has_workchain = m.has_show_display = true;
      m.workchain = wc;
      m.show_display = show;
      ASSERT_TRUE(kkconfirm_preload(12, 0));
      TonAddress result{};
      int replies = 0;
      kk_test_set_message_hook([&](MessageType type, const void* msg) {
        if (type != MessageType_MessageType_TonAddress) return;
        result = *static_cast<const TonAddress*>(msg);
        ++replies;
      });
      kkconfirm_capture_start();
      fsm_msgTonGetAddress(&m);
      bodies = kkconfirm_capture_finish();
      kk_test_set_message_hook(nullptr);
      kkconfirm_drain();
      ASSERT_EQ(1, replies);

      if (account.empty()) account = std::string(result.raw_address).substr(1);
      ASSERT_EQ(65u, account.size());
      const std::string raw = std::to_string(wc) + account;
      ASSERT_TRUE(result.has_raw_address);
      EXPECT_EQ(raw, result.raw_address);
      const bool friendly = wc >= -128 && wc <= 127;
      EXPECT_EQ(friendly, static_cast<bool>(result.has_address));

      if (!show) {
        EXPECT_TRUE(bodies.empty());
        continue;
      }
      const std::string all = shown();
      EXPECT_NE(std::string::npos,
                all.find(friendly ? std::string(result.address) : raw))
          << all;
      const std::string warning =
          "Workchain " + std::to_string(wc) + " is not a live TON network";
      EXPECT_EQ(wc != 0 && wc != -1, all.find(warning) != std::string::npos)
          << all;
    }
  }
}

// Declining the warning releases no address.
TEST_F(TonSignTxHandler, DecliningTheWorkchainWarningReturnsNoAddress) {
  TonGetAddress m{};
  m.address_n_count = 3;
  m.address_n[0] = 0x80000000 | 44;
  m.address_n[1] = 0x80000000 | 607;
  m.address_n[2] = 0x80000000;
  m.has_workchain = m.has_show_display = m.show_display = true;
  m.workchain = 5;
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  bool replied = false;
  kk_test_set_message_hook([&](MessageType type, const void*) {
    replied |= type == MessageType_MessageType_TonAddress;
  });
  kkconfirm_capture_start();
  fsm_msgTonGetAddress(&m);
  bodies = kkconfirm_capture_finish();
  kk_test_set_message_hook(nullptr);
  EXPECT_EQ(0, kkconfirm_drain());
  ASSERT_EQ(1u, bodies.size());  // nothing follows the declined warning
  EXPECT_NE(std::string::npos, shown().find("Workchain 5 is not"));
  EXPECT_FALSE(replied);
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
}
}  // namespace

TEST(Ton, AddressScreenNamesTheNetworkForStandardPaths) {
  const uint32_t H = 0x80000000;
  char label[NODE_STRING_LENGTH];

  const uint32_t first[6] = {H | 44, H | 607, H | 0, H, H, H};
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), first, 6, false, 0));
  EXPECT_STREQ(label, "TON Account #0");

  const uint32_t second[6] = {H | 44, H | 607, H | 1, H, H, H};
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), second, 6, false, 0));
  EXPECT_STREQ(label, "TON Account #1");

  /* A testnet address must not be labelled as plain TON. */
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), first, 6, true, 0));
  EXPECT_STREQ(label, "TON Testnet Account #0");

  /* Every mainnet label renders on the address screen's single title row. */
  const uint32_t widest[6] = {H | 44, H | 607, H | 0x7fffffff, H, H, H};
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), widest, 6, false, 0));
  EXPECT_STREQ(label, "TON Account #2147483647");
  EXPECT_TRUE(layout_address_title_fits(label));

  /* Testnet labels for small account numbers fit; the widest is
   * buffer-safe but would run into the confirm icon, so
   * confirm_ethereum_address() pages it instead of clipping digits. */
  const uint32_t ordinary[6] = {H | 44, H | 607, H | 99, H, H, H};
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), ordinary, 6, true, 0));
  EXPECT_TRUE(layout_address_title_fits(label));
  ASSERT_TRUE(ton_pathLabel(label, sizeof(label), widest, 6, true, 0));
  EXPECT_STREQ(label, "TON Testnet Account #2147483647");
  EXPECT_FALSE(layout_address_title_fits(label));

  /* Everything else falls back to the BIP-32 path in the handler. */
  EXPECT_FALSE(ton_pathLabel(label, sizeof(label), first, 6, false, -1));
  const uint32_t two[2] = {H | 44, H | 607};
  EXPECT_FALSE(ton_pathLabel(label, sizeof(label), two, 2, false, 0));
  const uint32_t three[3] = {H | 44, H | 607, H | 0};
  EXPECT_FALSE(ton_pathLabel(label, sizeof(label), three, 3, false, 0));
  const uint32_t other_tail[6] = {H | 44, H | 607, H | 0, H, H | 1, H};
  EXPECT_FALSE(ton_pathLabel(label, sizeof(label), other_tail, 6, false, 0));
  const uint32_t unhardened_tail[6] = {H | 44, H | 607, H | 0, H, H, 0};
  EXPECT_FALSE(
      ton_pathLabel(label, sizeof(label), unhardened_tail, 6, false, 0));
  const uint32_t unhardened_account[6] = {H | 44, H | 607, 0, H, H, H};
  EXPECT_FALSE(
      ton_pathLabel(label, sizeof(label), unhardened_account, 6, false, 0));
  const uint32_t other_coin[6] = {H | 44, H | 501, H | 0, H, H, H};
  EXPECT_FALSE(ton_pathLabel(label, sizeof(label), other_coin, 6, false, 0));

  /* A line break never fits the single title row. */
  EXPECT_FALSE(layout_address_title_fits("TON Account #0\nX"));

  char tiny[8];
  EXPECT_FALSE(ton_pathLabel(tiny, sizeof(tiny), first, 6, false, 0));
  EXPECT_STREQ(tiny, "");
}
