// Regression tests for Hive behavior that shipped without one (audit v9
// F9-11): the HiveSignOperations chain id, and a comment edit carried with its
// comment_options.

extern "C" {
#include "keepkey/board/layout.h"
#include "keepkey/board/memory.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/hive.h"
#include "keepkey/firmware/storage.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/curves.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
}

#include "gtest/gtest.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

bool kkconfirm_preload(int, int);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);

namespace {

typedef std::vector<uint8_t> Bytes;

void put_varint(Bytes& out, uint32_t v) {
  do {
    out.push_back((uint8_t)((v & 0x7f) | (v > 0x7f ? 0x80 : 0)));
    v >>= 7;
  } while (v);
}

void put_string(Bytes& out, const std::string& s) {
  put_varint(out, (uint32_t)s.size());
  out.insert(out.end(), s.begin(), s.end());
}

void put_u16(Bytes& out, uint16_t v) {
  out.push_back((uint8_t)v);
  out.push_back((uint8_t)(v >> 8));
}

// Wire asset: int64 LE amount, precision, 7-byte NUL-padded wire symbol.
void put_hbd(Bytes& out, uint64_t amount) {
  for (int i = 0; i < 8; i++) out.push_back((uint8_t)(amount >> (8 * i)));
  out.push_back(3);
  const char sym[7] = {'S', 'B', 'D', 0, 0, 0, 0};
  out.insert(out.end(), sym, sym + 7);
}

const char kEditBody[] = "@@ -1,4 +1,11 @@\n-Body\n+Edited body\n";

// Header, then a reply edit (Hive edits by re-broadcasting comment with the
// same author and permlink; the body is commonly a diff-match-patch patch),
// then its comment_options: payout declined (0.000 HBD max), no HBD split,
// votes and curation disabled, one beneficiary at 10%.
Bytes comment_edit_with_options(const char* parent = "bob") {
  Bytes tx = {0x39, 0x30, 0x32, 0x09, 0x01, 0x00, 0x00, 0xf1, 0x53, 0x65};
  put_varint(tx, 2);
  put_varint(tx, HIVE_OP_COMMENT);
  put_string(tx, parent);
  put_string(tx, "original-post");
  put_string(tx, "alice");
  put_string(tx, "re-original-post");
  put_string(tx, "");
  put_string(tx, kEditBody);
  put_string(tx, "{\"app\":\"peakd\"}");
  put_varint(tx, HIVE_OP_COMMENT_OPTIONS);
  put_string(tx, "alice");
  put_string(tx, "re-original-post");
  put_hbd(tx, 0);
  put_u16(tx, 0);
  tx.push_back(0);  // allow_votes
  tx.push_back(0);  // allow_curation_rewards
  put_varint(tx, 1);
  put_varint(tx, 0);  // comment_payout_beneficiaries
  put_varint(tx, 1);
  put_string(tx, "carol");
  put_u16(tx, 1000);
  put_varint(tx, 0);  // transaction extensions
  return tx;
}

std::string slice(const uint8_t* s, uint16_t n) {
  return std::string((const char*)s, n);
}

const uint8_t kMainnet[32] = {0xbe, 0xea, 0xb0, 0xde};

bool signed_over(const HDNode& node, const uint8_t chain[32], const Bytes& tx,
                 const HiveSignedOperations& resp) {
  Bytes preimage(chain, chain + 32);
  preimage.insert(preimage.end(), tx.begin(), tx.end());
  uint8_t digest[32];
  sha256_Raw(preimage.data(), preimage.size(), digest);
  return resp.has_signature && resp.signature.size == 65 &&
         ecdsa_verify_digest(&secp256k1, node.public_key,
                             resp.signature.bytes + 1, digest) == 0;
}

HiveSignOperations sign_request(const Bytes& tx) {
  HiveSignOperations msg = {};
  const uint32_t path[5] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK,
                            HIVE_ROLE_POSTING, 0x80000000u, 0x80000000u};
  msg.address_n_count = 5;
  memcpy(msg.address_n, path, sizeof(path));
  msg.has_serialized_tx = true;
  msg.serialized_tx.size = (pb_size_t)tx.size();
  memcpy(msg.serialized_tx.bytes, tx.data(), tx.size());
  return msg;
}

// The emulator has no mapped flash until a test supplies one.
struct HiveRegressionFlash {
  std::vector<uint8_t> bytes = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = emulator_flash_base;
  HiveRegressionFlash() {
    emulator_flash_base = bytes.data();
    storage_init();
    LoadDevice load = {};
    load.has_mnemonic = true;
    strcpy(load.mnemonic, "all all all all all all all all all all all all");
    storage_loadDevice(&load);
  }
  ~HiveRegressionFlash() {
    storage_wipe();
    storage_reset();
    emulator_flash_base = previous;
  }
};

}  // namespace

TEST(HiveRegression, AccountComponentLengths) {
  for (const char* name : {"a.bob", "alice.b", "alice.xx.bob", "abc.def"}) {
    const auto tx = comment_edit_with_options(name);
    HiveParsedTx parsed;
    EXPECT_EQ(std::string(name) == "abc.def",
              hive_parseOperations(tx.data(), tx.size(), &parsed) == nullptr)
        << name;
  }
}

TEST(HiveRegression, CommentEditWithOptionsRetainsEverySignedField) {
  const Bytes tx = comment_edit_with_options();
  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  ASSERT_EQ(2, parsed.num_ops);
  EXPECT_FALSE(parsed.needs_active);  // posting tier

  const HiveTxOp& edit = parsed.ops[0];
  EXPECT_EQ((uint32_t)HIVE_OP_COMMENT, edit.op_type);
  EXPECT_FALSE(edit.is_top_level);
  EXPECT_EQ("alice", slice(edit.acct, edit.acct_len));
  EXPECT_EQ("bob", slice(edit.parent_author, edit.parent_author_len));
  EXPECT_EQ("original-post",
            slice(edit.parent_permlink, edit.parent_permlink_len));
  EXPECT_EQ("re-original-post", slice(edit.permlink, edit.permlink_len));
  EXPECT_EQ("", slice(edit.target, edit.target_len));  // replies: no title
  EXPECT_EQ(kEditBody, slice(edit.detail, edit.detail_len));
  EXPECT_EQ("{\"app\":\"peakd\"}",
            slice(edit.json_metadata, edit.json_metadata_len));

  const HiveTxOp& options = parsed.ops[1];
  EXPECT_EQ((uint32_t)HIVE_OP_COMMENT_OPTIONS, options.op_type);
  EXPECT_EQ("alice", slice(options.acct, options.acct_len));
  EXPECT_EQ("re-original-post", slice(options.permlink, options.permlink_len));
  ASSERT_EQ(1, options.n_assets);
  EXPECT_EQ(0u, hive_assetAmount(options.assets[0]));  // payout declined
  EXPECT_STREQ("HBD", hive_assetSymbol(options.assets[0]));
  EXPECT_EQ(3, hive_assetPrecision(options.assets[0]));
  EXPECT_EQ(0, options.weight);  // percent_hbd
  EXPECT_FALSE(options.flag);    // allow_votes
  EXPECT_FALSE(options.flag2);   // allow_curation_rewards
  ASSERT_EQ(1, options.n_benef);
  EXPECT_EQ("carol", slice(options.benef_acct[0], options.benef_acct_len[0]));
  EXPECT_EQ(1000, options.benef_weight[0]);

  // The options bind to the edited comment only: the same options after an
  // edit of a different permlink are refused.
  Bytes other = tx;
  const std::string from = "re-original-post";
  auto at = std::search(other.begin(), other.end(), from.begin(), from.end());
  ASSERT_NE(other.end(), at);
  *(at + 3) = 'X';  // the comment's permlink, not the options'
  EXPECT_STREQ("Hive tx: comment_options must follow its comment",
               hive_parseOperations(other.data(), other.size(), &parsed));
}

// HiveSignOperations: omitted chain id = mainnet; an explicit one must be
// exactly 32 bytes; an exact-length custom chain id is what gets signed.
TEST(HiveRegression, SignOperationsSignsTheRequestedChainId) {
  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &node));
  hdnode_fill_public_key(&node);
  const Bytes tx = comment_edit_with_options();
  HiveSignOperations msg = sign_request(tx);

  HiveSignedOperations mainnet = {};
  hive_signOperations(&node, &msg, &mainnet);
  EXPECT_TRUE(signed_over(node, kMainnet, tx, mainnet));

  uint8_t custom[32];
  for (int i = 0; i < 32; i++) custom[i] = (uint8_t)(0xa0 + i);
  msg.has_chain_id = true;
  memcpy(msg.chain_id.bytes, custom, sizeof(custom));
  for (pb_size_t size = 0; size < 32; size++) {
    SCOPED_TRACE(size);
    msg.chain_id.size = size;
    HiveSignedOperations short_id = {};
    hive_signOperations(&node, &msg, &short_id);
    EXPECT_FALSE(short_id.has_signature);
  }
  msg.chain_id.size = 32;
  HiveSignedOperations testnet = {};
  hive_signOperations(&node, &msg, &testnet);
  EXPECT_TRUE(signed_over(node, custom, tx, testnet));
  EXPECT_FALSE(signed_over(node, kMainnet, tx, testnet));
}

// A custom chain id is a consent screen of its own, before any operation,
// showing all 32 bytes as 64 hex digits. Declining it signs nothing.
TEST(HiveRegression, SignOperationsDisclosesACustomChainIdInFull) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  HiveRegressionFlash flash;
  const Bytes tx = comment_edit_with_options();
  HiveSignOperations msg = sign_request(tx);
  msg.has_chain_id = true;
  msg.chain_id.size = 32;
  for (int i = 0; i < 32; i++) msg.chain_id.bytes[i] = (uint8_t)(0xa0 + i);

  // The pages the screen must show, measured by the pager itself: accept all
  // but the last, decline the last.
  const std::string hex =
      "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
  std::vector<std::string> pages;
  for (size_t offset = 0; offset < hex.size();) {
    char page[BODY_CHAR_MAX];
    const size_t take =
        confirm_bytes_format_page((const uint8_t*)hex.data() + offset,
                                  hex.size() - offset, page, sizeof(page));
    ASSERT_GT(take, 0u);
    pages.emplace_back(page);
    offset += take;
  }

  ASSERT_TRUE(kkconfirm_preload((int)pages.size() - 1, 1));
  kkconfirm_capture_start();
  fsm_test_clearLastFailure();
  fsm_msgHiveSignOperations(&msg);
  const std::vector<std::string> bodies = kkconfirm_capture_finish();
  const std::vector<std::string> titles = kkconfirm_captured_titles();
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain());

  ASSERT_EQ(pages, bodies);  // the whole id, every byte, before anything else
  for (const std::string& title : titles)
    EXPECT_EQ(0u, title.find("Custom Hive chain")) << title;

  // Control: mainnet, explicit or omitted, has no such screen.
  memcpy(msg.chain_id.bytes, kMainnet, sizeof(kMainnet));
  memset(msg.chain_id.bytes + 4, 0, 28);
  for (bool explicit_id : {true, false}) {
    SCOPED_TRACE(explicit_id);
    msg.has_chain_id = explicit_id;
    ASSERT_TRUE(kkconfirm_preload(0, 1));
    kkconfirm_capture_start();
    fsm_test_clearLastFailure();
    fsm_msgHiveSignOperations(&msg);
    kkconfirm_capture_finish();
    const std::vector<std::string> first = kkconfirm_captured_titles();
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_EQ(0, kkconfirm_drain());
    ASSERT_EQ(1u, first.size());
    EXPECT_EQ(std::string::npos, first[0].find("Custom Hive chain"));
  }
}
