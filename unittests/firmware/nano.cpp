extern "C" {
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/nano.h"
}

#include "gtest/gtest.h"
#include <cstring>
#include <string>
#include <vector>

bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);

TEST(Nano, UnrenderableAmountCannotBeSigned) {
  // kkconfirm_preload() performs the guarded board/FSM bootstrap.
  // With approval queued, the old sentinel path would proceed to signing.
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  static CoinInfo coin = *coinByName("Nano");
  coin.decimals = 255;
  HDNode node = {};
  NanoSignTx msg = {};
  NanoSignedTx resp = {};
  const char *rep =
      "xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
  msg.has_parent_block = true;
  msg.parent_block.has_representative = true;
  strcpy(msg.parent_block.representative, rep);
  msg.parent_block.has_balance = true;
  msg.parent_block.balance.size = 16;
  msg.parent_block.balance.bytes[15] = 2;
  msg.has_link_hash = true;
  msg.link_hash.size = 32;
  msg.link_hash.bytes[0] = 1;
  msg.has_representative = true;
  strcpy(msg.representative, rep);
  msg.has_balance = true;
  msg.balance.size = 16;
  msg.balance.bytes[15] = 1;
  ASSERT_TRUE(nano_signingInit(&msg, &node, &coin));
  ASSERT_TRUE(nano_parentHash(&msg));
  ASSERT_TRUE(nano_currentHash(&msg, nullptr));
  ASSERT_TRUE(nano_sanityCheck(&msg));
  EXPECT_FALSE(nano_signTx(&msg, &node, &resp));
  EXPECT_FALSE(resp.has_signature);
  // The amount failed before review. Remove the queued approval and sentinel.
  EXPECT_EQ(2, kkconfirm_drain());
  nano_signingAbort();
}

TEST(Nano, GetKnownRepName) {
  EXPECT_EQ(
      std::string("Official Rep 1 "),
      nano_getKnownRepName(
          "xrb_3arg3asgtigae3xckabaaewkx3bzsh7nwz7jkmjos79ihyaxwphhm6qgjps4"));
  EXPECT_EQ(nullptr, nano_getKnownRepName("xrb_notarealrepresentative"));
}

static void check_representative(const CoinInfo *coin, const char *rep,
                                 const char *name, bool expect_paging = false) {
  if (name) {
    ASSERT_TRUE(kkconfirm_preload(2, 0));
  }
  HDNode node = {};
  const uint8_t seed[32] = {};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), coin->curve_name, &node));
  hdnode_fill_public_key(&node);
  NanoSignTx msg = {};
  NanoSignedTx resp = {};
  msg.has_parent_block = true;
  msg.parent_block.has_representative = true;
  const std::string parent =
      std::string(coin->network->nanoaddr_prefix) +
      "1stofnrxuz3cai7ze75o174bpm7scwj9jn3nxsn8ntzg784jf1gzn1jjdkou";
  strcpy(msg.parent_block.representative, parent.c_str());
  msg.parent_block.has_balance = true;
  msg.parent_block.balance.size = 16;
  msg.parent_block.balance.bytes[15] = 1;
  msg.has_representative = true;
  strcpy(msg.representative, rep);
  msg.has_balance = true;
  msg.balance.size = 16;
  msg.balance.bytes[15] = 1;
  ASSERT_TRUE(nano_signingInit(&msg, &node, coin));
  ASSERT_TRUE(nano_parentHash(&msg));
  if (!name) {
    EXPECT_FALSE(nano_currentHash(&msg, nullptr));
    nano_signingAbort();
    return;
  }
  ASSERT_TRUE(nano_currentHash(&msg, nullptr));
  ASSERT_TRUE(nano_sanityCheck(&msg));
  kkconfirm_capture_start();
  EXPECT_TRUE(nano_signTx(&msg, &node, &resp));
  const auto bodies = kkconfirm_capture_finish();
  const int unused = kkconfirm_drain();
  nano_signingAbort();
  if (expect_paging) {
    EXPECT_EQ(0, unused);
    EXPECT_EQ(2u, bodies.size());
  }
  std::string shown;
  for (const auto &body : bodies) shown += body;
  EXPECT_EQ(std::string("Set account representative to\n") + name + rep + "?",
            shown);
}

TEST(Nano, KnownRepresentativeIsNamedAndShownInFull) {
  check_representative(
      coinByName("Nano"),
      "xrb_3arg3asgtigae3xckabaaewkx3bzsh7nwz7jkmjos79ihyaxwphhm6qgjps4",
      "Official Rep 1 ", /*expect_paging=*/true);
}

// Keep both prefix cases from the old truncation test. Invalid inputs must
// fail validation before review, and valid addresses must survive paging.
TEST(Nano, TruncateAddress) {
  static CoinInfo coin = *coinByName("Nano");
  static CoinNetwork network = *coin.network;
  coin.network = &network;
  network.nanoaddr_prefix = "xrb_";
  check_representative(
      &coin, "xrb_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
      "Genesis ");
  check_representative(&coin, "xrb_3t6k35gi95", nullptr);
  check_representative(&coin, "", nullptr);
  network.nanoaddr_prefix = "nano_";
  check_representative(
      &coin,
      "nano_1nanode8ngaakzbck8smq6ru9bethqwyehomf79sae1k7xd47dkidjqzffeg", "");
}

static std::string bytes_to_hex(const uint8_t *buf, const size_t size) {
  static const char *ALPHABET = "0123456789ABCDEF";
  std::string hex;
  hex.reserve(2 * size);
  for (size_t i = 0; i < size; i++) {
    const uint8_t b = buf[i];
    hex.push_back(ALPHABET[b >> 4]);
    hex.push_back(ALPHABET[b & 15]);
  }
  return hex;
}

static uint8_t byte_from_hex_char(const unsigned char c) {
  if ('0' <= c && c <= '9') {
    return c - '0';
  } else if ('a' <= c && c <= 'f') {
    return c - 'a' + 10;
  } else if ('A' <= c && c <= 'F') {
    return c - 'A' + 10;
  } else {
    return 0;
  }
}

static void bytes_from_hex(uint8_t *buf, const std::string &hex,
                           const size_t buf_size) {
  for (size_t i = 0; i < buf_size; i++) {
    if (2 * i + 1 < hex.size()) {
      buf[i] = (byte_from_hex_char(hex[2 * i]) << 4);
      buf[i] |= byte_from_hex_char(hex[2 * i + 1]);
    } else {
      buf[i] = 0;
    }
  }
}

#define BYTES_FROM_HEX(buf_name, buf_size) \
  uint8_t buf_name[buf_size];              \
  bytes_from_hex(buf_name, buf_name##_hex, buf_size);

static void test_block_hashing(const std::string &account_pk_hex,
                               const std::string &parent_hash_hex,
                               const std::string &link_hex,
                               const std::string &representative_pk_hex,
                               const std::string &balance_hex,
                               const std::string &expected_hash_hex) {
  BYTES_FROM_HEX(account_pk, 32);
  BYTES_FROM_HEX(parent_hash, 32);
  BYTES_FROM_HEX(link, 32);
  BYTES_FROM_HEX(representative_pk, 32);
  BYTES_FROM_HEX(balance, 16);

  uint8_t hash[32];
  nano_hash_block_data(account_pk, parent_hash, link, representative_pk,
                       balance, hash);

  ASSERT_EQ(expected_hash_hex, bytes_to_hex(hash, sizeof(hash)));
}

TEST(Nano, BlockHashing) {
  test_block_hashing(
      "C798CFF4F1131204F65C4D22C3E6316F26F380EE0616AADBABEA1268FD75FB05",
      "50DE35601F5BD5B0AAEAD0BCCFE028A98BD1DA4B2022ABD77DD7889DBFFCCEC1",
      "7DD26DF85B130A7B55B1130F4DF04366542CE588D98524D4519713E0A0FCBED4",
      "C798CFF4F1131204F65C4D22C3E6316F26F380EE0616AADBABEA1268FD75FB05",
      "03572D26B79A28EBB63E62EBB6B011D6",
      "F8FBAD162C5911405364035D620B0AEDB4F7D882513F8DD4BC47637C594F7CD0");
}

TEST(Nano, Bip32ToString) {
  const CoinInfo* coin = coinByName("Nano");

  struct {
    uint32_t address_n[5];
    uint32_t address_n_count;
    bool expected_ok;
    const char *expected_string;
  } vec[] = {
      {{0x80000000 | 44, 0x80000000 | 165, 0x80000000 | 12},
       3,
       true,
       "Nano Account #12"},
      {{0x80000000 | 44, 0x80000000 | 100, 0x80000000 | 12}, 3, false, ""},
      {{0x80000000 | 44, 0x80000000 | 165, 0x80000000 | 0, 0x80000000 | 12},
       4,
       false,
       ""},
  };

  for (const auto &v : vec) {
    char out_string[200];
    memset(out_string, 0, sizeof(out_string));

    bool ok = nano_bip32_to_string(out_string, sizeof(out_string), coin,
                                   v.address_n, v.address_n_count);

    ASSERT_EQ(v.expected_ok, ok) << "Unexpected success value";
    ASSERT_EQ(v.expected_string, std::string(out_string))
        << "Unexpected string result";
  }
}

/* The account number was masked to 27 bits, so account 2^27 and above was
 * labelled as a different account on the address screen. */
TEST(Nano, AccountLabelShowsTheWholeAccountNumber) {
  const CoinInfo *coin = coinByName("Nano");
  ASSERT_NE(nullptr, coin);
  for (uint32_t account : {0u, 134217727u, 134217728u, 2147483647u}) {
    const uint32_t path[] = {0x80000000 | 44, 0x80000000 | 165,
                             0x80000000 | account};
    char label[64];
    ASSERT_TRUE(nano_bip32_to_string(label, sizeof(label), coin, path, 3));
    EXPECT_EQ("Nano Account #" + std::to_string(account), label);
  }
}
