extern "C" {
#include "keepkey/board/layout.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/eip712.h"
#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/ethereum_contracts/zxappliquid.h"
#include "keepkey/firmware/ethereum_contracts/zxliquidtx.h"
#include "keepkey/firmware/ethereum_contracts.h"
#include "keepkey/firmware/ethereum_contracts/saproxy.h"
#include "keepkey/firmware/ethereum_contracts/thortx.h"
#include "keepkey/firmware/ethereum_contracts/zxtransERC20.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/firmware/tron.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/curves.h"
#include "messages-ethereum.pb.h"
}

#include "gtest/gtest.h"
#include "kkconfirm_driver.h"
#include "test_board.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);

static uint8_t bin_from_ascii(char c) {
  if ('a' <= c && c <= 'f') return c - 'a' + 0xa;

  if ('A' <= c && c <= 'F') return c - 'A' + 0xA;

  if ('0' <= c && c <= '9') return c - '0' + 0x0;

  __builtin_unreachable();
}

static void test_checksum(const std::string& addr) {
  uint8_t addr_bin[20];
  for (size_t i = 0; i < addr.size(); i += 2) {
    addr_bin[i / 2] = bin_from_ascii(addr[i + 1]) | bin_from_ascii(addr[i])
                                                        << 4;
  }

  char formatted[41];
  ethereum_address_checksum(addr_bin, formatted, false, 0);

  ASSERT_EQ(formatted[40], '\0') << "Must be null terminated";

  ASSERT_EQ(addr, std::string(formatted)) << "Checksum mismatch";
}

TEST(Ethereum, AddressChecksum) {
  // Testcases from: https://github.com/ethereum/EIPs/blob/master/EIPS/eip-55.md
  test_checksum("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
  test_checksum("fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359");
  test_checksum("dbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB");
  test_checksum("D1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb");
}

TEST(Ethereum, ChainIdValidationCoversPresenceAndBounds) {
  EthereumSignTx msg = EthereumSignTx{};
  EXPECT_FALSE(ethereum_chainIdIsValid(&msg));

  msg.has_chain_id = true;
  msg.chain_id = 0;
  EXPECT_FALSE(ethereum_chainIdIsValid(&msg));

  msg.chain_id = 1;
  EXPECT_TRUE(ethereum_chainIdIsValid(&msg));

  /* The boundary is where v + 2 * chain_id + 35 stops fitting in a uint32_t
     at the worst-case v == 1. Pin both sides of it, in 64-bit arithmetic so
     the check itself cannot wrap. */
  msg.chain_id = 2147483629u;
  EXPECT_TRUE(ethereum_chainIdIsValid(&msg));
  EXPECT_EQ(2ull * 2147483629ull + 35ull + 1ull, 4294967294ull);

  /* One higher wraps to 0: a recovery id the device never produced. */
  EXPECT_EQ(2ull * 2147483630ull + 35ull + 1ull, 4294967296ull);
  EXPECT_EQ(static_cast<uint32_t>(2ull * 2147483630ull + 35ull + 1ull), 0u);

  msg.chain_id = 2147483630u;
  EXPECT_FALSE(ethereum_chainIdIsValid(&msg));

  msg.chain_id = 2147483631u;
  EXPECT_FALSE(ethereum_chainIdIsValid(&msg));
  EXPECT_FALSE(ethereum_chainIdIsValid(nullptr));
}

TEST(Ethereum, AmountFormattingNeverReturnsBlank) {
  uint8_t max_bytes[32];
  std::memset(max_bytes, 0xff, sizeof(max_bytes));
  bignum256 amount;
  bn_read_be(max_bytes, &amount);

  const TokenType token = {nullptr, " TEST", 1, 18};
  char rendered[32];
  EXPECT_FALSE(
      ethereumFormatAmount(&amount, &token, 1, rendered, sizeof(rendered)));
  EXPECT_STREQ("AMOUNT TOO LARGE TO DISPLAY", rendered);
}

TEST(Ethereum, SapAmountCallsitesFailClosedAtDisplayBoundary) {
  uint8_t max_word[32];
  std::memset(max_word, 0xff, sizeof(max_word));
  char rendered[41];

  EXPECT_FALSE(sa_formatUint256(max_word, "", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      sa_formatUint256(max_word, " Token Units", rendered, sizeof(rendered)));

  uint8_t one[32] = {};
  one[31] = 1;
  ASSERT_TRUE(
      sa_formatUint256(one, " Token Units", rendered, sizeof(rendered)));
  EXPECT_STREQ("1 Token Units", rendered);
}

TEST(Ethereum, OnlyDeployedSpendersAreNamedAndTheAddressStaysWhole) {
  const struct {
    const char* name;
    const char* address;
    std::vector<uint32_t> chains;
  } pins[] = {
      {"0x Exchange Proxy",
       "def1c0ded9bec7f1a1670819833240f027b25eff",
       {1, 56, 137, 8453, 42161, 43114}},
      {"Aerodrome Router", "caf22ce31298cf2bf1d152862f80216478ad7c67", {8453}},
      {"Maya Router", "700e97ef07219440487840dc472e7120a7ff11f4", {42161}},
      {"Maya Router", "e3985e6b61b814f7cdb188766562ba71b446b46d", {1}},
      {"OasisDEX", "39755357759ce0d7f32dc8dc45414cca409ae24e", {1}},
      {"Permit2", "0000000000225e31d15943971f47ad3022f714fa", {324}},
      {"Permit2",
       "000000000022d473030f116ddee9f6b43ac78ba3",
       {1, 10, 56, 100, 130, 137, 1868, 8453, 42161, 43114}},
      {"THORChain Router",
       "00dc6100103bc402d490aee3f9a5560cbd91f1d4",
       {8453, 43114}},
      {"THORChain Router", "b30ec53f98ff5947ede720d32ac2da7e52a5f56b", {56}},
      {"THORChain Router", "d37bbe5744d730a1d98d8dc97c42f0ca46ad7146", {1}},
      {"Uniswap Router", "1095692a6237d83c6a72f3f5efedb9a670c49223", {137}},
      {"Uniswap Router", "1906c1d672b88cd1b9ac7593301ca990f94eae07", {56}},
      {"Uniswap Router", "23617e59a5925b2a4bf75d73ff6711cd0b29de85", {1}},
      {"Uniswap Router", "2d01411773c8c24805306e89a41f7855c3c4fe65", {42161}},
      {"Uniswap Router", "4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca", {1}},
      {"Uniswap Router",
       "661e93cca42afacb172121ef892830ca3b70f08d",
       {1868, 43114}},
      {"Uniswap Router", "66a9893cc07d91d95644aedd05d03f95e1dba8af", {1}},
      {"Uniswap Router", "6ff5693b99212da76ad316178a184ab56d299b43", {8453}},
      {"Uniswap Router",
       "8b844f885672f333bc0042cb669255f93a4c1e6b",
       {10, 56, 137, 1868, 42161, 43114}},
      {"Uniswap Router", "a51afafe0263b40edaef0df8781ea9aa03e381a3", {42161}},
      {"Uniswap Router", "d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40", {8453}},
      {"Uniswap Router", "dc264714f68d84cf29bc605589405e78bdbe7c9f", {56, 137}},
      {"Uniswap V2 Router", "7a250d5630b4cf539739df2c5dacb4c659f2488d", {1}},
  };
  EthereumSignTx msg{};
  msg.has_chain_id = msg.has_to = msg.has_data_initial_chunk = true;
  msg.to.size = 20;
  memset(msg.to.bytes, 0x42, 20);
  msg.data_initial_chunk.size = 68;
  uint8_t* data = msg.data_initial_chunk.bytes;
  memcpy(data, "\x39\x50\x93\x51", 4);
  data[67] = 1;
  char body[ETHEREUM_CONFIRM_BODY_SIZE];
  const char* title;
  for (const auto& pin : pins) {
    ASSERT_EQ(40u, strlen(pin.address));
    for (unsigned i = 0; i < 20; i++) {
      data[16 + i] = (bin_from_ascii(pin.address[2 * i]) << 4) |
                     bin_from_ascii(pin.address[2 * i + 1]);
    }
    for (uint32_t chain : {0u, 1u, 10u, 56u, 100u, 130u, 137u, 324u, 1868u,
                           8453u, 42161u, 43114u, 999999u, 65537u}) {
      const bool known = std::find(pin.chains.begin(), pin.chains.end(),
                                   chain) != pin.chains.end();
      msg.chain_id = chain;
      for (int dirty = 0; dirty < 2; ++dirty) {
        if (dirty) data[35] ^= 1;
        char address[43] = "0x";
        ethereum_address_checksum(data + 16, address + 2, false, chain);
        ASSERT_TRUE(
            ethereumFormatTokenCallReview(&msg, body, sizeof(body), &title));
        EXPECT_STREQ(title, "Raise allowance");
        EXPECT_EQ(
            std::string("Raise by 1 base units\nSpender ") +
                (known && !dirty ? std::string(pin.name) + " " : "") + address +
                "\nunknown token 0x4242424242424242424242424242424242424242",
            body)
            << chain;
        if (dirty) data[35] ^= 1;
      }
    }
  }
}

TEST(Ethereum, UnknownErc20CannotBePresentedAsAReviewedTransfer) {
  char rendered[32] = {};
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memset(msg.to.bytes, 0x42, msg.to.size);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  const uint8_t selector[4] = {0xa9, 0x05, 0x9c, 0xbb};
  memcpy(msg.data_initial_chunk.bytes, selector, sizeof(selector));
  memset(msg.data_initial_chunk.bytes + 16, 0x24, 20);
  msg.data_initial_chunk.bytes[67] = 1;
  EXPECT_TRUE(ethereum_isStandardERC20Transfer(&msg));
  EXPECT_FALSE(ethereumFormatTransferAmount(&msg, rendered, sizeof(rendered)));

  char first_review[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, first_review,
                                               sizeof(first_review)));
  EXPECT_NE(std::string::npos,
            std::string(first_review).find("Unknown token contract 0x"));
  EXPECT_NE(std::string::npos,
            std::string(first_review).find("Send 1 base units to 0x"));

  /* Contract substitution must change what the user sees even when calldata,
   * fee and every later data-hash screen are identical. */
  memset(msg.to.bytes, 0x43, msg.to.size);
  char substituted_review[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, substituted_review,
                                               sizeof(substituted_review)));
  EXPECT_STRNE(first_review, substituted_review);

  const uint8_t approve_selector[4] = {0x09, 0x5e, 0xa7, 0xb3};
  memcpy(msg.data_initial_chunk.bytes, approve_selector,
         sizeof(approve_selector));
  char approval_review[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, approval_review,
                                               sizeof(approval_review)));
  EXPECT_NE(std::string::npos, std::string(approval_review).find("Allow 0x"));
  EXPECT_NE(std::string::npos,
            std::string(approval_review).find("amount or token ID: 1?"));

  /* The largest finite approval, 2^255 - 1, is a 77-digit amount; its
   * review must still fit the signing body. */
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  msg.data_initial_chunk.bytes[36] = 0x7f;
  char largest_review[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  EXPECT_TRUE(ethereumFormatUnknownTokenReview(&msg, largest_review,
                                               sizeof(largest_review)));
  EXPECT_NE(std::string::npos,
            std::string(largest_review).find("578960446186580977"));

  /* Unlimited reads UNLIMITED, after its own warning screen, and still states
   * the number, which an ERC-721 reads as a token ID. */
  msg.data_initial_chunk.bytes[36] = 0xff;
  char unlimited_review[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, unlimited_review,
                                               sizeof(unlimited_review)));
  EXPECT_NE(std::string::npos,
            std::string(unlimited_review)
                .find("UNLIMITED amount or token ID: "
                      "11579208923731619542357098500868790785326998466564056403"
                      "9457584007913129639935?"))
      << unlimited_review;
}

/* ERC-7730's threshold: 2^255 and above is UNLIMITED; 2^255 - 1 is exact. */
TEST(Ethereum, UnknownTokenApproveIsUnlimitedFromTwoToThe255) {
  EthereumSignTx msg{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memset(msg.to.bytes, 0x42, 20);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memset(msg.data_initial_chunk.bytes + 16, 0x24, 20);
  char rendered[ETHEREUM_CONFIRM_BODY_SIZE] = {};

  /* From 2^255 the number is still shown whole beside UNLIMITED: for an
   * ERC-721 it is the one token ID approved, so two IDs never review alike. */
  const std::string head =
      "Unknown token contract 0x4242424242424242424242424242424242424242\n"
      "Allow 0x2424242424242424242424242424242424242424 UNLIMITED amount or "
      "token ID: 578960446186580977117854925043439539266349923328202820197287"
      "920039565648199";
  memset(msg.data_initial_chunk.bytes + 36, 0, 32);
  msg.data_initial_chunk.bytes[36] = 0x80;  // 2^255
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(head + "68?", rendered);
  msg.data_initial_chunk.bytes[67] = 1;  // 2^255 + 1
  ASSERT_TRUE(
      ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(head + "69?", rendered);
  msg.data_initial_chunk.bytes[67] = 2;  // 2^255 + 2
  ASSERT_TRUE(
      ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(head + "70?", rendered);

  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  msg.data_initial_chunk.bytes[36] = 0x7f;  // 2^255 - 1
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_NE(std::string::npos,
            std::string(rendered).find(
                "amount or token ID: 578960446186580977117854925043439539266349"
                "92332820282019728792003956564819967?"));

  // A transfer is never "unlimited", whatever its amount.
  memcpy(msg.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(std::string::npos, std::string(rendered).find("UNLIMITED"));
}

TEST(Ethereum, UnknownTokenReviewIsExactAndFailsClosedAtCapacity) {
  EthereumSignTx msg{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memset(msg.to.bytes, 0x42, 20);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  const uint8_t selector[] = {0x09, 0x5e, 0xa7, 0xb3};
  memcpy(msg.data_initial_chunk.bytes, selector, 4);
  memset(msg.data_initial_chunk.bytes + 16, 0x24, 20);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  msg.data_initial_chunk.bytes[36] = 0x7f;  // 2^255 - 1, the largest exact
  const std::string expected =
      "Unknown token contract 0x4242424242424242424242424242424242424242\n"
      "Allow 0x2424242424242424242424242424242424242424 amount or token ID: "
      "57896044618658097711785492504343953926634992332820282019728792003956564819967"
      "?";
  char rendered[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(expected, rendered);
  EXPECT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, expected.size() + 1));
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, expected.size()));
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, 1));
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, 0));
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(nullptr, rendered, sizeof(rendered)));
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, nullptr, sizeof(rendered)));
  for (size_t size : {0u, 4u, 67u, 69u}) {
    msg.data_initial_chunk.size = size;
    EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  }
  msg.data_initial_chunk.size = 68;
  msg.data_initial_chunk.bytes[4] = 1;
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  msg.data_initial_chunk.bytes[4] = 0;
  msg.to.size = 19;
  EXPECT_FALSE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
}

static EthereumSignTx tokenCall(const char* selector, size_t words) {
  EthereumSignTx msg{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memset(msg.to.bytes, 0x42, 20);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 4 + 32 * words;
  memcpy(msg.data_initial_chunk.bytes, selector, 4);
  memset(msg.data_initial_chunk.bytes + 16, 0x24, 20);
  if (words == 3) memset(msg.data_initial_chunk.bytes + 48, 0x11, 20);
  msg.data_initial_chunk.bytes[msg.data_initial_chunk.size - 1] = 1;
  return msg;
}

TEST(Ethereum, TokenCallsStateEveryArgument) {
  const std::string c = "0x4242424242424242424242424242424242424242";
  const std::string a = "0x2424242424242424242424242424242424242424";
  const std::string b = "0x1111111111111111111111111111111111111111";
  const struct {
    const char* selector;
    size_t words;
    const char* title;
    std::string body;
  } cases[] = {
      {"\xa2\x2c\xb4\x65", 2, "Approve ALL",
       "Contract " + c + "\nAllow " + a +
           " to move ALL your NFTs and tokens in it?"},
      {"\x39\x50\x93\x51", 2, "Raise allowance",
       "Raise by 1 base units\nSpender " + a + "\nunknown token " + c},
      {"\xd7\x3d\xd6\x23", 2, "Raise allowance",
       "Raise by 1 base units\nSpender " + a + "\nunknown token " + c},
      {"\x66\x18\x84\x63", 2, "Lower allowance",
       "Lower by 1 base units\nSpender " + a + "\nunknown token " + c},
      {"\xa4\x57\xc2\xd7", 2, "Lower allowance",
       "Lower by 1 base units\nSpender " + a + "\nunknown token " + c},
      {"\x23\xb8\x72\xdd", 3, "Token transfer",
       "Contract " + c + "\nFrom " + a + "\nTo " + b +
           "\nBase units or token ID: 1"},
      {"\x42\x84\x2e\x0e", 3, "NFT transfer",
       "Contract " + c + "\nFrom " + a + "\nTo " + b + "\nToken ID: 1"},
  };
  for (const auto& t : cases) {
    EthereumSignTx msg = tokenCall(t.selector, t.words);
    char out[ETHEREUM_CONFIRM_BODY_SIZE] = {};
    const char* title = nullptr;
    ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
    EXPECT_STREQ(t.title, title);
    EXPECT_EQ(t.body, out);
    EXPECT_FALSE(
        ethereumFormatTokenCallReview(&msg, out, t.body.size(), &title));

    /* Controls: wrong length, dirty address word, native value, an empty
     * `to`, and no `to` at all (has_to clear, the address left intact). */
    auto refused = [&](const EthereumSignTx& bad) {
      return !ethereumFormatTokenCallReview(&bad, out, sizeof(out), &title);
    };
    EthereumSignTx bad = msg;
    bad.data_initial_chunk.size -= 1;
    EXPECT_TRUE(refused(bad)) << t.title;
    bad = msg;
    bad.data_initial_chunk.size += 32;
    EXPECT_TRUE(refused(bad)) << t.title;
    bad = msg;
    bad.data_initial_chunk.bytes[4] = 1;
    EXPECT_TRUE(refused(bad)) << t.title;
    if (t.words == 3) {
      bad = msg;
      bad.data_initial_chunk.bytes[36] = 1;
      EXPECT_TRUE(refused(bad)) << t.title;
    }
    bad = msg;
    bad.has_value = true;
    bad.value.size = 1;
    bad.value.bytes[0] = 1;
    EXPECT_TRUE(refused(bad)) << t.title;
    bad = msg;
    bad.to.size = 0;
    EXPECT_TRUE(refused(bad)) << t.title;
    bad = msg;
    bad.has_to = false;
    ASSERT_EQ(20u, bad.to.size);
    EXPECT_TRUE(refused(bad)) << t.title;
  }
}

TEST(Ethereum, TokenCallRevokeBoolAndUnlimitedIncrease) {
  char out[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  const char* title = nullptr;
  EthereumSignTx msg = tokenCall("\xa2\x2c\xb4\x65", 2);
  msg.data_initial_chunk.bytes[67] = 0;
  ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
  EXPECT_STREQ("Revoke approval", title);
  EXPECT_NE(std::string::npos, std::string(out).find("Remove collection-wide approval for 0x2424"));
  msg.data_initial_chunk.bytes[67] = 2;  // not a bool
  EXPECT_FALSE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
  msg.data_initial_chunk.bytes[67] = 1;
  msg.data_initial_chunk.bytes[36] = 1;
  EXPECT_FALSE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));

  msg = tokenCall("\x39\x50\x93\x51", 2);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
  EXPECT_EQ(
      std::string("Raise by UNLIMITED\n"
                  "115792089237316195423570985008687907853269984665640564"
                  "039457584007913129639935 base units\n"
                  "Spender 0x2424242424242424242424242424242424242424\n"
                  "unknown token 0x4242424242424242424242424242424242424242"),
      out);

  /* The largest transfer, 78 digits and three addresses, still fits. */
  msg = tokenCall("\x23\xb8\x72\xdd", 3);
  memset(msg.data_initial_chunk.bytes + 68, 0xff, 32);
  EXPECT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));

  /* An arbitrary selector is not a token call. */
  msg = tokenCall("\xde\xad\xbe\xef", 2);
  EXPECT_FALSE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
}

/* approve, increaseAllowance and increaseApproval (d73dd623) get the
 * allowance policy. A len below 4 matches a selector prefix; a longer len,
 * such as a whole call's, compares the selector alone. */
TEST(Ethereum, AllowanceSelectorsCompareTheSelectorOnly) {
  for (const char* selector :
       {"\x09\x5e\xa7\xb3", "\x39\x50\x93\x51", "\xd7\x3d\xd6\x23"}) {
    EthereumSignTx msg = tokenCall(selector, 2);
    const uint8_t* data = msg.data_initial_chunk.bytes;
    for (size_t len : {1u, 3u, 4u, 68u, 1024u})
      EXPECT_TRUE(ethereum_isAllowanceSelector(data, len)) << len;
    /* A short prefix compares only its own bytes: those after it differ
     * from the selector's, and a change inside it is refused. */
    for (size_t len : {1u, 2u, 3u}) {
      uint8_t prefix[4];
      memcpy(prefix, selector, 4);
      for (size_t i = len; i < 4; i++) prefix[i] ^= 0x5a;
      EXPECT_TRUE(ethereum_isAllowanceSelector(prefix, len)) << len;
      for (size_t i = 0; i < len; i++) {
        uint8_t changed[4];
        memcpy(changed, prefix, 4);
        changed[i] ^= 0x01;
        EXPECT_FALSE(ethereum_isAllowanceSelector(changed, len))
            << len << " " << i;
      }
    }
  }
  for (const char* other : {"\xa9\x05\x9c\xbb", "\xa4\x57\xc2\xd7",
                            "\x09\x5e\xa7\xb4", "\xd7\x3d\xd6\x24"}) {
    EthereumSignTx msg = tokenCall(other, 2);
    EXPECT_FALSE(ethereum_isAllowanceSelector(msg.data_initial_chunk.bytes, 68));
    EXPECT_FALSE(ethereum_isAllowanceSelector(msg.data_initial_chunk.bytes, 4));
  }
}

TEST(Ethereum, TokenCallReviewRefusesMissingArguments) {
  EthereumSignTx msg = tokenCall("\x39\x50\x93\x51", 2);
  char out[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  const char* title = nullptr;
  ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
  EXPECT_FALSE(ethereumFormatTokenCallReview(nullptr, out, sizeof(out), &title));
  EXPECT_FALSE(ethereumFormatTokenCallReview(&msg, nullptr, sizeof(out), &title));
  EXPECT_FALSE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), nullptr));
}

/* The signer is derived before signing: when it cannot be, the response
 * holds no signature. A node without a curve fails derivation while its key
 * would still sign. */
TEST(Ethereum, TypedHashSignLeavesNoSignatureWithoutAnAddress) {
  kk_test_board_init();
  fsm_init();
  HDNode node{};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  EthereumSignTypedHash msg{};
  msg.domain_separator_hash.size = 32;
  memset(msg.domain_separator_hash.bytes, 0x11, 32);
  EthereumTypedDataSignature resp{};
  node.curve = nullptr;
  fsm_test_clearLastFailure();
  ethereum_typed_hash_sign(&msg, &node, &resp);
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_STREQ("Ethereum address derivation failed",
               fsm_test_lastFailureMessage());
  EXPECT_EQ(resp.signature.size, 0u);
  const uint8_t none[sizeof(resp.signature.bytes)] = {0};
  EXPECT_EQ(0, memcmp(resp.signature.bytes, none, sizeof(none)));
}

/* The withdrawn whole-JSON parser keeps the domain separator between its
 * two calls. Declining the primary type ends that session: the next message
 * needs a new domain. */
TEST(Ethereum, TypesValuesForgetsTheDomainWhenThePrimaryTypeIsDeclined) {
  kk_test_board_init();
  fsm_init();
  HDNode node{};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  // json_create() parses in place: every call gets fresh strings.
  static Ethereum712TypesValues msg;
  auto request = [](uint32_t typevals) {
    msg = Ethereum712TypesValues{};
    strcpy(msg.eip712types,
           "{\"types\":{\"EIP712Domain\":[{\"name\":\"name\",\"type\":"
           "\"string\"}],\"Mail\":[{\"name\":\"x\",\"type\":\"uint256\"}]}}");
    strcpy(msg.eip712primetype, "{\"primaryType\":\"Mail\"}");
    strcpy(msg.eip712data,
           "{\"domain\":{\"name\":\"Mail\"},\"message\":{\"x\":\"1\"}}");
    msg.eip712typevals = typevals;
    return &msg;
  };
  EthereumTypedDataSignature resp{};
  ASSERT_TRUE(kkconfirm_preload(20, 0));
  fsm_test_clearLastFailure();
  e712_types_values(request(1), &resp, &node);
  kkconfirm_drain();
  ASSERT_TRUE(resp.has_domain_separator_hash) << fsm_test_lastFailureMessage();

  ASSERT_TRUE(kkconfirm_preload(0, 1));  // decline the primary type
  resp = EthereumTypedDataSignature{};
  fsm_test_clearLastFailure();
  e712_types_values(request(2), &resp, &node);
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());

  ASSERT_TRUE(kkconfirm_preload(20, 0));
  resp = EthereumTypedDataSignature{};
  fsm_test_clearLastFailure();
  e712_types_values(request(2), &resp, &node);
  kkconfirm_drain();
  EXPECT_STREQ("EIP-712 domain seperator hash must be calculated first",
               fsm_test_lastFailureMessage());
  EXPECT_EQ(resp.signature.size, 0u);
}

TEST(Ethereum, NativeAmountsUseTheSigningChainsTicker) {
  bignum256 amount;
  bn_read_uint64(1500000000000000000ULL, &amount);
  char rendered[32];

  for (auto row :
       std::vector<std::pair<uint32_t, const char*>>{{1, "ETH"},
                                                     {2, "EXP"},
                                                     {8, "UBQ"},
                                                     {10, "ETH"},
                                                     {20, "EOSC"},
                                                     {28, "ETSC"},
                                                     {30, "RBTC"},
                                                     {40, "TLOS"},
                                                     {56, "BNB"},
                                                     {61, "ETC"},
                                                     {64, "ELLA"},
                                                     {100, "xDAI"},
                                                     {130, "ETH"},
                                                     {137, "POL"},
                                                     {8453, "ETH"},
                                                     {42161, "ETH"},
                                                     {43114, "AVAX"}}) {
    ASSERT_TRUE(ethereumFormatAmount(&amount, nullptr, row.first, rendered,
                                     sizeof(rendered)));
    EXPECT_EQ(std::string("1.5 ") + row.second, rendered);
    ASSERT_TRUE(ethereumFormatAmount(&amount, nullptr, row.first + 65536,
                                     rendered, sizeof(rendered)));
    EXPECT_STREQ("1500000000000000000 Wei", rendered);
  }
  ASSERT_TRUE(ethereumFormatAmount(&amount, nullptr, 43114, rendered,
                                   sizeof(rendered)));
  EXPECT_STREQ("1.5 AVAX", rendered);

  ASSERT_TRUE(
      ethereumFormatAmount(&amount, nullptr, 10, rendered, sizeof(rendered)));
  EXPECT_STREQ("1.5 ETH", rendered);

  ASSERT_TRUE(
      ethereumFormatAmount(&amount, nullptr, 8453, rendered, sizeof(rendered)));
  EXPECT_STREQ("1.5 ETH", rendered);

  ASSERT_TRUE(ethereumFormatAmount(&amount, nullptr, 42161, rendered,
                                   sizeof(rendered)));
  EXPECT_STREQ("1.5 ETH", rendered);

  // Unichain: its fee once read "...000 Wei".
  ASSERT_TRUE(
      ethereumFormatAmount(&amount, nullptr, 130, rendered, sizeof(rendered)));
  EXPECT_STREQ("1.5 ETH", rendered);

  /* An unmapped chain must never render a bare, unit-less number. Wei is the
     base unit of every EVM chain, so the amount stays exact while the device
     stops claiming to know an asset name it does not have. */
  ASSERT_TRUE(ethereumFormatAmount(&amount, nullptr, 59144, rendered,
                                   sizeof(rendered)));
  EXPECT_STREQ("1500000000000000000 Wei", rendered);

  ASSERT_TRUE(
      ethereumFormatAmount(&amount, nullptr, 257, rendered, sizeof(rendered)));
  EXPECT_STREQ("1500000000000000000 Wei", rendered);
}

TEST(Ethereum, TransferAmountUsesTheRequestsSigningChain) {
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.has_value = true;
  msg.value.size = 8;
  const uint64_t amount = 1500000000000000000ULL;
  for (size_t i = 0; i < msg.value.size; ++i) {
    msg.value.bytes[msg.value.size - 1 - i] =
        static_cast<uint8_t>(amount >> (8 * i));
  }

  char rendered[32];
  msg.chain_id = 56;
  ASSERT_TRUE(ethereumFormatTransferAmount(&msg, rendered, sizeof(rendered)));
  EXPECT_STREQ("1.5 BNB", rendered);

  msg.chain_id = 137;
  ASSERT_TRUE(ethereumFormatTransferAmount(&msg, rendered, sizeof(rendered)));
  EXPECT_STREQ("1.5 POL", rendered);
}

TEST(Ethereum, Eip712AddressRequiresCanonicalTwentyByteHex) {
  uint8_t encoded[32] = {0};
  ASSERT_EQ(SUCCESS,
            encAddress("0x00112233445566778899aabbccddeeff00112233", encoded));
  for (size_t i = 0; i < 12; i++) EXPECT_EQ(0, encoded[i]);
  EXPECT_EQ(0x00, encoded[12]);
  EXPECT_EQ(0x11, encoded[13]);
  EXPECT_EQ(0x33, encoded[31]);

  EXPECT_NE(SUCCESS, encAddress("0x112233", encoded));
  EXPECT_NE(SUCCESS,
            encAddress("00112233445566778899aabbccddeeff00112233", encoded));
  EXPECT_NE(SUCCESS,
            encAddress("0x00112233445566778899aabbccddeeff0011223g", encoded));
  EXPECT_NE(SUCCESS, encAddress("0x00112233445566778899aabbccddeeff0011223344",
                                encoded));
}

TEST(Ethereum, PrecomputedTypedHashesRequireAdvancedMode) {
  EXPECT_FALSE(ethereum_typed_hash_policy_allows(false));
  EXPECT_TRUE(ethereum_typed_hash_policy_allows(true));
  EXPECT_FALSE(tron_typed_hash_policy_allows(false));
  EXPECT_TRUE(tron_typed_hash_policy_allows(true));
}

TEST(Ethereum, StructuredEip712IsDisabledForPointRelease) {
  EXPECT_FALSE(ethereum_structured_eip712_enabled());
}

// Two real chain-1 table entries, so the decoder's token lookups resolve.
// The table has no chain-1 zero-address entry, so an all-zero word is a
// reliable "unknown token".
static const char kTUSD[] =
    "\x00\x00\x00\x00\x00\x08\x5d\x47\x80\xB7\x31\x19\xb6\x44\xAE\x5e\xcd\x22"
    "\xb3\x76";

static const char kUSDC[] =
    "\xa0\xb8\x69\x91\xc6\x21\x8b\x36\xc1\xd1\x9d\x4a\x2e\x9e\xb0\xce\x36\x06"
    "\xeb\x48";

TEST(Ethereum, TokenCallAllowancesUseTheNetworkAndAllDigits) {
  for (const char* selector : {"\x39\x50\x93\x51", "\xd7\x3d\xd6\x23",
                               "\xa4\x57\xc2\xd7", "\x66\x18\x84\x63"}) {
    auto msg = tokenCall(selector, 2);
    memcpy(msg.to.bytes, kUSDC, 20);
    const char* title;
    char out[ETHEREUM_CONFIRM_BODY_SIZE];
    ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
    const bool lower =
        uint8_t(selector[0]) == 0xa4 || uint8_t(selector[0]) == 0x66;
    EXPECT_STREQ(lower ? "Lower allowance" : "Raise allowance", title);
    EXPECT_EQ(std::string(lower ? "Lower" : "Raise") +
                  " by 0.000001 USDC\n"
                  "Spender 0x2424242424242424242424242424242424242424\n"
                  "Token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
              out);
    msg.chain_id = 8453;
    ASSERT_TRUE(ethereumFormatTokenCallReview(&msg, out, sizeof(out), &title));
    EXPECT_NE(std::string::npos, std::string(out).find("1 base units"));
    EXPECT_EQ(std::string::npos, std::string(out).find("USDC"));
  }
}

// A deposit-shaped call is only THORChain's if it goes to THORChain's router
// ON THIS CHAIN. Without the pin, any contract carrying the selector inherited
// the deposit clear-sign UX and skipped the AdvancedMode blind-sign gate.
static void MakeThorDeposit(EthereumSignTx* msg, const char* to_hex,
                            uint32_t chain_id) {
  *msg = EthereumSignTx{};
  msg->has_to = true;
  msg->to.size = 20;
  for (size_t i = 0; i < 20; i++) {
    char byte[3] = {to_hex[i * 2], to_hex[i * 2 + 1], 0};
    msg->to.bytes[i] = (uint8_t)strtoul(byte, nullptr, 16);
  }
  msg->has_chain_id = true;
  msg->chain_id = chain_id;
  msg->has_data_initial_chunk = true;
  msg->data_initial_chunk.size = 4 + 6 * 32;
  std::memcpy(msg->data_initial_chunk.bytes, THOR_SELECTOR_DEPOSIT_WITH_EXPIRY,
              4);
  // A real deadline: expiry 0 reverts on the classic routers and is refused.
  const uint8_t epoch[4] = {0x65, 0x53, 0xf1, 0x00};  // 1700000000
  std::memcpy(msg->data_initial_chunk.bytes + 4 + 4 * 32 + 28, epoch, 4);
}

TEST(Ethereum, ThorchainDepositIsPinnedToItsRouterOnItsChain) {
  EthereumSignTx msg;

  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  EXPECT_TRUE(thor_isThorchainTx(&msg));

  MakeThorDeposit(&msg, THOR_ROUTER_AVAX, 43114);
  EXPECT_TRUE(thor_isThorchainTx(&msg));

  // An attacker contract with the same calldata shape.
  MakeThorDeposit(&msg, "1234567890123456789012345678901234567890", 1);
  EXPECT_FALSE(thor_isThorchainTx(&msg));

  // The right address on the wrong chain: those 20 bytes are unrelated code
  // there, so it cannot borrow the trusted UX.
  MakeThorDeposit(&msg, THOR_ROUTER, 43114);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_AVAX, 1);
  EXPECT_FALSE(thor_isThorchainTx(&msg));

  // Maya Protocol deposits with the same calldata shape through its own
  // mainnet router. 7.15 routes it through its own predicate
  // (thor_isMayachainTx -> thor_confirmMayaTx, "Maya data" screens) rather
  // than thor_isThorchainTx, so the THORChain predicate must not claim it.
  MakeThorDeposit(&msg, MAYA_ROUTER, 1);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  EXPECT_TRUE(thor_isMayachainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER, 43114);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  EXPECT_FALSE(thor_isMayachainTx(&msg)) << "mainnet identity, mainnet only";
  MakeThorDeposit(&msg, MAYA_ROUTER, 1);
  msg.has_chain_id = false;
  EXPECT_FALSE(thor_isMayachainTx(&msg));

  // A chain with no pinned router, and a tx with no chain at all.
  MakeThorDeposit(&msg, THOR_ROUTER, 56);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  msg.has_chain_id = false;
  EXPECT_FALSE(thor_isThorchainTx(&msg));
}

// The BSC, Base and Arbitrum routers from /inbound_addresses are pinned on
// their own chain only. Base's router shares Avalanche's address. Maya's
// Arbitrum router goes through the Maya predicate, like its mainnet one.
TEST(Ethereum, ThorchainDepositIsPinnedOnBscBaseAndArbitrum) {
  EthereumSignTx msg;

  MakeThorDeposit(&msg, THOR_ROUTER_BSC, 56);
  EXPECT_TRUE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_BASE, 8453);
  EXPECT_TRUE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER_ARB, 42161);
  EXPECT_TRUE(thor_isMayachainTx(&msg));
  EXPECT_FALSE(thor_isThorchainTx(&msg));

  // The right address on the wrong chain still falls to the gate.
  MakeThorDeposit(&msg, THOR_ROUTER_BSC, 1);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_BSC, 8453);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_BASE, 1);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_BASE, 56);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER_BASE, 42161);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER_ARB, 1);
  EXPECT_FALSE(thor_isMayachainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER_ARB, 8453);
  EXPECT_FALSE(thor_isMayachainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER, 42161);
  EXPECT_FALSE(thor_isMayachainTx(&msg));
  MakeThorDeposit(&msg, MAYA_ROUTER_ARB, 42161);
  msg.has_chain_id = false;
  EXPECT_FALSE(thor_isMayachainTx(&msg));
  MakeThorDeposit(&msg, THOR_ROUTER, 42161);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
}

// A complete depositWithExpiry() to `router`, accepted on every screen.
// Native deposits send two coins as both msg.value and the ABI amount; token
// deposits move two whole units of an unlisted token and send no value.
static std::vector<std::string> ThorFullDepositScreens(
    const char* router, uint32_t chain_id, bool native, bool* confirmed,
    bool zero_expiry = false) {
  static const char kMemo[] =
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0";
  const size_t memo_len = sizeof(kMemo) - 1;
  EthereumSignTx msg;
  MakeThorDeposit(&msg, router, chain_id);
  uint8_t* d = msg.data_initial_chunk.bytes;
  std::memset(d + 4 + 12, 0x22, 20);                    // vault
  if (!native) std::memset(d + 4 + 32 + 12, 0x11, 20);  // token
  if (zero_expiry) std::memset(d + 4 + 4 * 32, 0, 32);
  const uint64_t two = 2000000000000000000ULL;
  for (int i = 0; i < 8; i++)
    d[4 + 2 * 32 + 24 + i] = (uint8_t)(two >> (56 - 8 * i));
  d[4 + 3 * 32 + 31] = 0xa0;
  d[4 + 5 * 32 + 31] = (uint8_t)memo_len;
  std::memcpy(d + 4 + 6 * 32, kMemo, memo_len);
  msg.data_initial_chunk.size = 4 + 6 * 32 + ((memo_len + 31) / 32) * 32;
  msg.has_value = true;
  msg.value.size = 8;
  if (native) std::memcpy(msg.value.bytes, d + 4 + 2 * 32 + 24, 8);

  // Routed to this decoder, not to the blind-sign gate.
  const bool maya = thor_isMayachainTx(&msg);
  EXPECT_TRUE(maya || thor_isThorchainTx(&msg)) << chain_id;
  EXPECT_TRUE(kkconfirm_preload(20, 0));
  kkconfirm_capture_start();
  *confirmed = maya ? thor_confirmMayaTx(msg.data_initial_chunk.size, &msg)
                    : thor_confirmThorTx(msg.data_initial_chunk.size, &msg);
  const auto screens = kkconfirm_capture_finish();
  kkconfirm_drain();
  return screens;
}

static bool HasScreen(const std::vector<std::string>& screens,
                      const std::string& body) {
  return std::find(screens.begin(), screens.end(), body) != screens.end();
}

TEST(Ethereum, ThorNewRoutersClearSignNativeAndTokenDeposits) {
  struct Case {
    const char* router;
    uint32_t chain_id;
    const char* label;
    const char* native_amount;
  };
  static const Case kCases[] = {
      {THOR_ROUTER_BSC, 56, "Routing through Thorchain router",
       "Confirm sending 2 BNB"},
      {THOR_ROUTER_BASE, 8453, "Routing through Thorchain router",
       "Confirm sending 2 ETH"},
      {MAYA_ROUTER_ARB, 42161, "Routing through Maya router",
       "Confirm sending 2 ETH"},
  };
  for (const Case& c : kCases) {
    bool confirmed = false;
    auto screens =
        ThorFullDepositScreens(c.router, c.chain_id, true, &confirmed);
    EXPECT_TRUE(confirmed) << c.chain_id;
    ASSERT_FALSE(screens.empty()) << c.chain_id;
    EXPECT_EQ(c.label, screens[0]) << c.chain_id;
    EXPECT_TRUE(HasScreen(screens, c.native_amount)) << c.chain_id;
    EXPECT_TRUE(HasScreen(screens, "Expiry epoch 1700000000")) << c.chain_id;

    screens = ThorFullDepositScreens(c.router, c.chain_id, false, &confirmed);
    EXPECT_TRUE(confirmed) << c.chain_id;
    ASSERT_FALSE(screens.empty()) << c.chain_id;
    EXPECT_EQ(c.label, screens[0]) << c.chain_id;
    EXPECT_TRUE(HasScreen(
        screens, "from asset 1111111111111111111111111111111111111111"))
        << c.chain_id;
    EXPECT_TRUE(HasScreen(screens, "amount 2000000000000000000 unformatted"))
        << c.chain_id;
  }
}

// Exact Base mainnet depositWithExpiry calls observed on 2026-10-12.
// USDT tx d567902e...1d808 has a 100-byte memo (324-byte calldata);
// TRX tx 3492f35c...0e856 has a 64-byte memo (260-byte calldata).
// These regression vectors disclose every memo byte, including the affiliate.
TEST(Ethereum, BaseThorchainRealDepositsReviewCompleteMemo) {
  const struct {
    const char* data;
    const char* value;
    const char* memo;
    const char* amount_screen;
    const char* expiry_screen;
  } cases[] = {
      {"44bc937b0000000000000000000000004d39d5c55cfeb48f44d680fcac204936"
       "35dafdee00000000000000000000000000000000000000000000000000000000"
       "000000000000000000000000000000000000000000000000000000000092a4aa"
       "c79b600000000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6acd804100000000000000000000000000000000000000000000000000000000"
       "000000643d3a54524f4e2e555344542d5452374e48514a454b51584754434938"
       "51385a5934504c384f54535a474a4c4a36543a544d6f554a3245715645536763"
       "614435654a647670686b6b6e384b337563586454703a39333231303034333739"
       "3a6b6565703a3330000000000000000000000000000000000000000000000000"
       "00000000",
       "92a4aac79b6000",
       "=:TRON.USDT-TR7NHQJEKQXGTCI8Q8ZY4PL8OTSZGJLJ6T:"
       "TMoUJ2EqVESgcaD5eJdvphkkn8K3ucXdTp:9321004379:keep:30",
       "Confirm sending 0.0412764 ETH", "Expiry epoch 1791852609"},
      {"44bc937b0000000000000000000000004d39d5c55cfeb48f44d680fcac204936"
       "35dafdee00000000000000000000000000000000000000000000000000000000"
       "00000000000000000000000000000000000000000000000000000000001d5415"
       "7d6dc00000000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6acd810400000000000000000000000000000000000000000000000000000000"
       "000000403d3a54524f4e2e5452583a544d6f554a324571564553676361443565"
       "4a647670686b6b6e384b337563586454703a353734303833303833333a6b6565"
       "703a3330",
       "1d54157d6dc000",
       "=:TRON.TRX:TMoUJ2EqVESgcaD5eJdvphkkn8K3ucXdTp:5740830833:keep:30",
       "Confirm sending 0.0082552256 ETH", "Expiry epoch 1791852804"},
  };
  for (const auto& c : cases) {
    EthereumSignTx msg;
    MakeThorDeposit(&msg, THOR_ROUTER_BASE, 8453);
    msg.data_initial_chunk.size = std::strlen(c.data) / 2;
    for (size_t i = 0; i < msg.data_initial_chunk.size; i++) {
      msg.data_initial_chunk.bytes[i] = (bin_from_ascii(c.data[2 * i]) << 4) |
                                        bin_from_ascii(c.data[2 * i + 1]);
    }
    msg.has_data_length = true;
    msg.data_length = msg.data_initial_chunk.size;
    msg.has_value = true;
    msg.value.size = std::strlen(c.value) / 2;
    for (size_t i = 0; i < msg.value.size; i++) {
      msg.value.bytes[i] = (bin_from_ascii(c.value[2 * i]) << 4) |
                           bin_from_ascii(c.value[2 * i + 1]);
    }
    ASSERT_TRUE(thor_isThorchainTx(&msg));
    ASSERT_EQ(nullptr, thor_depositRefusal(&msg));
    ASSERT_TRUE(kkconfirm_preload(20, 0));
    kkconfirm_capture_start();
    const bool confirmed = thor_confirmThorTx(msg.data_length, &msg);
    const auto screens = kkconfirm_capture_finish();
    kkconfirm_drain();
    EXPECT_TRUE(confirmed);
    EXPECT_TRUE(HasScreen(screens, "Routing through Thorchain router"));
    EXPECT_TRUE(HasScreen(
        screens,
        "Pays UNVERIFIED vault 4d39d5c55cfeb48f44d680fcac20493635dafdee"));
    EXPECT_TRUE(HasScreen(screens, c.amount_screen));
    EXPECT_TRUE(HasScreen(screens, c.expiry_screen));
    std::string shown;
    for (const auto& page : screens) shown += page;
    EXPECT_NE(std::string::npos, shown.find(c.memo)) << shown;

    // The identical calldata cannot borrow the pin on an unrelated address
    // or chain. Avalanche is intentionally excluded: it shares this pin.
    msg.to.bytes[0] ^= 1;
    EXPECT_FALSE(thor_isThorchainTx(&msg));
    msg.to.bytes[0] ^= 1;
    for (uint32_t chain : {1u, 56u, 42161u}) {
      msg.chain_id = chain;
      EXPECT_FALSE(thor_isThorchainTx(&msg)) << chain;
    }
    msg.has_chain_id = false;
    EXPECT_FALSE(thor_isThorchainTx(&msg));
  }
}

// Ethereum mainnet depositWithExpiry() calls KeepKey Desktop sent and the chain
// confirmed (txids below). The memo's limit is the least the swap pays out, in
// THORChain's 1e8 units; the device used to show it as a bare integer
// ("Confirm limit 6074"). A Maya router deposit is MAYAChain's memo grammar
// and units, so it is reviewed by the Maya parser and its limit is never
// scaled as a THORChain amount.
TEST(Ethereum, ThorchainRealDepositsShowTheMinimumReceived) {
  const struct {
    const char* txid;
    const char* router;
    const char* data;
    const char* value;
    const char* limit_screen;  // NULL: no "Swap limit" screen expected
    const char* memo_title;
  } cases[] = {
      // ETH -> BTC, native deposit. 6074 sats.
      {"ffe642e76215d69f3a1519f49049124f471828cf28cb28ada18177d602c346f5",
       THOR_ROUTER,
       "44bc937b000000000000000000000000ed23d1bf7ac2ce8b4c09a090e252ea6e"
       "e5145e6e00000000000000000000000000000000000000000000000000000000"
       "000000000000000000000000000000000000000000000000000000000009acae"
       "705fa80000000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6a5a5a4b00000000000000000000000000000000000000000000000000000000"
       "000000413d3a4254432e4254433a626331713877327970716778333967756378"
       "6379707176326d3930777a397276686d6d72636e70646a733a363037343a6b65"
       "65703a3330000000000000000000000000000000000000000000000000000000"
       "00000000",
       "09acae705fa800", "Swap limit 0.00006074 BTC.BTC",
       "Thorchain swap"},
      // ETH -> USDT; the asset carries its contract, the screen drops it.
      {"2f7453f4f210492f4cf103ea6faf34ef8880eb527ff8702347c9ccaec5d98e9a",
       THOR_ROUTER,
       "44bc937b00000000000000000000000015a18266c5331ac3a7f6bc5cdf25bcc5"
       "5561b4fa00000000000000000000000000000000000000000000000000000000"
       "000000000000000000000000000000000000000000000000000000001828bd8f"
       "7fc0a00000000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6a55b69800000000000000000000000000000000000000000000000000000000"
       "000000753d3a4554482e555344542d3058444143313746393538443245453532"
       "334132323036323036393934353937433133443833314543373a307832376465"
       "3632326363343463353562353363614632393965436564636364414232396143"
       "393841383a3239383636303035373538303a6b6565703a333000000000000000"
       "00000000",
       "1828bd8f7fc0a000", "Swap limit 2986.6005758 ETH.USDT",
       "Thorchain swap"},
      // USDT token deposit (value 0) -> ETH on Base.
      {"25bd372e518e39a1f14103a6c6e186322c60f24d8a6ddc393d0845b50ca78dab",
       THOR_ROUTER,
       "44bc937b00000000000000000000000064fb273b328cde17b15d3fff2731b409"
       "6ff0a132000000000000000000000000dac17f958d2ee523a2206206994597c1"
       "3d831ec700000000000000000000000000000000000000000000000000000000"
       "20c8557f00000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6a41ebde00000000000000000000000000000000000000000000000000000000"
       "000000443d3a424153452e4554483a3078323163396139344146373642353962"
       "313731623332664431323541346564463065394132416433653a333334373639"
       "35313a6b6b3a3330000000000000000000000000000000000000000000000000"
       "00000000",
       "", "Swap limit 0.33476951 BASE.ETH", "Thorchain swap"},
      // ETH -> CACAO through the Maya router: empty limit, Maya's screens.
      {"28eb32ce031e092041a35591310ce61eb77a25bae74d567dcbf56c2eddbbaf43",
       MAYA_ROUTER,
       "44bc937b0000000000000000000000006a16f961e24e6e90bd9f950f768dc42a"
       "7f30566400000000000000000000000000000000000000000000000000000000"
       "0000000000000000000000000000000000000000000000000000000000a948c2"
       "34281bfe00000000000000000000000000000000000000000000000000000000"
       "000000a000000000000000000000000000000000000000000000000000000000"
       "6a554c3f00000000000000000000000000000000000000000000000000000000"
       "000000413d3a4d4159412e434143414f3a6d61796131336434747a6d6568686d"
       "74347238773973346e3067306c77376833676770797639356635356b3a3a6b65"
       "65703a3330000000000000000000000000000000000000000000000000000000"
       "00000000",
       "a948c234281bfe", NULL, "Mayachain swap"},
  };
  for (const auto& c : cases) {
    EthereumSignTx msg;
    MakeThorDeposit(&msg, c.router, 1);
    ASSERT_EQ(0u, std::strlen(c.data) % 2) << c.txid;
    msg.data_initial_chunk.size = std::strlen(c.data) / 2;
    for (size_t i = 0; i < msg.data_initial_chunk.size; i++) {
      msg.data_initial_chunk.bytes[i] = (bin_from_ascii(c.data[2 * i]) << 4) |
                                        bin_from_ascii(c.data[2 * i + 1]);
    }
    msg.has_data_length = true;
    msg.data_length = msg.data_initial_chunk.size;
    msg.has_value = true;
    msg.value.size = std::strlen(c.value) / 2;
    for (size_t i = 0; i < msg.value.size; i++) {
      msg.value.bytes[i] = (bin_from_ascii(c.value[2 * i]) << 4) |
                           bin_from_ascii(c.value[2 * i + 1]);
    }
    const bool maya = thor_isMayachainTx(&msg);
    ASSERT_TRUE(maya || thor_isThorchainTx(&msg)) << c.txid;
    ASSERT_EQ(nullptr, thor_depositRefusal(&msg)) << c.txid;
    ASSERT_TRUE(kkconfirm_preload(20, 0));
    kkconfirm_capture_start();
    const bool confirmed =
        maya ? thor_confirmMayaTx(msg.data_length, &msg)
             : thor_confirmThorTx(msg.data_length, &msg);
    const auto titles = kkconfirm_captured_titles();
    const auto screens = kkconfirm_capture_finish();
    kkconfirm_drain();
    EXPECT_TRUE(confirmed) << c.txid;
    if (c.limit_screen) {
      EXPECT_TRUE(HasScreen(screens, c.limit_screen))
          << c.txid << ::testing::PrintToString(screens);
    }
    for (const auto& screen : screens) {
      if (!c.limit_screen) {
        EXPECT_EQ(std::string::npos, screen.find("Swap limit"))
            << c.txid << " " << screen;
      }
      EXPECT_EQ(std::string::npos, screen.find("Confirm limit")) << screen;
    }
    EXPECT_TRUE(HasScreen(titles, c.memo_title))
        << c.txid << ::testing::PrintToString(titles);
    const char* other = maya ? "Thorchain swap" : "Mayachain swap";
    EXPECT_FALSE(HasScreen(titles, other)) << c.txid;
  }
}

// A complete, clear-signable depositWithExpiry() to the mainnet router: native
// asset (zero address), zero amount, a real expiry, and a 15-byte memo whose
// 32-byte ABI slot therefore has 17 bytes of tail padding to play with.
static const char kThorMemo[] = "+:BTC/BTC::t:10";

static void MakeThorDepositWithMemo(EthereumSignTx* msg) {
  MakeThorDeposit(msg, THOR_ROUTER, 1);
  const size_t memo_off = 4 + 6 * 32;
  msg->data_initial_chunk.size = memo_off + 32;
  // Canonical memo head pointer for the 5-head-word expiry variant.
  msg->data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  msg->data_initial_chunk.bytes[4 + 5 * 32 + 31] = sizeof(kThorMemo) - 1;
  std::memcpy(msg->data_initial_chunk.bytes + memo_off, kThorMemo,
              sizeof(kThorMemo) - 1);
}

// Only memo_len bytes are parsed and drawn, but all memo_padded bytes are
// signed, so non-zero ABI tail padding is up to 31 attacker-chosen bytes that
// this clear-sign path would vouch for while suppressing the raw-calldata
// review. The control below is what makes this meaningful: with zeroed padding
// the same message reaches its first confirm screen (drain() == 0), so the
// dirty variant leaving both queued pairs untouched (drain() == 2) proves the
// refusal happened before any approval was taken, not for some other reason.
TEST(Ethereum, ThorchainDepositRejectsNonZeroMemoPadding) {
  EthereumSignTx msg;

  MakeThorDepositWithMemo(&msg);
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  EXPECT_EQ(0, kkconfirm_drain());

  MakeThorDepositWithMemo(&msg);
  std::memset(msg.data_initial_chunk.bytes + 4 + 6 * 32 + sizeof(kThorMemo) - 1,
              0xff, 32 - (sizeof(kThorMemo) - 1));
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  EXPECT_EQ(2, kkconfirm_drain());
}

static void MakeTransformErc20(EthereumSignTx* msg, const char* in_token,
                               const char* out_token) {
  *msg = EthereumSignTx{};
  msg->has_to = true;
  msg->to.size = 20;
  std::memcpy(msg->to.bytes, ZXSWAP_ADDRESS, msg->to.size);
  msg->has_chain_id = true;
  msg->chain_id = 1;
  msg->has_data_initial_chunk = true;
  msg->data_initial_chunk.size = ZX_TRANSFORM_ERC20_MIN_LEN;
  std::memcpy(msg->data_initial_chunk.bytes, "\x41\x55\x65\xb0", 4);
  msg->data_initial_chunk.bytes[ZX_TRANSFORM_ERC20_HEAD_LEN - 1] = 0xa0;
  if (in_token)
    std::memcpy(msg->data_initial_chunk.bytes + 4 + 12, in_token, 20);
  if (out_token)
    std::memcpy(msg->data_initial_chunk.bytes + 4 + 32 + 12, out_token, 20);
}

TEST(Ethereum, TransformErc20RequiresCompleteCalldataForClearSigning) {
  EthereumSignTx msg;
  MakeTransformErc20(&msg, kTUSD, kUSDC);

  EXPECT_TRUE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));
  EXPECT_FALSE(
      ethereum_contractHandled(msg.data_initial_chunk.size + 1, &msg, nullptr));
}

// The decoder shows the input and minimum output bounds and the complete
// transformations[] body. The token lookup must resolve on the signing chain;
// otherwise a structured screen cannot name the traded assets.
//
// Gating on the lookup rather than on a chain allowlist keeps this correct
// however the tables change. It matters in practice: the generated table
// carries ~1924 entries for chain 1, three each for BSC and Polygon, and NONE
// for Base, Arbitrum or Avalanche, so on those chains every pair fails here.
TEST(Ethereum, TransformErc20RequiresBothTokensResolvable) {
  EthereumSignTx msg;

  // Both known -> the device can name what it is showing.
  MakeTransformErc20(&msg, kTUSD, kUSDC);
  EXPECT_TRUE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));

  // Either side unknown -> refuse to claim it, so ethereum.c falls through to
  // the NOT VERIFIED review with the calldata hash.
  MakeTransformErc20(&msg, nullptr, kUSDC);
  EXPECT_FALSE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr))
      << "unknown INPUT token must not clear-sign";

  MakeTransformErc20(&msg, kTUSD, nullptr);
  EXPECT_FALSE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr))
      << "unknown OUTPUT token must not clear-sign";

  MakeTransformErc20(&msg, nullptr, nullptr);
  EXPECT_FALSE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));

  // A chain with no token table entries at all cannot name either asset, so it
  // must refuse even though 0x deploys the same proxy there. This is what the
  // chain allowlist was previously being asked to approximate.
  for (uint32_t cid : {8453u, 42161u, 43114u}) {
    MakeTransformErc20(&msg, kTUSD, kUSDC);
    msg.chain_id = cid;
    EXPECT_FALSE(
        ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr))
        << "chain " << cid << " has no token entries; nothing is nameable";
  }
}

// The token words are addresses: their upper 12 bytes are signed and shown
// nowhere, so only clean words are claimed.
TEST(Ethereum, TransformErc20ClaimsOnlyCleanTokenWords) {
  EthereumSignTx msg;
  MakeTransformErc20(&msg, kTUSD, kUSDC);
  ASSERT_TRUE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));
  for (size_t offset : {4u, 15u, 36u, 47u}) {
    MakeTransformErc20(&msg, kTUSD, kUSDC);
    msg.data_initial_chunk.bytes[offset] = 1;
    EXPECT_FALSE(
        ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr))
        << offset;
  }
}

TEST(Ethereum, MakerDaoSelectorsAreNotSpecializedForPointRelease) {
  struct MakerCall {
    const uint8_t selector[4];
    size_t argument_count;
  };
  static const MakerCall kCalls[] = {
      {{0xc7, 0x40, 0x73, 0xa1}, 1},  // open(address)
      {{0x1b, 0x96, 0x81, 0x60}, 5},  // wipeAndFree(...,address)
  };

  for (const MakerCall& call : kCalls) {
    EthereumSignTx msg = EthereumSignTx{};
    msg.has_chain_id = true;
    msg.chain_id = 1;
    msg.has_to = true;
    msg.to.size = 20;
    msg.has_data_initial_chunk = true;
    msg.data_initial_chunk.size = 4 + call.argument_count * 32;
    std::memcpy(msg.data_initial_chunk.bytes, call.selector,
                sizeof(call.selector));

    EXPECT_FALSE(
        ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));
  }
}

static const uint8_t kNativePseudoAddress[20] = {
    0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
    0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee};

TEST(Ethereum, TransferDisplayDoesNotAliasHighChainTokenMetadata) {
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.chain_id = 257;
  msg.has_to = true;
  msg.to.size = 20;
  std::memcpy(msg.to.bytes, kTUSD, msg.to.size);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  std::memcpy(msg.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  msg.data_initial_chunk.bytes[67] = 1;
  msg.address_type = OutputAddressType_TRANSFER;

  ASSERT_TRUE(ethereum_isStandardERC20Transfer(&msg));
  char rendered[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  // An unknown token cannot satisfy the account-only amount review. The
  // signing path must instead disclose raw units and the token contract.
  EXPECT_FALSE(ethereumFormatTransferAmount(&msg, rendered, sizeof(rendered)));
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(0u, std::string(rendered).find("Unknown token contract 0x"));
  EXPECT_NE(std::string::npos, std::string(rendered).find("Send 1 base units to 0x"));
  EXPECT_EQ(std::string::npos, std::string(rendered).find(" TUSD"));
  EXPECT_EQ(std::string::npos, std::string(rendered).find(" ETH"));
}

TEST(Ethereum, NativePseudoAddressCallsRenderUnknownOffMainnet) {
  static const uint8_t selectors[][4] = {
      {0xa9, 0x05, 0x9c, 0xbb}, /* transfer(address,uint256) */
      {0x09, 0x5e, 0xa7, 0xb3}, /* approve(address,uint256) */
  };

  for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); ++i) {
    EthereumSignTx msg = EthereumSignTx{};
    msg.has_chain_id = true;
    msg.chain_id = 257;
    msg.has_to = true;
    msg.to.size = sizeof(kNativePseudoAddress);
    std::memcpy(msg.to.bytes, kNativePseudoAddress, msg.to.size);
    msg.has_data_initial_chunk = true;
    msg.data_initial_chunk.size = 68;
    std::memcpy(msg.data_initial_chunk.bytes, selectors[i], 4);
    msg.data_initial_chunk.bytes[67] = 1;

    if (i == 0) {
      ASSERT_TRUE(ethereum_isStandardERC20Transfer(&msg));
    } else {
      ASSERT_FALSE(ethereum_isStandardERC20Transfer(&msg));
    }

    const TokenType* token = tokenByChainAddress(msg.chain_id, msg.to.bytes);
    ASSERT_EQ(UnknownToken, token);

    bignum256 amount;
    bn_from_bytes(msg.data_initial_chunk.bytes + 36, 32, &amount);
    char rendered[32];
    ASSERT_TRUE(ethereumFormatAmount(&amount, token, msg.chain_id, rendered,
                                     sizeof(rendered)));
    EXPECT_STREQ("Unknown token value", rendered);
  }
}

TEST(Ethereum, NativePseudoAddressTransferFormatterIsUnknownOffMainnet) {
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.chain_id = 257;
  msg.has_to = true;
  msg.to.size = sizeof(kNativePseudoAddress);
  std::memcpy(msg.to.bytes, kNativePseudoAddress, msg.to.size);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  std::memcpy(msg.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  msg.data_initial_chunk.bytes[67] = 1;
  msg.address_type = OutputAddressType_TRANSFER;

  ASSERT_TRUE(ethereum_isStandardERC20Transfer(&msg));
  char rendered[ETHEREUM_CONFIRM_BODY_SIZE] = {};
  // An unknown token cannot satisfy the account-only amount review. The
  // signing path must instead disclose raw units and the token contract.
  EXPECT_FALSE(ethereumFormatTransferAmount(&msg, rendered, sizeof(rendered)));
  ASSERT_TRUE(ethereumFormatUnknownTokenReview(&msg, rendered, sizeof(rendered)));
  EXPECT_EQ(0u, std::string(rendered).find("Unknown token contract 0x"));
  EXPECT_NE(std::string::npos, std::string(rendered).find("Send 1 base units to 0x"));
  EXPECT_EQ(std::string::npos, std::string(rendered).find(" TUSD"));
  EXPECT_EQ(std::string::npos, std::string(rendered).find(" ETH"));
}

TEST(Ethereum, Eip712ChainIdRequiresCanonicalUint32) {
  uint32_t value = 0;
  EXPECT_TRUE(eip712_parse_canonical_u32("0", &value));
  EXPECT_EQ(0u, value);
  EXPECT_TRUE(eip712_parse_canonical_u32("4294967295", &value));
  EXPECT_EQ(UINT32_MAX, value);

  EXPECT_FALSE(eip712_parse_canonical_u32("", &value));
  EXPECT_FALSE(eip712_parse_canonical_u32("01", &value));
  EXPECT_FALSE(eip712_parse_canonical_u32("-1", &value));
  EXPECT_FALSE(eip712_parse_canonical_u32("1 ", &value));
  EXPECT_FALSE(eip712_parse_canonical_u32("4294967296", &value));
  EXPECT_FALSE(eip712_parse_canonical_u32(nullptr, &value));
  EXPECT_FALSE(eip712_parse_canonical_u32("1", nullptr));
}

extern "C" {
#include "keepkey/firmware/ethereum_contracts.h"
}

// The 0x Exchange Proxy lives at the same address on many chains, so the two 0x
// decoders cannot be pinned to mainnet the way the Uniswap and Sablier ones
// are. Optimism is the trap: 0x deploys a DIFFERENT proxy there
// (0xdef1abe32c034e558cdd535791643c58a13acc10), so allowing chain 10 for
// ZXSWAP_ADDRESS would narrate an unrelated contract.
TEST(Ethereum, ZxExchangeProxyChainAllowlist) {
  EXPECT_TRUE(zx_isExchangeProxyChain(1));      // Ethereum
  EXPECT_TRUE(zx_isExchangeProxyChain(56));     // BNB Chain
  EXPECT_TRUE(zx_isExchangeProxyChain(137));    // Polygon
  EXPECT_TRUE(zx_isExchangeProxyChain(8453));   // Base
  EXPECT_TRUE(zx_isExchangeProxyChain(42161));  // Arbitrum
  EXPECT_TRUE(zx_isExchangeProxyChain(43114));  // Avalanche

  EXPECT_FALSE(zx_isExchangeProxyChain(10))
      << "Optimism uses a different 0x proxy";

  // Default-deny: anything unlisted falls through to generic disclosure.
  EXPECT_FALSE(zx_isExchangeProxyChain(0));
  EXPECT_FALSE(zx_isExchangeProxyChain(5));
  EXPECT_FALSE(zx_isExchangeProxyChain(250));
  EXPECT_FALSE(zx_isExchangeProxyChain(59144));
  EXPECT_FALSE(zx_isExchangeProxyChain(0xFFFFFFFFu));
}

/* ethereumFormatAmount() takes the Wanchain tx type from a module static that
 * ethereum_signing_init() owns -- and on the transfer path the amount screen is
 * drawn before signing_init() runs. A Wanchain transaction therefore left its
 * type behind, and the NEXT transfer's amount screen named the asset " WAN" on
 * whatever chain it was really on. The Wanchain leg is the in-test control: it
 * must still say " WAN", or a build that simply never set the ticker would
 * pass the Ethereum assertion for the wrong reason. */
TEST(Ethereum, TransferTickerComesFromThisMessageNotTheLastOne) {
  EthereumSignTx wan;
  memset(&wan, 0, sizeof(wan));
  wan.has_chain_id = true;
  wan.chain_id = 888;  // Wanchain
  wan.has_tx_type = true;
  wan.tx_type = 1;
  wan.has_value = true;
  wan.value.size = 8;
  wan.value.bytes[7] = 0x01;  // 1 wei short of nothing, but > 1e9 after padding
  wan.value.bytes[0] = 0x0d;
  char buf[64] = {0};
  ASSERT_TRUE(ethereumFormatTransferAmount(&wan, buf, sizeof(buf)));
  EXPECT_NE(nullptr, strstr(buf, " WAN")) << buf;

  EthereumSignTx eth;
  memset(&eth, 0, sizeof(eth));
  eth.has_chain_id = true;
  eth.chain_id = 1;  // Ethereum mainnet, no tx_type at all
  eth.has_value = true;
  eth.value.size = 8;
  eth.value.bytes[0] = 0x0d;
  eth.value.bytes[7] = 0x01;
  memset(buf, 0, sizeof(buf));
  ASSERT_TRUE(ethereumFormatTransferAmount(&eth, buf, sizeof(buf)));
  EXPECT_EQ(nullptr, strstr(buf, " WAN")) << buf;
  EXPECT_NE(nullptr, strstr(buf, " ETH")) << buf;
}

TEST(Ethereum, NativeThorConfirmationDisplaysValueInsteadOfAbiAmount) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  // Native zero-address deposit: ABI amount is one ETH; msg.value is two.
  const uint8_t one_eth[8] = {0x0d, 0xe0, 0xb6, 0xb3, 0xa7, 0x64, 0, 0};
  const uint8_t two_eth[8] = {0x1b, 0xc1, 0x6d, 0x67, 0x4e, 0xc8, 0, 0};
  memcpy(msg.data_initial_chunk.bytes + 4 + 2 * 32 + 24, one_eth, 8);
  msg.has_value = true;
  msg.value.size = 8;
  memcpy(msg.value.bytes, two_eth, 8);

  // Accept router and vault, then reject the amount screen. Inspect the
  // rendered body at the real screen boundary, independent of memo parsing.
  ASSERT_TRUE(kkconfirm_preload(2, 1));
  kkconfirm_capture_start();
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_NE(screens.end(),
            std::find(screens.begin(), screens.end(), "Confirm sending 2 ETH"));
  EXPECT_EQ(screens.end(),
            std::find(screens.begin(), screens.end(), "Confirm sending 1 ETH"));
}

// A native deposit signs the ABI amount word, which the router ignores in
// favour of msg.value. Real hosts send amount == value (or 0); any other word
// must be shown rather than signed behind identical screens. Returns the
// screen after "Confirm sending", rejecting it so the memo is never reached.
static std::string ThorNativeScreenAfterSending(const char* router,
                                                uint32_t chain_id,
                                                uint8_t amount_coins,
                                                uint8_t value_coins) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, router, chain_id);
  msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  // Whole-coin values: n * 1e18 wei, big-endian in the low 8 bytes.
  const uint64_t amount = amount_coins * 1000000000000000000ULL;
  const uint64_t value = value_coins * 1000000000000000000ULL;
  msg.has_value = true;
  msg.value.size = 8;
  for (int i = 0; i < 8; i++) {
    msg.data_initial_chunk.bytes[4 + 2 * 32 + 24 + i] =
        (uint8_t)(amount >> (56 - 8 * i));
    msg.value.bytes[i] = (uint8_t)(value >> (56 - 8 * i));
  }

  // Accept router, vault and amount; reject whatever comes fourth.
  EXPECT_TRUE(kkconfirm_preload(3, 1));
  kkconfirm_capture_start();
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  if (screens.size() < 4) return "";
  EXPECT_EQ(std::string("Confirm sending ") + std::to_string(value_coins) +
                (chain_id == 43114 ? " AVAX"
                                   : chain_id == 56 ? " BNB"
                                                    : " ETH"),
            screens[2]);
  return screens[3];
}

TEST(Ethereum, ThorNativeAmountEqualToValueNeedsNoExtraScreen) {
  EXPECT_EQ("Expiry epoch 1700000000",
            ThorNativeScreenAfterSending(THOR_ROUTER, 1, 2, 2));
  EXPECT_EQ("Expiry epoch 1700000000",
            ThorNativeScreenAfterSending(MAYA_ROUTER, 1, 2, 2));
  EXPECT_EQ("Expiry epoch 1700000000",
            ThorNativeScreenAfterSending(THOR_ROUTER_AVAX, 43114, 2, 2));
}

TEST(Ethereum, ThorNativeAmountZeroNeedsNoExtraScreen) {
  EXPECT_EQ("Expiry epoch 1700000000",
            ThorNativeScreenAfterSending(THOR_ROUTER, 1, 0, 2));
  EXPECT_EQ("Expiry epoch 1700000000",
            ThorNativeScreenAfterSending(MAYA_ROUTER, 1, 0, 2));
}

TEST(Ethereum, ThorNativeAmountDifferentFromValueIsShown) {
  EXPECT_EQ("1 ETH (ignored by router; value sent: 2 ETH)",
            ThorNativeScreenAfterSending(THOR_ROUTER, 1, 1, 2));
  EXPECT_EQ("3 ETH (ignored by router; value sent: 2 ETH)",
            ThorNativeScreenAfterSending(MAYA_ROUTER, 1, 3, 2));
  EXPECT_EQ("1 BNB (ignored by router; value sent: 2 BNB)",
            ThorNativeScreenAfterSending(THOR_ROUTER_BSC, 56, 1, 2));
}

// THORChain_RouterV6 (Avalanche, Base) skips the deadline when expiration is
// 0, so the screen says so instead of an epoch that reads as already expired.
TEST(Ethereum, ThorV6ExpiryZeroShowsNoExpiry) {
  const struct {
    const char* router;
    uint32_t chain_id;
  } kV6[] = {{THOR_ROUTER_AVAX, 43114}, {THOR_ROUTER_BASE, 8453}};
  for (const auto& c : kV6) {
    for (bool native : {true, false}) {
      bool confirmed = false;
      const auto screens = ThorFullDepositScreens(c.router, c.chain_id, native,
                                                  &confirmed, true);
      EXPECT_TRUE(confirmed) << c.chain_id;
      EXPECT_TRUE(HasScreen(screens, "No expiry")) << c.chain_id;
      for (const auto& body : screens) {
        EXPECT_EQ(std::string::npos, body.find("Expiry epoch")) << body;
      }
    }
  }
}

// RouterV6 reverts a native deposit unless msg.value == amount ("TC:eth amount
// mismatch"), so a mismatch, amount 0 included, is refused before any screen.
// Token deposits keep their behaviour.
TEST(Ethereum, ThorV6NativeAmountMismatchIsRefused) {
  const struct {
    const char* router;
    uint32_t chain_id;
  } kV6[] = {{THOR_ROUTER_AVAX, 43114}, {THOR_ROUTER_BASE, 8453}};
  for (const auto& c : kV6) {
    for (int amount_coins : {0, 1, 3}) {
      EthereumSignTx msg;
      MakeThorDeposit(&msg, c.router, c.chain_id);
      msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
      msg.has_value = true;
      msg.value.size = 1;
      msg.value.bytes[0] = 2;
      msg.data_initial_chunk.bytes[4 + 3 * 32 - 1] = (uint8_t)amount_coins;
      ASSERT_TRUE(thor_isThorchainTx(&msg));
      ASSERT_NE(nullptr, thor_depositRefusal(&msg)) << c.chain_id;
      EXPECT_STREQ("Router would revert: native amount must equal value",
                   thor_depositRefusal(&msg));
      ASSERT_TRUE(kkconfirm_preload(0, 0));
      EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
      EXPECT_EQ(0, kkconfirm_drain()) << "no screen for a doomed deposit";
    }

    // amount == value is what every host sends; it signs.
    bool confirmed = false;
    const auto screens =
        ThorFullDepositScreens(c.router, c.chain_id, true, &confirmed);
    EXPECT_TRUE(confirmed) << c.chain_id;
    for (const auto& body : screens) {
      EXPECT_EQ(std::string::npos, body.find("ignored by router")) << body;
    }

    // A token deposit's amount is pulled by transferFrom and value is 0.
    EthereumSignTx token;
    MakeThorDeposit(&token, c.router, c.chain_id);
    std::memset(token.data_initial_chunk.bytes + 4 + 32 + 12, 0x11, 20);
    token.data_initial_chunk.bytes[4 + 3 * 32 - 1] = 5;
    EXPECT_EQ(nullptr, thor_depositRefusal(&token)) << c.chain_id;
  }
}

// Every classic router requires block.timestamp < expiration, so expiry 0 can
// only revert: refused before any screen. A real deadline, the legacy
// deposit() selector, and native amount != value keep their behaviour there.
TEST(Ethereum, ThorClassicExpiryZeroIsRefused) {
  const struct {
    const char* router;
    uint32_t chain_id;
  } kClassic[] = {{THOR_ROUTER, 1},
                  {MAYA_ROUTER, 1},
                  {THOR_ROUTER_BSC, 56},
                  {MAYA_ROUTER_ARB, 42161}};
  for (const auto& c : kClassic) {
    EthereumSignTx msg;
    MakeThorDeposit(&msg, c.router, c.chain_id);
    EXPECT_EQ(nullptr, thor_depositRefusal(&msg)) << c.chain_id;

    std::memset(msg.data_initial_chunk.bytes + 4 + 4 * 32, 0, 32);
    const bool maya = thor_isMayachainTx(&msg);
    ASSERT_TRUE(maya || thor_isThorchainTx(&msg));
    EXPECT_STREQ("Router would revert: deposit expiry is 0",
                 thor_depositRefusal(&msg))
        << c.chain_id;
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    EXPECT_FALSE(maya ? thor_confirmMayaTx(msg.data_initial_chunk.size, &msg)
                      : thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
    EXPECT_EQ(0, kkconfirm_drain()) << c.chain_id;

    // deposit() has no expiry word; the same zero word is its memo offset.
    std::memcpy(msg.data_initial_chunk.bytes, THOR_SELECTOR_DEPOSIT, 4);
    EXPECT_EQ(nullptr, thor_depositRefusal(&msg)) << c.chain_id;
  }
}

// The largest word must still render (not cancel an approved flow).
TEST(Ethereum, ThorNativeMaxAmountWordStillRenders) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  std::memset(msg.data_initial_chunk.bytes + 4 + 2 * 32, 0xff, 32);
  msg.has_value = true;
  msg.value.size = 1;
  msg.value.bytes[0] = 1;
  ASSERT_TRUE(kkconfirm_preload(3, 1));
  kkconfirm_capture_start();
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  ASSERT_EQ(4u, screens.size());
  EXPECT_EQ(0u, screens[3].rfind("115792089237316195423570985008687907853269984"
                                 "665640564039457.584007913129639935 ETH",
                                 0))
      << screens[3];
}

// depositWithExpiry()'s expiry word is signed, so it must be on screen; a word
// above 2^64 cannot be shown untruncated and is refused before any screen.
TEST(Ethereum, ThorchainDepositWithExpiryShowsTheExpiry) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  const uint8_t epoch[4] = {0x65, 0x53, 0xf1, 0x00};  // 1700000000
  memcpy(msg.data_initial_chunk.bytes + 4 + 4 * 32 + 28, epoch, 4);

  // Accept router, vault and amount, then reject the expiry screen.
  ASSERT_TRUE(kkconfirm_preload(3, 1));
  kkconfirm_capture_start();
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_NE(screens.end(), std::find(screens.begin(), screens.end(),
                                     "Expiry epoch 1700000000"));

  msg.data_initial_chunk.bytes[4 + 4 * 32 + 23] = 1;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Ethereum, TransformErc20DisclosesCompleteRoute) {
  std::vector<uint8_t> route(220, 0x00);
  route[31] = 1;  // transformations[] length word
  route.back() = 0xa5;

  size_t pages = 0;
  size_t offset = 0;
  while (offset < route.size()) {
    char page[BODY_CHAR_MAX];
    const size_t take = confirm_bytes_format_page(
        route.data() + offset, route.size() - offset, page, sizeof(page));
    ASSERT_GT(take, 0u);
    offset += take;
    pages++;
  }
  ASSERT_GT(pages, 1u)
      << "fixture must prove the route is paginated rather than truncated";

  ASSERT_TRUE(kkconfirm_preload(static_cast<int>(pages), 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(zx_confirmZxTransformRoute(route.data(), route.size()));
  std::string shown, expected;
  for (const auto& body : kkconfirm_capture_finish()) shown += body;
  for (uint8_t byte : route)
    expected += byte == 0 ? "\\x00" : byte == 1 ? "\\x01" : "\\xA5";
  EXPECT_EQ(shown, expected);
  EXPECT_EQ(0, kkconfirm_drain());
}

// v7.16.0's TransformErc20AlwaysRequiresAdvancedMode built two complete
// transformERC20 calls that differ only in their transformation data and
// proved neither was clear-signed. alpha clear-signs transformERC20 instead,
// so the property to keep is the one that made v7.16.0 refuse it: two routes
// that differ only in those bytes must not get the same review. Drive the
// whole decoder, not just the route pager.
static void MakeTransformErc20Route(EthereumSignTx* msg,
                                    uint8_t transform_byte) {
  MakeTransformErc20(msg, kTUSD, kUSDC);
  uint8_t* data = msg->data_initial_chunk.bytes;
  msg->data_initial_chunk.size = ZX_TRANSFORM_ERC20_HEAD_LEN + 6 * 32;
  data[4 + 3 * 32 - 1] = 1;     // input amount
  memcpy(data + 4 + 4 * 32 - 3, "\x12\xd6\x87", 3);  // minimum output
  data[4 + 6 * 32 - 1] = 1;     // transformations[] length
  data[4 + 7 * 32 - 1] = 0x20;  // element offset
  data[4 + 8 * 32 - 1] = 1;     // deployment nonce
  data[4 + 9 * 32 - 1] = 0x40;  // data offset
  data[4 + 10 * 32 - 1] = 1;    // data length
  data[4 + 10 * 32] = transform_byte;
}

static std::vector<std::string> TransformErc20Review(const EthereumSignTx& msg) {
  const uint8_t* route =
      msg.data_initial_chunk.bytes + ZX_TRANSFORM_ERC20_HEAD_LEN;
  const size_t route_len =
      msg.data_initial_chunk.size - ZX_TRANSFORM_ERC20_HEAD_LEN;
  int pages = 0;
  for (size_t offset = 0; offset < route_len; ++pages) {
    char page[BODY_CHAR_MAX];
    const size_t take = confirm_bytes_format_page(
        route + offset, route_len - offset, page, sizeof(page));
    if (take == 0) return {};
    offset += take;
  }
  if (!kkconfirm_preload(1 + pages, 0)) return {};
  kkconfirm_capture_start();
  const bool approved =
      zx_confirmZxTransERC20(msg.data_initial_chunk.size, &msg);
  std::vector<std::string> screens = kkconfirm_capture_finish();
  EXPECT_TRUE(approved);
  EXPECT_EQ(0, kkconfirm_drain());
  return screens;
}

TEST(Ethereum, TransformErc20ShowsLongAmount) {
  EthereumSignTx msg;
  MakeTransformErc20Route(&msg, 0x41);
  const uint8_t amount[] = {0x52, 0xb7, 0xd2, 0xdc, 0xc8, 0xc, 0xd2, 0xe4, 0x0, 0x0, 0x1};
  std::memcpy(msg.data_initial_chunk.bytes + 100 - sizeof(amount), amount,
              sizeof(amount));
  auto screens = TransformErc20Review(msg);
  ASSERT_FALSE(screens.empty());
  EXPECT_EQ(screens.front(), "Input 100000000.000000000000000001 TUSD\n"
                             "Minimum output 1.234567 USDC");
  std::memset(msg.data_initial_chunk.bytes + 68, 0xff, 32);
  screens = TransformErc20Review(msg);
  ASSERT_FALSE(screens.empty());
  EXPECT_EQ(0u, screens.front().find("Input full spendable balance TUSD\n"));
  std::memcpy(msg.data_initial_chunk.bytes + 16, kNativePseudoAddress, 20);
  screens = TransformErc20Review(msg);
  ASSERT_FALSE(screens.empty());
  EXPECT_EQ(0u, screens.front().find("Input 0 ETH\n"));
}

TEST(Ethereum, TransformErc20RoutesDifferingOnlyInTransformDataReviewApart) {
  EthereumSignTx first, second;
  MakeTransformErc20Route(&first, 0x41);
  MakeTransformErc20Route(&second, 0x42);
  ASSERT_EQ(first.data_initial_chunk.size, second.data_initial_chunk.size);
  ASSERT_EQ(0, std::memcmp(first.data_initial_chunk.bytes,
                           second.data_initial_chunk.bytes,
                           first.data_initial_chunk.size - 32));
  ASSERT_TRUE(
      ethereum_contractHandled(first.data_initial_chunk.size, &first, nullptr));

  const std::vector<std::string> a = TransformErc20Review(first);
  const std::vector<std::string> b = TransformErc20Review(second);
  ASSERT_GT(a.size(), 2u) << "amounts screen plus a paged route";
  ASSERT_EQ(a.size(), b.size());
  EXPECT_EQ(a.front(), b.front()) << "same tokens and bounds";
  EXPECT_NE(a, b) << "the transformation bytes must reach the screen";
}

// A NO on the bounds page or on any route page ends the review there, and
// the route shown is the one executed: a moved transformations[] offset, or
// native value, is not claimed.
TEST(Ethereum, TransformErc20HonoursADeclineOnEveryPage) {
  EthereumSignTx msg;
  MakeTransformErc20Route(&msg, 0x41);
  ASSERT_TRUE(
      ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));
  const size_t pages = TransformErc20Review(msg).size();
  ASSERT_GT(pages, 2u) << "bounds page plus a paged route";
  for (size_t yes = 0; yes < pages; yes++) {
    ASSERT_TRUE(kkconfirm_preload(static_cast<int>(yes), 1));
    kkconfirm_capture_start();
    EXPECT_FALSE(
        ethereum_contractConfirmed(msg.data_initial_chunk.size, &msg, nullptr))
        << yes;
    EXPECT_EQ(yes + 1, kkconfirm_capture_finish().size()) << yes;
    EXPECT_EQ(0, kkconfirm_drain()) << yes;
  }

  EthereumSignTx moved = msg;
  moved.data_initial_chunk.bytes[ZX_TRANSFORM_ERC20_HEAD_LEN - 1] = 0xc0;
  EXPECT_FALSE(
      ethereum_contractHandled(moved.data_initial_chunk.size, &moved, nullptr));
  EthereumSignTx paid = msg;
  paid.has_value = true;
  paid.value.size = 1;
  paid.value.bytes[0] = 1;
  EXPECT_FALSE(
      ethereum_contractHandled(paid.data_initial_chunk.size, &paid, nullptr));
}

TEST(Ethereum, NativePseudoAddressIsStrictlyChainScoped) {
  EXPECT_EQ(tokenByChainAddress(1, kNativePseudoAddress), EthTestToken);
  EXPECT_EQ(tokenByChainAddress(56, kNativePseudoAddress), UnknownToken);
  EXPECT_EQ(tokenByChainAddress(137, kNativePseudoAddress), UnknownToken);
  EXPECT_EQ(tokenByChainAddress(257, kNativePseudoAddress), UnknownToken);

  /* The sentinel is ETH metadata and must remain a chain-1-only value. */
  EXPECT_STREQ(EthTestToken->ticker, "  ETH");
  EXPECT_TRUE(zx_tokenLabelsThisChain(1, EthTestToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(56, EthTestToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(137, EthTestToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(8453, EthTestToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(42161, EthTestToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(43114, EthTestToken));

  /* Unresolved and NULL stay refused, on every chain -- this helper replaced
     the UnknownToken check, so it has to still do that job. */
  EXPECT_FALSE(zx_tokenLabelsThisChain(1, UnknownToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(56, UnknownToken));
  EXPECT_FALSE(zx_tokenLabelsThisChain(1, NULL));

  /* An ordinary chain-1 table entry is unaffected. */
  const TokenType* usdc = NULL;
  if (tokenByTicker(1, "USDC", &usdc) && usdc != UnknownToken) {
    EXPECT_TRUE(zx_tokenLabelsThisChain(1, usdc));
  }
}

// A deposit with no memo draws a fixed text on the memo screen. It holds a
// space, which no memo byte is drawn as, so a memo cannot spell that screen.
TEST(Ethereum, ThorDepositWithNoMemoCannotBeSpelledByAMemo) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  msg.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 0xa0;
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  kkconfirm_capture_start();
  (void)thor_confirmThorTx(msg.data_initial_chunk.size, &msg);
  const auto screens = kkconfirm_capture_finish();
  kkconfirm_drain();
  ASSERT_TRUE(HasScreen(screens, "(no data)"))
      << ::testing::PrintToString(screens);

  const uint8_t spelled[] = "(no data)";
  char escaped[64];
  ASSERT_TRUE(confirm_bytes_escape(spelled, sizeof(spelled) - 1, escaped,
                                   sizeof(escaped)));
  EXPECT_STRNE("(no data)", escaped);
}

// The fee screen shows the value again. A value the Send screen showed and
// the user approved must not be refused there for being long: 10^27 wei on a
// chain with no ticker is 32 characters.
TEST(Ethereum, LongNativeValueReachesTheFeeScreen) {
  EthereumSignTx msg{};
  msg.has_chain_id = true;
  msg.chain_id = 369;
  msg.has_nonce = msg.has_gas_price = msg.has_gas_limit = true;
  msg.nonce.size = msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  std::memset(msg.to.bytes, 0x11, 20);
  static const uint8_t ten_to_27[12] = {0x03, 0x3b, 0x2e, 0x3c, 0x9f, 0xd0,
                                        0x80, 0x3c, 0xe8, 0x00, 0x00, 0x00};
  msg.has_value = true;
  msg.value.size = sizeof(ten_to_27);
  std::memcpy(msg.value.bytes, ten_to_27, sizeof(ten_to_27));
  HDNode node{};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));

  ASSERT_TRUE(kkconfirm_preload(1, 1));  // approve Send, decline the fee
  fsm_test_clearLastFailure();
  ethereum_signing_init(&msg, &node, /*needs_confirm=*/true);
  EXPECT_EQ(0, kkconfirm_drain()) << "the fee screen was never shown";
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(ethereum_signing_isInProgress());
  msg.chain_id = 1;
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 4;
  msg.value.size = 32;
  std::memset(msg.value.bytes, 0xff, 32);
  storage_setPolicy("AdvancedMode", false);
  ASSERT_FALSE(storage_isPolicyEnabled("AdvancedMode"));
  ASSERT_TRUE(kkconfirm_preload(2, 1));  // both Send pages, decline warning
  fsm_test_clearLastFailure();
  kkconfirm_capture_start();
  ethereum_signing_init(&msg, &node, true);
  kkconfirm_capture_finish();
  const auto titles = kkconfirm_captured_titles();
  EXPECT_EQ(0, kkconfirm_drain()) << "unverified warning was never shown";
  ASSERT_EQ(3u, titles.size()) << ::testing::PrintToString(titles);
  EXPECT_EQ("NOT VERIFIED", titles.back());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(ethereum_signing_isInProgress());
}

TEST(Ethereum, TypedHashSigningRequiresAdvancedMode) {
  EXPECT_FALSE(ethereum_typed_hash_policy_allows(false));
  EXPECT_TRUE(ethereum_typed_hash_policy_allows(true));
}

TEST(Ethereum, DirectSigningEntryRejectsChainIdAboveMaximum) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EthereumSignTx msg{};
  msg.has_chain_id = true;
  msg.chain_id = 2147483630u;
  EXPECT_FALSE(ethereum_chainIdIsValid(&msg));
  HDNode node{};
  fsm_test_clearLastFailure();
  ethereum_signing_init(&msg, &node, false);
  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_STREQ("Chain Id out of bounds", fsm_test_lastFailureMessage());

  // The largest id is let through: the same message, which names no gas
  // price, is refused by the next check instead.
  msg.chain_id--;
  EXPECT_TRUE(ethereum_chainIdIsValid(&msg));
  fsm_test_clearLastFailure();
  ethereum_signing_init(&msg, &node, false);
  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_STREQ("Legacy transactions require gas_price",
               fsm_test_lastFailureMessage());
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Ethereum, DomainOnlyPrimaryTypeRequiresExactMatch) {
  EXPECT_TRUE(ethereum_eip712_is_domain_primary_type("EIP712Domain"));
  EXPECT_FALSE(ethereum_eip712_is_domain_primary_type("EIP"));
  EXPECT_FALSE(ethereum_eip712_is_domain_primary_type("EIP712Domain[]"));
  EXPECT_FALSE(ethereum_eip712_is_domain_primary_type(""));
  EXPECT_FALSE(ethereum_eip712_is_domain_primary_type(nullptr));
}

static const uint8_t DAI_MAINNET_ADDRESS[20] = {
    0x6b, 0x17, 0x54, 0x74, 0xe8, 0x90, 0x94, 0xc4, 0x4d, 0xa9,
    0x8b, 0x95, 0x4e, 0xed, 0xea, 0xc4, 0x95, 0x27, 0x1d, 0x0f};

static const uint8_t USDC_MAINNET_ADDRESS[20] = {
    0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1,
    0x9d, 0x4a, 0x2e, 0x9e, 0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};

static EthereumSignTx liquidity_tx(
    bool known_token, bool add = true,
    const uint8_t* token_address = DAI_MAINNET_ADDRESS) {
  EthereumSignTx msg;
  memset(&msg, 0, sizeof(msg));
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memcpy(msg.to.bytes, UNISWAP_ROUTER_ADDRESS, 20);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 4 + 6 * 32;
  memcpy(msg.data_initial_chunk.bytes,
         add ? "\xf3\x05\xd7\x19" : "\x02\x75\x1c\xec", 4);

  const TokenType* token = tokenByChainAddress(1, token_address);
  EXPECT_NE(UnknownToken, token);
  if (token == UnknownToken) return msg;
  uint8_t unknown[20];
  memset(unknown, 0xa5, sizeof(unknown));
  memcpy(
      msg.data_initial_chunk.bytes + 4 + 32 - 20,
      known_token ? reinterpret_cast<const uint8_t*>(token->address) : unknown,
      20);

  // Token desired/minimum and native minimum.
  msg.data_initial_chunk.bytes[4 + 2 * 32 - 1] = 1;
  msg.data_initial_chunk.bytes[4 + 3 * 32 - 1] = 1;
  msg.data_initial_chunk.bytes[4 + 4 * 32 - 1] = 1;
  // Recipient and deadline.
  memset(msg.data_initial_chunk.bytes + 4 + 5 * 32 - 20, 0x11, 20);
  msg.data_initial_chunk.bytes[4 + 6 * 32 - 1] = 1;
  msg.has_value = true;
  if (add) {
    msg.value.size = 1;
    msg.value.bytes[0] = 1;
  }
  return msg;
}

static void set_word_u64(EthereumSignTx& msg, size_t word, uint64_t value) {
  uint8_t* out = msg.data_initial_chunk.bytes + 4 + word * 32;
  memset(out, 0, 32);
  for (size_t i = 0; i < 8; i++) {
    out[31 - i] = static_cast<uint8_t>(value);
    value >>= 8;
  }
}

static EthereumSignTx approve_liquidity_tx() {
  EthereumSignTx msg;
  memset(&msg, 0, sizeof(msg));
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  // Canonical mainnet DAI/WETH Uniswap V2 pair.
  const uint8_t pair[20] = {0xa4, 0x78, 0xc2, 0x97, 0x5a, 0xb1, 0xea,
                            0x89, 0xe8, 0x19, 0x68, 0x11, 0xf5, 0x1a,
                            0x7b, 0x7a, 0xde, 0x33, 0xeb, 0x11};
  memcpy(msg.to.bytes, pair, sizeof(pair));
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 4 + 2 * 32;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memcpy(msg.data_initial_chunk.bytes + 4 + 12, UNISWAP_ROUTER_ADDRESS, 20);
  msg.data_initial_chunk.bytes[4 + 2 * 32 - 1] = 1;
  msg.has_value = true;
  return msg;
}

// The declared calldata length is the ONLY thing bounding the ABI reads:
// abi_word() indexes data_initial_chunk.bytes + 4 + word*32 without consulting
// .size, and that nanopb buffer is not cleared between messages (see
// ethereum_contracts.c). Drop the equality and a 4-byte addLiquidityETH call
// gets its token, amounts, recipient and deadline from the PREVIOUS
// transaction's leftovers — clear-signed on the Uniswap screens.
//
// So build from the shapes that PASS and vary only the size. The earlier
// fixture was memset to zero and never set has_chain_id, and `!has_chain_id`
// is the first term of both shape predicates' short-circuiting || chain, so
// every assertion here was satisfied by the chain-id gate and the size guards
// could have been deleted outright. The ASSERT_TRUE controls are what pin
// that: they fail if anything but the size stops these messages.
TEST(Ethereum, LiquiditySelectorChecksDeclaredCalldataLength) {
  EthereumSignTx liquidity = liquidity_tx(true);
  ASSERT_TRUE(zx_isZxLiquidTx(&liquidity));

  liquidity.data_initial_chunk.size = 3;  // shorter than the selector
  EXPECT_FALSE(zx_isZxLiquidTx(&liquidity));

  liquidity.data_initial_chunk.size = 4 + 6 * 32 + 1;
  EXPECT_FALSE(zx_isZxLiquidTx(&liquidity));

  EthereumSignTx approve = approve_liquidity_tx();
  ASSERT_TRUE(zx_isZxApproveLiquid(&approve));

  approve.data_initial_chunk.size = 4;
  EXPECT_FALSE(zx_isZxApproveLiquid(&approve));

  approve.data_initial_chunk.size = 4 + 2 * 32 + 1;
  EXPECT_FALSE(zx_isZxApproveLiquid(&approve));
}

TEST(Ethereum, LiquidityCancellationFailsClosed) {
  EthereumSignTx msg = liquidity_tx(true);
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(
      zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, nullptr));
  EXPECT_EQ(0, kkconfirm_drain());
}

// The recipient screen labels the address against the signing node the caller
// passes in, so a matching and a foreign recipient must render differently.
TEST(Ethereum, LiquidityRecipientIsLabelledAgainstTheSigningNode) {
  const uint8_t seed[32] = {1};
  HDNode node;
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &node));
  uint8_t self[20];
  ASSERT_TRUE(hdnode_get_ethereum_pubkeyhash(&node, self));

  char self_hex[41];
  for (int i = 0; i < 20; i++) snprintf(self_hex + 2 * i, 3, "%02x", self[i]);
  const std::string mine = std::string("this wallet\n0x") + self_hex;
  const std::string foreign = "NOT this wallet\n0x" + std::string(40, '1');

  for (bool is_self : {true, false}) {
    EthereumSignTx msg = liquidity_tx(true);
    if (is_self)
      memcpy(msg.data_initial_chunk.bytes + 4 + 5 * 32 - 20, self, 20);
    // Accept token and token-min, then reject the recipient screen.
    ASSERT_TRUE(kkconfirm_preload(2, 1));
    kkconfirm_capture_start();
    EXPECT_FALSE(
        zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, &node));
    const auto screens = kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    ASSERT_EQ(3u, screens.size());
    EXPECT_EQ(is_self ? mine : foreign, screens[2]);
  }
}

TEST(Ethereum, LiquidityRejectsUnknownTokenBeforeConfirmation) {
  EthereumSignTx msg = liquidity_tx(false);
  EXPECT_FALSE(
      zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, nullptr));
}

TEST(Ethereum, LiquidityClearSigningIsMainnetOnly) {
  EthereumSignTx msg = liquidity_tx(true);
  EXPECT_TRUE(zx_isZxLiquidTx(&msg));

  msg.chain_id = 137;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));
  msg.chain_id = 1;
  msg.has_chain_id = false;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));
}

TEST(Ethereum, LiquidityRejectsTruncatedDeadlineAndNoncanonicalAddresses) {
  EthereumSignTx msg = liquidity_tx(true);
  msg.data_initial_chunk.bytes[4 + 5 * 32] = 1;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));
  EXPECT_FALSE(
      zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, nullptr));

  msg = liquidity_tx(true);
  msg.data_initial_chunk.bytes[4] = 1;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));

  msg = liquidity_tx(true);
  msg.data_initial_chunk.bytes[4 + 4 * 32] = 1;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));
}

TEST(Ethereum, RemoveLiquidityRejectsNativeValue) {
  EthereumSignTx msg = liquidity_tx(true, false);
  EXPECT_TRUE(zx_isZxLiquidTx(&msg));
  msg.value.size = 1;
  msg.value.bytes[0] = 1;
  EXPECT_FALSE(zx_isZxLiquidTx(&msg));
}

TEST(Ethereum, RemoveLiquidityFormatsPrimaryAmountAsLpTokens) {
  EthereumSignTx add = liquidity_tx(true, true, USDC_MAINNET_ADDRESS);
  set_word_u64(add, 1, UINT64_C(1000000000000000000));
  char formatted[96];
  ASSERT_TRUE(
      zx_formatZxLiquidityPrimaryAmount(&add, formatted, sizeof(formatted)));
  EXPECT_STREQ("1000000000000 USDC", formatted);

  EthereumSignTx remove = liquidity_tx(true, false, USDC_MAINNET_ADDRESS);
  set_word_u64(remove, 1, UINT64_C(1000000000000000000));
  ASSERT_TRUE(
      zx_formatZxLiquidityPrimaryAmount(&remove, formatted, sizeof(formatted)));
  EXPECT_STREQ("1 LP", formatted);
}

TEST(Ethereum, LiquidityFormatsFullUint256WithoutBlankConfirmation) {
  EthereumSignTx msg = liquidity_tx(true);
  memset(msg.data_initial_chunk.bytes + 4 + 32, 0xff, 32);
  char formatted[96];
  ASSERT_TRUE(
      zx_formatZxLiquidityPrimaryAmount(&msg, formatted, sizeof(formatted)));
  EXPECT_GT(strlen(formatted), 32u);

  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(
      zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, nullptr));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Ethereum, LpApprovalRequiresMainnetDerivedPairAndCanonicalSpender) {
  EthereumSignTx msg = approve_liquidity_tx();
  EXPECT_TRUE(zx_isZxApproveLiquid(&msg));

  msg.to.bytes[0] ^= 1;
  EXPECT_FALSE(zx_isZxApproveLiquid(&msg));

  msg = approve_liquidity_tx();
  msg.chain_id = 137;
  EXPECT_FALSE(zx_isZxApproveLiquid(&msg));

  msg = approve_liquidity_tx();
  msg.data_initial_chunk.bytes[4] = 1;
  EXPECT_FALSE(zx_isZxApproveLiquid(&msg));
}

// Direct LP checks require the normalized zero that dispatch supplies.
TEST(Ethereum, LpApprovalRefusesPaddedValue) {
  EthereumSignTx msg = approve_liquidity_tx();
  ASSERT_TRUE(zx_isZxApproveLiquid(&msg));

  msg.value.size = 32;  // 32 zero bytes
  EXPECT_FALSE(zx_isZxApproveLiquid(&msg));
}

static void check_liquidity_minima(EthereumSignTx& msg, HDNode& node) {
  set_word_u64(msg, 2, 2);
  set_word_u64(msg, 3, 3);
  kkconfirm_capture_start();
  EXPECT_TRUE(zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, &node));
  const auto bodies = kkconfirm_capture_finish();
  const auto titles = kkconfirm_captured_titles();
  EXPECT_EQ("Uniswap Token Min", titles.at(1));
  EXPECT_EQ("0.000000000000000002 DAI", bodies.at(1));
  if (msg.value.size) {
    EXPECT_EQ("Uniswap ETH", titles.at(3));
    EXPECT_EQ("0.000000000000000004 ETH", bodies.at(3));
  }
  EXPECT_EQ("Uniswap ETH Min", titles.at(titles.size() - 2));
  EXPECT_EQ("0.000000000000000003 ETH", bodies.at(bodies.size() - 2));
}

TEST(Ethereum, AddLiquidityToThirdPartyCanCompleteAllConfirmations) {
  const uint8_t seed[32] = {1};
  HDNode node;
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &node));
  EthereumSignTx msg = liquidity_tx(true, true);

  msg.value.bytes[0] = 4;
  ASSERT_TRUE(kkconfirm_preload(6, 0));
  check_liquidity_minima(msg, node);
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Ethereum, RemoveLiquidityToThirdPartyCanCompleteAllConfirmations) {
  const uint8_t seed[32] = {1};
  HDNode node;
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &node));
  EthereumSignTx msg = liquidity_tx(true, false);

  ASSERT_TRUE(kkconfirm_preload(5, 0));
  check_liquidity_minima(msg, node);
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Ethereum, ApproveLiquidityRouterRejectsUnreviewedTail) {
  EthereumSignTx msg = approve_liquidity_tx();
  ASSERT_EQ(68u, msg.data_initial_chunk.size);
  ASSERT_TRUE(zx_isZxApproveLiquid(&msg));
  EXPECT_TRUE(ethereum_contractHandled(68, &msg, nullptr));
  /* Calldata that continues past the initial chunk streams in unreviewed. */
  EXPECT_FALSE(ethereum_contractHandled(69, &msg, nullptr));
  EXPECT_FALSE(ethereum_contractHandled(1024, &msg, nullptr));
  msg.data_initial_chunk.size = 69;
  EXPECT_FALSE(zx_isZxApproveLiquid(&msg));
  EXPECT_FALSE(ethereum_contractHandled(69, &msg, nullptr));
}

// failMessage() sizes failMsgReturn[] to GENERAL_ERROR..JSON_TYPE_WNOVAL and
// indexes it err - GENERAL_ERROR. USER_CANCELLED (== LAST_ERROR) is the one
// code above the table; it is answered before any lookup, so it must never
// index it, and no slot the other codes reach may be NULL.
extern "C" const char* failMsgReturn[];

TEST(Ethereum, Eip712UserCancelledIsOutsideTheFailMessageTable) {
  EXPECT_EQ(JSON_TYPE_WNOVAL + 1, USER_CANCELLED);
  EXPECT_EQ(USER_CANCELLED, LAST_ERROR);
  EXPECT_NE(USER_CANCELLED, SUCCESS);
  EXPECT_NE(USER_CANCELLED, NULL_MSG_HASH);
  for (int err = GENERAL_ERROR; err <= JSON_TYPE_WNOVAL; err++) {
    ASSERT_NE(nullptr, failMsgReturn[err - GENERAL_ERROR]) << "code " << err;
    EXPECT_GT(strlen(failMsgReturn[err - GENERAL_ERROR]), 0u) << "code " << err;
  }
}

// A max LP approval was refused: 2^256-1 at 18 decimals overflows the body.
// It is reviewed as UNLIMITED LP instead.
TEST(Ethereum, UnlimitedLpApprovalIsReviewedAsUnlimited) {
  EthereumSignTx msg = approve_liquidity_tx();
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  ASSERT_TRUE(zx_isZxApproveLiquid(&msg));
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(zx_confirmApproveLiquidity(68, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  ASSERT_EQ(2u, screens.size());
  EXPECT_EQ(
      "Allow Uniswap V2 Router 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D to "
      "spend UNLIMITED LP?",
      screens[0]);
}

TEST(Ethereum, LongFiniteLpApprovalShowsAmountAndPool) {
  EthereumSignTx msg = approve_liquidity_tx();
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);
  msg.data_initial_chunk.bytes[67] = 0xfe;
  ASSERT_TRUE(kkconfirm_preload(3, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(zx_confirmApproveLiquidity(68, &msg));
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  ASSERT_EQ(3u, screens.size());
  EXPECT_EQ(
      (std::vector<std::string>{"Uniswap LP Approval 1/2",
                                "Uniswap LP Approval 2/2", "Uniswap LP Pool"}),
      kkconfirm_captured_titles());
  EXPECT_EQ(
      "Allow Uniswap V2 Router 0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D "
      "to spend 115792089237316195423570985008687907853269984665640564039457"
      ".584007913129639934 LP?",
      screens[0] + screens[1]);
  EXPECT_EQ(" DAI\n0xa478c2975ab1ea89e8196811f51a7b7ade33eb11", screens[2]);
}

// ---- THORChain deposit(address,address,uint256,string) fixtures ----------

static void thor_hex20(const char* hex, uint8_t out[20]) {
  for (size_t i = 0; i < 20; i++) {
    out[i] = (bin_from_ascii(hex[2 * i]) << 4) | bin_from_ascii(hex[2 * i + 1]);
  }
}

// Canonical mainnet deposit() with a 11-byte memo ("ADD:ETH.ETH") padded to
// one 32-byte word: 4 + 5 * 32 + 32 = 196 bytes, memo at offset 164.
static const size_t kThorMemoOff = 4 + 5 * 32;

static const size_t kThorMemoLen = 11;

static EthereumSignTx thor_deposit_tx(const uint8_t asset[20],
                                      const uint8_t amount_word[32]) {
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  thor_hex20(THOR_ROUTER, msg.to.bytes);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = kThorMemoOff + 32;
  msg.has_data_length = true;
  msg.data_length = msg.data_initial_chunk.size;
  uint8_t* d = msg.data_initial_chunk.bytes;
  memcpy(d, THOR_SELECTOR_DEPOSIT, 4);
  memset(d + 4 + 12, 0x11, 20);  // vault
  memcpy(d + 4 + 32 + 12, asset, 20);
  memcpy(d + 4 + 2 * 32, amount_word, 32);
  d[4 + 3 * 32 + 31] = 0x80;  // memo offset
  d[4 + 4 * 32 + 31] = kThorMemoLen;
  memcpy(d + kThorMemoOff, "ADD:ETH.ETH", kThorMemoLen);
  return msg;
}

static const uint8_t kThorZeroAsset[20] = {};

static const uint8_t kThorOneAmount[32] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

TEST(Ethereum, ThorchainDepositRejectsNonzeroAbiTailPadding) {
  /* A zero-padded deposit is accepted. Screen count is not asserted; enough
     accepts are queued and any surplus is drained. */
  EthereumSignTx ok = thor_deposit_tx(kThorZeroAsset, kThorOneAmount);
  ASSERT_TRUE(thor_isThorchainTx(&ok));
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  EXPECT_TRUE(thor_confirmThorTx(ok.data_initial_chunk.size, &ok));
  kkconfirm_drain();

  /* One nonzero byte anywhere in the 21 padding bytes is refused before any
     screen: first, middle and last padding byte. */
  const size_t offsets[] = {kThorMemoOff + kThorMemoLen,
                            kThorMemoOff + kThorMemoLen + 10,
                            kThorMemoOff + 31};
  for (size_t off : offsets) {
    EthereumSignTx bad = thor_deposit_tx(kThorZeroAsset, kThorOneAmount);
    bad.data_initial_chunk.bytes[off] = 1;
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    EXPECT_FALSE(thor_confirmThorTx(bad.data_initial_chunk.size, &bad))
        << "padding byte at " << off;
    EXPECT_EQ(0, kkconfirm_drain()) << "a screen ran at " << off;
  }
}

// A deposit of an unlisted token shows its raw amount. 2^256 - 1 is 78
// digits; with " unformatted" it once overflowed a 41-byte buffer and the
// deposit was refused. Every amount renders in full and signs.
TEST(Ethereum, ThorchainUnknownAssetMaxAmountRendersInFull) {
  uint8_t unknown[20];
  memset(unknown, 0x42, sizeof(unknown));
  ASSERT_EQ(UnknownToken, tokenByChainAddress(1, unknown));

  uint8_t max_word[32];
  memset(max_word, 0xff, sizeof(max_word));
  EthereumSignTx big = thor_deposit_tx(unknown, max_word);
  ASSERT_TRUE(thor_isThorchainTx(&big));
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thor_confirmThorTx(big.data_initial_chunk.size, &big));
  std::string shown;  // A long body is paged; nothing is cut.
  for (const std::string& page : kkconfirm_capture_finish()) shown += page;
  kkconfirm_drain();
  EXPECT_NE(std::string::npos,
            shown.find("amount 115792089237316195423570985008687907853269984665"
                       "640564039457584007913129639935 unformatted"))
      << shown;

  /* A small amount for the same unknown asset still clear-signs. */
  EthereumSignTx modest = thor_deposit_tx(unknown, kThorOneAmount);
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  EXPECT_TRUE(thor_confirmThorTx(modest.data_initial_chunk.size, &modest));
  kkconfirm_drain();
}

TEST(Ethereum, ContractAmountCallsitesFailClosedAtDisplayBoundary) {
  uint8_t max_word[32];
  std::memset(max_word, 0xff, sizeof(max_word));
  char rendered[41];

  EXPECT_FALSE(sa_formatUint256(max_word, "", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      sa_formatUint256(max_word, " Token Units", rendered, sizeof(rendered)));

  uint8_t one[32] = {};
  one[31] = 1;
  ASSERT_TRUE(
      sa_formatUint256(one, " Token Units", rendered, sizeof(rendered)));
  EXPECT_STREQ("1 Token Units", rendered);

  /* THORChain: the native amount is msg.value, and even 2^256 - 1 wei
     renders in full rather than being refused or shown blank. */
  EthereumSignTx msg = thor_deposit_tx(kThorZeroAsset, max_word);
  msg.has_value = true;
  msg.value.size = 32;
  memset(msg.value.bytes, 0xff, 32);
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
  std::string shown;
  for (const std::string& page : kkconfirm_capture_finish()) shown += page;
  kkconfirm_drain();
  EXPECT_NE(std::string::npos,
            shown.find("Confirm sending 115792089237316195423570985008687907853"
                       "269984665640564039457.584007913129639935 ETH"))
      << shown;
}

TEST(Ethereum, ThorchainNativeAssetUsesOnlyItsZeroAddressSentinel) {
  /* Zero address = native: msg.value is displayed and accepted. */
  EthereumSignTx native = thor_deposit_tx(kThorZeroAsset, kThorOneAmount);
  native.has_value = true;
  native.value.size = 1;
  native.value.bytes[0] = 1;
  ASSERT_TRUE(kkconfirm_preload(8, 0));
  EXPECT_TRUE(thor_confirmThorTx(native.data_initial_chunk.size, &native));
  kkconfirm_drain();

  /* Any other asset word, including the 0xEeee..Ee pseudo-address, is a token
     deposit and must not also carry native value: refused before any screen. */
  uint8_t token[20] = {};
  token[19] = 1;
  const uint8_t* others[] = {kNativePseudoAddress, token};
  for (const uint8_t* asset : others) {
    EthereumSignTx msg = thor_deposit_tx(asset, kThorOneAmount);
    msg.has_value = true;
    msg.value.size = 1;
    msg.value.bytes[0] = 1;
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    EXPECT_FALSE(thor_confirmThorTx(msg.data_initial_chunk.size, &msg));
    EXPECT_EQ(0, kkconfirm_drain());
  }
}


extern "C" {
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/firmware/ethereum_contracts/zxswap.h"
#include "pb_decode.h"
}

// A `to` sent twice, the second time empty, decodes to size 0 with the first
// value's bytes still in place. That is a contract creation, and no decoder
// may show it as a call to the contract those bytes name.
TEST(Ethereum, DuplicateEmptyToIsNotClaimedByAContractDecoder) {
  std::vector<uint8_t> wire;
  auto field = [&](uint8_t tag, const uint8_t* p, size_t n) {
    wire.push_back(tag);
    wire.push_back(static_cast<uint8_t>(n));
    wire.insert(wire.end(), p, p + n);
  };
  const uint8_t gas_price[] = {0x04, 0xa8, 0x17, 0xc8, 0x00};
  const uint8_t gas_limit[] = {0x0f, 0x42, 0x40};
  uint8_t data[68] = {0xfe, 0xa7, 0xc5, 0x3f};  // withdrawFromSalary
  data[35] = 1;
  data[67] = 1;
  field(0x1a, gas_price, sizeof(gas_price));
  field(0x22, gas_limit, sizeof(gas_limit));
  field(0x2a, reinterpret_cast<const uint8_t*>(SAPROXY_ADDRESS), 20);
  field(0x2a, data, 0);  // `to` again, empty
  field(0x3a, data, sizeof(data));
  wire.push_back(0x40);  // data_length
  wire.push_back(68);
  wire.push_back(0x60);  // chain_id
  wire.push_back(1);

  EthereumSignTx msg = EthereumSignTx{};
  pb_istream_t in = pb_istream_from_buffer(wire.data(), wire.size());
  ASSERT_TRUE(pb_decode(&in, EthereumSignTx_fields, &msg));
  ASSERT_EQ(0u, msg.to.size);
  ASSERT_EQ(0, std::memcmp(msg.to.bytes, SAPROXY_ADDRESS, 20));
  EXPECT_FALSE(ethereum_contractHandled(68, &msg, nullptr));

  // Control: the same call with `to` sent once is the Sablier withdrawal.
  msg.to.size = 20;
  EXPECT_TRUE(ethereum_contractHandled(68, &msg, nullptr));
}

// The chain id is signed. Chains that share a ticker draw the same amount
// screens, so the last screen's title has to tell them apart.
TEST(Ethereum, LastScreenTitleNamesTheChain) {
  auto title = [](bool has_chain, uint32_t chain_id) {
    EthereumSignTx msg = EthereumSignTx{};
    msg.has_chain_id = has_chain;
    msg.chain_id = chain_id;
    char out[24];
    ethereum_transactionTitle(&msg, out, sizeof(out));
    return std::string(out);
  };
  EXPECT_EQ("Transaction", title(true, 1));
  EXPECT_EQ("Transaction", title(false, 0));
  EXPECT_EQ("Tx on Base", title(true, 8453));
  EXPECT_EQ("Tx on Arbitrum", title(true, 42161));
  EXPECT_EQ("Tx on Optimism", title(true, 10));
  EXPECT_EQ("Tx on Unichain", title(true, 130));
  EXPECT_EQ("Tx on chain 59144", title(true, 59144));
  EXPECT_EQ("Tx on chain 11155111", title(true, 11155111));
  EXPECT_NE(title(true, 1), title(true, 8453));   // both "ETH" chains
  EXPECT_NE(title(true, 59144), title(true, 11155111));  // both "Wei" chains
  // A wrapped title draws over the body: every one fits a row.
  for (uint32_t chain :
       {10u, 56u, 100u, 130u, 137u, 8453u, 42161u, 43114u, 2147483629u}) {
    EXPECT_EQ(1u, calc_str_line(get_title_font(), title(true, chain).c_str(),
                                TITLE_WIDTH))
        << title(true, chain);
  }
}

// The amounts of a liquidity call do not say which way they move, so the
// first screen of either flow names the operation, in a title that fits a row.
TEST(Ethereum, LiquidityFirstScreenNamesTheOperation) {
  for (bool add : {true, false}) {
    EthereumSignTx msg = liquidity_tx(true, add);
    // Decline the first screen, so it is the only one drawn.
    ASSERT_TRUE(kkconfirm_preload(0, 1));
    kkconfirm_capture_start();
    EXPECT_FALSE(
        zx_confirmZxLiquidTx(msg.data_initial_chunk.size, &msg, nullptr));
    kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    const std::vector<std::string> titles = kkconfirm_captured_titles();
    ASSERT_EQ(1u, titles.size());
    EXPECT_EQ(add ? "Uniswap Add Liquidity" : "Uniswap LP Burn", titles[0]);
    std::string drawn = titles[0];
    for (char& ch : drawn) ch = (char)toupper((unsigned char)ch);
    EXPECT_EQ(1u, calc_str_line(get_title_font(), drawn.c_str(), TITLE_WIDTH))
        << drawn;
  }
}

// The 0x router reads isSushi as "any non-zero word". Only the low four bytes
// were checked, so a set upper byte traded on Sushiswap under a "Uniswap"
// title. Non-canonical words are not claimed.
TEST(Ethereum, ZxSwapClaimsOnlyCanonicalWords) {
  // Both tokens must be in the (priority-only) token table.
  static const uint8_t USDC[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                                   0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                                   0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
  EthereumSignTx msg = EthereumSignTx{};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memcpy(msg.to.bytes, ZXSWAP_ADDRESS, 20);
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 4 + 7 * 32;
  uint8_t* d = msg.data_initial_chunk.bytes;
  memcpy(d, "\xd9\x62\x7a\xa4", 4);
  d[4 + 31] = 0x80;           // tokens offset
  d[4 + 32 + 31] = 100;       // sell amount
  d[4 + 2 * 32 + 31] = 5;     // minimum buy
  d[4 + 4 * 32 + 31] = 2;     // tokens.length
  memcpy(d + 4 + 5 * 32 + 12, DAI_MAINNET_ADDRESS, 20);
  memcpy(d + 4 + 6 * 32 + 12, USDC, 20);
  ASSERT_TRUE(zx_isZxSwap(&msg));

  for (size_t offset : {size_t{4 + 3 * 32},        // isSushi, top byte
                        size_t{4 + 3 * 32 + 27},   // isSushi, just above the low four
                        size_t{4 + 4 * 32},        // tokens.length, top byte
                        size_t{4 + 5 * 32},        // tokens[0], above the address
                        size_t{4 + 6 * 32 + 11}}) {  // tokens[1], above the address
    EthereumSignTx dirty = msg;
    dirty.data_initial_chunk.bytes[offset] = 1;
    EXPECT_FALSE(zx_isZxSwap(&dirty)) << offset;
  }
  EthereumSignTx sushi = msg;
  sushi.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 1;
  EXPECT_TRUE(zx_isZxSwap(&sushi));
  sushi.data_initial_chunk.bytes[4 + 3 * 32 + 31] = 2;  // not a bool
  EXPECT_FALSE(zx_isZxSwap(&sushi));
}

// A Wanchain request (tx_type 1 or 6) is hashed as a Wanchain transaction,
// not an Ethereum one, so no Ethereum contract decoder may narrate it,
// whatever its chain id.
TEST(Ethereum, ContractDecodersRefuseWanchainRequests) {
  EthereumSignTx transform;
  MakeTransformErc20(&transform, kTUSD, kUSDC);
  static const uint8_t USDC[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                                   0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                                   0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
  EthereumSignTx swap = EthereumSignTx{};
  swap.has_chain_id = true;
  swap.chain_id = 1;
  swap.has_to = true;
  swap.to.size = 20;
  memcpy(swap.to.bytes, ZXSWAP_ADDRESS, 20);
  swap.has_data_initial_chunk = true;
  swap.data_initial_chunk.size = 4 + 7 * 32;
  uint8_t* d = swap.data_initial_chunk.bytes;
  memcpy(d, "\xd9\x62\x7a\xa4", 4);  // sellToUniswap
  d[4 + 31] = 0x80;
  d[4 + 32 + 31] = 100;
  d[4 + 2 * 32 + 31] = 5;
  d[4 + 4 * 32 + 31] = 2;
  memcpy(d + 4 + 5 * 32 + 12, DAI_MAINNET_ADDRESS, 20);
  memcpy(d + 4 + 6 * 32 + 12, USDC, 20);

  for (EthereumSignTx msg : {transform, swap}) {
    ASSERT_TRUE(
        ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr));
    for (uint32_t type : {1u, 6u}) {
      msg.has_tx_type = true;
      msg.tx_type = type;
      EXPECT_FALSE(
          ethereum_contractHandled(msg.data_initial_chunk.size, &msg, nullptr))
          << type;
    }
  }
}

// A router deposit's vault and asset words are addresses: their upper 12
// bytes are signed, shown nowhere, and zero in a canonical encoding. The
// vault itself is whatever the host sent, so the screen does not vouch for it.
TEST(Ethereum, ThorDepositRefusesDirtyAddressWordsAndDoesNotVouchForTheVault) {
  EthereumSignTx msg;
  MakeThorDeposit(&msg, THOR_ROUTER, 1);
  ASSERT_EQ(nullptr, thor_depositRefusal(&msg));
  for (size_t offset : {size_t{4}, size_t{4 + 11}, size_t{4 + 32},
                        size_t{4 + 32 + 11}}) {
    EthereumSignTx dirty = msg;
    dirty.data_initial_chunk.bytes[offset] = 1;
    EXPECT_STREQ("Malformed deposit: address word is not canonical",
                 thor_depositRefusal(&dirty))
        << offset;
  }

  bool confirmed = false;
  const auto screens = ThorFullDepositScreens(THOR_ROUTER, 1, true, &confirmed);
  EXPECT_TRUE(confirmed);
  EXPECT_TRUE(HasScreen(
      screens, "Pays UNVERIFIED vault 2222222222222222222222222222222222222222"))
      << ::testing::PrintToString(screens);
  for (const auto& screen : screens)
    EXPECT_EQ(std::string::npos, screen.find("Asgard")) << screen;
}
