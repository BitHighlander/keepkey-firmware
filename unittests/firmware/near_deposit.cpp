extern "C" {
#include "keepkey/firmware/near_deposit.h"
#include "trezor/crypto/sha2.h"
bool test_near_terms(const uint8_t*, size_t, const uint8_t[20],
                     NearDepositReview*);
void test_near_units(uint64_t, unsigned, char[24]);
bool test_near_review_active(uint32_t);
bool test_near_payment_unchanged(const NearDepositReview*,
                                 const EthereumSignTx*);
}

#include "gtest/gtest.h"

#include <cstring>
#include <string>

namespace {
// These deliberately synthetic terms are passed only to the private parser.
// The pinned Python wire tests supply real, historical provider signatures.
const std::string projection =
    R"({"amount":"300","amountIn":"300","amountInFormatted":"0.03",)"
    R"("amountInUsd":"40.00","amountOut":"10000","amountOutFormatted":"0.01",)"
    R"("amountOutUsd":"39.99","deadline":"2028-02-29T00:01:00.000Z",)"
    R"("depositAddress":"0x2222222222222222222222222222222222222222",)"
    R"("depositType":"ORIGIN_CHAIN",)"
    R"("destinationAsset":"nep141:eth-0xdac17f958d2ee523a2206206994597c13d831ec7.omft.near",)"
    R"("dry":false,"minAmountIn":"300","minAmountOut":"9900",)"
    R"("originAsset":"nep141:eth.omft.near",)"
    R"("recipient":"0x1111111111111111111111111111111111111111",)"
    R"("recipientType":"DESTINATION_CHAIN","refundFee":"1",)"
    R"("refundTo":"0x1111111111111111111111111111111111111111",)"
    R"("refundType":"ORIGIN_CHAIN","slippageTolerance":100,)"
    R"("swapType":"EXACT_INPUT","timeEstimate":10,)"
    R"("timeWhenInactive":"2028-02-29T00:00:45.000Z",)"
    R"("timestamp":"2028-02-29T00:00:00.000Z","withdrawFee":"2"})";

std::string replace(const std::string& field, const std::string& value) {
  std::string s = projection;
  const auto i = s.find(field);
  EXPECT_NE(std::string::npos, i);
  return s.replace(i, field.size(), value);
}

bool parse(const std::string& s, NearDepositReview* result) {
  uint8_t account[20];
  memset(account, 0x11, sizeof(account));
  return test_near_terms(reinterpret_cast<const uint8_t*>(s.data()), s.size(),
                         account, result);
}

TEST(NearDeposit, CompleteCanonicalProjectionOnly) {
  NearDepositReview result;
  ASSERT_TRUE(parse(projection, &result));
  EXPECT_FALSE(result.token_in);
  EXPECT_EQ(300u, result.amount_in);
  EXPECT_EQ(9900u, result.minimum);
  for (size_t n = 0; n < projection.size(); ++n)
    ASSERT_FALSE(parse(projection.substr(0, n), &result)) << n;
  for (size_t i = 0; i < projection.size(); ++i) {
    std::string s = projection;
    s[i] = '\0';
    ASSERT_FALSE(parse(s, &result)) << i;
  }
  EXPECT_FALSE(parse(projection + '\0', &result));
  EXPECT_FALSE(parse(projection + " ", &result));
  EXPECT_FALSE(parse(replace("{", "{\"amount\":\"300\","), &result));
  EXPECT_FALSE(parse(replace("}", ",\"memo\":\"x\"}"), &result));
}

TEST(NearDeposit, RejectOtherRoutesOwnersAndAssets) {
  NearDepositReview result;
  for (const auto& bad :
       {replace("EXACT_INPUT", "EXACT_OUTPUT"), replace("false", "true"),
        replace("ORIGIN_CHAIN", "INTENTS"),
        replace("refundType\":\"ORIGIN_CHAIN", "refundType\":\"INTENTS"),
        replace("DESTINATION_CHAIN", "INTENTS"),
        replace("nep141:eth.", "nep141:base."),
        replace("0xdac17f95", "0xdac17f96"),
        replace("recipient\":\"0x1", "recipient\":\"0x3"),
        replace("refundTo\":\"0x1", "refundTo\":\"0x3"),
        replace(std::string(40, '2'), std::string(40, '0')),
        replace(std::string(40, '2'), std::string(40, '1')),
        replace(std::string(40, '2'),
                "dac17f958d2ee523a2206206994597c13d831ec7")})
    EXPECT_FALSE(parse(bad, &result)) << bad;
}

TEST(NearDeposit, RejectOutOfBoundsAmountsSlippageAndTimes) {
  NearDepositReview result;
  for (const auto& bad : {replace("300", "0300"),
                          replace("300", "301"),
                          replace("amountIn\":\"300", "amountIn\":\"301"),
                          replace("minAmountIn\":\"300", "minAmountIn\":\"299"),
                          replace("0.03", "0.0.3"),
                          replace("0.03", "1e-8"),
                          replace("9900", "0"),
                          replace("9900", "9899"),
                          replace("9900", "10001"),
                          replace("9900", "18446744073709551616"),
                          replace("10000", "18446744073709551615"),
                          replace("Tolerance\":100", "Tolerance\":501"),
                          replace("Tolerance\":100", "Tolerance\":0"),
                          replace("refundFee\":\"1", "refundFee\":\"300"),
                          replace("timeEstimate\":10", "timeEstimate\":86401"),
                          replace("2028-02-29", "2027-02-29"),
                          replace("02-29", "02-30"),
                          replace("00:01:00", "24:01:00"),
                          replace("00:01:00", "00:01:60"),
                          replace("00:00:45", "00:02:00"),
                          replace("00:00:45", "00:00:00"),
                          replace(".000Z", "Z")})
    EXPECT_FALSE(parse(bad, &result)) << bad;
}

TEST(NearDeposit, DistinguishMissingFeesFromExplicitZero) {
  NearDepositReview result;
  ASSERT_TRUE(parse(projection, &result));
  EXPECT_TRUE(result.has_withdraw_fee && result.has_refund_fee);
  EXPECT_EQ(1u, result.refund_fee);
  EXPECT_EQ(2u, result.withdraw_fee);
  ASSERT_TRUE(parse(replace(",\"withdrawFee\":\"2\"", ""), &result));
  EXPECT_FALSE(result.has_withdraw_fee);
  ASSERT_TRUE(parse(replace(",\"refundFee\":\"1\"", ""), &result));
  EXPECT_FALSE(result.has_refund_fee);
  ASSERT_TRUE(parse(replace("refundFee\":\"1", "refundFee\":\"0"), &result));
  EXPECT_TRUE(result.has_refund_fee);
  EXPECT_EQ(0u, result.refund_fee);
}

TEST(NearDeposit, ExactUnitsWithoutRounding) {
  char buf[24];
  test_near_units(0, 18, buf);
  EXPECT_STREQ("0", buf);
  test_near_units(1, 18, buf);
  EXPECT_STREQ("0.000000000000000001", buf);
  test_near_units(UINT64_MAX, 18, buf);
  EXPECT_STREQ("18.446744073709551615", buf);
  test_near_units(UINT64_MAX, 6, buf);
  EXPECT_STREQ("18446744073709.551615", buf);
  test_near_units(1000100, 6, buf);
  EXPECT_STREQ("1.0001", buf);
  test_near_units(9007199254740991ULL, 0, buf);
  EXPECT_STREQ("9007199254740991", buf);
}

TEST(NearDeposit, ReviewLifetimeIsStrictlyBounded) {
  EXPECT_TRUE(test_near_review_active(0));
  EXPECT_TRUE(test_near_review_active(59999));
  EXPECT_FALSE(test_near_review_active(60000));
  EXPECT_FALSE(test_near_review_active(UINT32_MAX));
}

TEST(NearDeposit, AnyPostReviewPaymentChangeInvalidatesConsent) {
  EthereumSignTx tx{};
  NearDepositReview terms{};
  auto* p = reinterpret_cast<uint8_t*>(&tx);
  sha256_Raw(p, sizeof(tx), terms.payment_hash);
  ASSERT_TRUE(test_near_payment_unchanged(&terms, &tx));
  for (size_t i = 0; i < sizeof(tx); ++i) {
    p[i] ^= 1;
    ASSERT_FALSE(test_near_payment_unchanged(&terms, &tx)) << i;
    p[i] ^= 1;
  }
}
}  // namespace
