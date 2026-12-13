/* Uniswap V3 packed path (uniswap_v3_path.h): every token and every hop's
 * pool parameter, in full, with real Ethereum and Base token addresses. */
#include "gtest/gtest.h"

extern "C" {
#include "keepkey/firmware/uniswap_v3_path.h"
}

#include <cstring>
#include <string>
#include <vector>

namespace {

typedef std::vector<uint8_t> Bytes;

Bytes unhex(const std::string& h) {
  Bytes out;
  for (size_t i = 0; i + 1 < h.size(); i += 2)
    out.push_back((uint8_t)std::stoul(h.substr(i, 2), nullptr, 16));
  return out;
}

const char* WETH = "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
const char* USDC = "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const char* DAI = "6b175474e89094c44da98b954eedeac495271d0f";
const char* BASE_WETH = "4200000000000000000000000000000000000006";
const char* BASE_USDC = "833589fcd6edb6e08f4c7c32d4f71b54bda02913";

Bytes path(std::initializer_list<std::string> parts) {
  std::string h;
  for (const auto& p : parts) h += p;
  return unhex(h);
}

std::string format(const Bytes& p, uint64_t chain, size_t size = 600) {
  std::vector<char> out(size, 'x');
  if (!uniswap_v3_path_format(p.data(), p.size(), chain, out.data(), size)) {
    EXPECT_EQ(out[0], '\0');
    return "<refused>";
  }
  return std::string(out.data());
}

}  // namespace

TEST(UniswapV3Path, OneHopShowsBothTokensAndTheFee) {
  const Bytes p = path({WETH, "0001f4", USDC});
  EXPECT_EQ(format(p, 1),
            "WETH\n0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\n"
            "via 500\n"
            "USDC\n0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
}

TEST(UniswapV3Path, MultiHopShowsEveryTokenAndFeeInOrder) {
  const Bytes p = path({USDC, "000064", WETH, "000bb8", DAI});
  EXPECT_EQ(format(p, 1),
            "USDC\n0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\n"
            "via 100\n"
            "WETH\n0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\n"
            "via 3000\n"
            "DAI\n0x6B175474E89094C44Da98b954EedeAC495271d0F");
}

TEST(UniswapV3Path, TokensTheFirmwareDoesNotListAreNamedOnlyByAddress) {
  /* Base WETH / USDC are not in the firmware's token table for 8453. */
  const Bytes p = path({BASE_WETH, "000064", BASE_USDC});
  EXPECT_EQ(format(p, 8453),
            "unknown token\n0x4200000000000000000000000000000000000006\n"
            "via 100\n"
            "unknown token\n0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  /* The table is per chain: Ethereum's WETH address on Base is unknown. */
  EXPECT_EQ(format(path({WETH, "0001f4", USDC}), 8453),
            "unknown token\n0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\nvia 500\n"
            "unknown token\n0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
}

TEST(UniswapV3Path, SlipstreamTickSpacingIsASignedInt24) {
  EXPECT_NE(
      format(path({BASE_WETH, "ffffff", BASE_USDC}), 8453).find("\nvia -1\n"),
      std::string::npos);
  EXPECT_NE(format(path({BASE_WETH, "7fffff", BASE_USDC}), 8453)
                .find("\nvia 8388607\n"),
            std::string::npos);
  EXPECT_NE(format(path({BASE_WETH, "800000", BASE_USDC}), 8453)
                .find("\nvia -8388608\n"),
            std::string::npos);
}

TEST(UniswapV3Path, OnlyWholeHopsAreAPath) {
  const Bytes p = path({WETH, "0001f4", USDC, "000bb8", DAI});
  for (size_t n = 0; n <= p.size(); n++) {
    const bool whole = n >= 43 && (n - 20) % 23 == 0;
    EXPECT_EQ(uniswap_v3_path_valid(p.data(), n), whole) << n;
    if (!whole)
      EXPECT_EQ(format(Bytes(p.begin(), p.begin() + n), 1), "<refused>") << n;
  }
  EXPECT_FALSE(uniswap_v3_path_valid(nullptr, 43));
}

TEST(UniswapV3Path, EndsAreTheFirstAndLastToken) {
  const Bytes p = path({USDC, "000064", WETH, "000bb8", DAI});
  uint8_t t[20];
  ASSERT_TRUE(uniswap_v3_path_token(p.data(), p.size(), false, t));
  EXPECT_EQ(Bytes(t, t + 20), unhex(USDC));
  ASSERT_TRUE(uniswap_v3_path_token(p.data(), p.size(), true, t));
  EXPECT_EQ(Bytes(t, t + 20), unhex(DAI));
  EXPECT_FALSE(uniswap_v3_path_token(p.data(), p.size() - 1, true, t));
  EXPECT_FALSE(uniswap_v3_path_token(p.data(), 20, false, t));
}

TEST(UniswapV3Path, LongestCapturedPathFitsTheFieldBuffer) {
  /* Four hops (112 bytes) is the longest path a 128-byte capture holds;
   * five unknown tokens and four hops fit the 513-byte field buffer. */
  const Bytes p = path({BASE_WETH, "000064", BASE_USDC, "000064", BASE_WETH,
                        "000064", BASE_USDC, "000064", BASE_WETH});
  ASSERT_EQ(p.size(), 112u);
  const std::string s = format(p, 8453, 513);
  const std::string weth = "unknown token\n0x4200000000000000000000000000000000000006";
  const std::string usdc = "unknown token\n0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const auto pair = "\nvia 100\n" + usdc + "\nvia 100\n" + weth;
  ASSERT_EQ(weth + pair + pair, s);
  /* Too small a buffer refuses rather than cutting a line. */
  EXPECT_EQ(format(p, 8453, s.size()), "<refused>");
  EXPECT_EQ(format(p, 8453, s.size() + 1), s);
}
