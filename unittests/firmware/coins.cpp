extern "C" {
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "trezor/crypto/bip32.h"
#include "pb_encode.h"
}

#include "gtest/gtest.h"

#include <sstream>
#include <string>
#include <cstring>

static const int MaxLength = 256;

template <int size>
static std::string arrayToStr(const uint32_t (&address_n)[size]) {
  std::string str;
  std::stringstream OS(str);
  OS << "{";
  for (int i = 0; i < size; ++i) {
    OS << address_n[i];
    if (i + 1 != size) OS << ", ";
  }
  OS << "}";
  return OS.str();
}

TEST(Coins, Bip32PathToString) {
  struct {
    uint32_t address_n[10];
    size_t address_n_count;
    std::string expected;
  } vector[] = {
      {{0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0, 0, 0},
       5,
       "m/44'/0'/0'/0/0"},
      {{0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0}, 3, "m/44'/0'/0'"},
      {{}, 0, "m/"},
      {{0}, 1, "m/0"},
      {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 10, "m/0/0/0/0/0/0/0/0/0/0"},
      {{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
       10,
       "m/2147483647'/2147483647'/2147483647'/2147483647'/2147483647'/"
       "2147483647'/2147483647'/2147483647'/2147483647'/2147483647'"},
  };

  for (const auto &vec : vector) {
    // Check that we get it right when provided with exactly enough characters.
    std::vector<char> exact_len(vec.expected.size() + 1);
    ASSERT_TRUE(bip32_path_to_string(&exact_len[0], exact_len.size(),
                                     &vec.address_n[0], vec.address_n_count))
        << vec.expected;
    ASSERT_EQ(&exact_len[0], vec.expected)
        << "address_n:       " << arrayToStr(vec.address_n) << "\n"
        << "address_n_count: " << vec.address_n_count << "\n";

    // Check that we report success iff we were able to write the whole string.
    for (int i = 0; i < MaxLength; ++i) {
      char str[MaxLength];
      memset(str, 0, sizeof(str));
      if (bip32_path_to_string(&str[0], i, &vec.address_n[0],
                               vec.address_n_count)) {
        ASSERT_EQ(&str[0], vec.expected)
            << "address_n:       " << arrayToStr(vec.address_n) << "\n"
            << "address_n_count: " << vec.address_n_count << "\n"
            << "i:               " << i << "\n";
      }
    }
  }
}

// Rebuild the original protobuf-shaped table exclusively in the test binary.
// Compare every encoded field, including presence flags, and independently
// compare the default-valued fields consumed directly by signing code.
static CoinType_contract_address_t referenceAddress(const char (&bytes)[21]) {
  CoinType_contract_address_t address = {};
  address.size = 20;
  memcpy(address.bytes, bytes, 20);
  return address;
}

TEST(Coins, CompactTablePreservesWireAndLookupIdentity) {
  static const CoinType reference[] = {
#define SECP256K1_STRING "secp256k1"
#define ED25519_BLAKE2B_NANO_STRING "ed25519-blake2b-nano"
#define X(...) {__VA_ARGS__},
#include "keepkey/firmware/coins.def"
#define X(INDEX, NAME, SYMBOL, DECIMALS, ADDRESS)       \
  {true,  #NAME,      true,  #SYMBOL,                   \
   false, NA,         true,  100000,                    \
   false, NA,         false, "",                        \
   true,  0x8000003C, true,  1,                         \
   true,  DECIMALS,   true,  referenceAddress(ADDRESS), \
   false, 0,          false, false,                     \
   false, false,      true,  SECP256K1_STRING,          \
   false, "",         false, "",                        \
   false, false,      false, 0,                         \
   false, 0,          false, "",                        \
   false, false},
#include "keepkey/firmware/tokens.def"
#undef SECP256K1_STRING
#undef ED25519_BLAKE2B_NANO_STRING
  };
  ASSERT_EQ(sizeof(reference) / sizeof(reference[0]), COINS_COUNT);
  const CoinInfo* held = coinByName("Bitcoin");
  ASSERT_EQ(&coins[0], held);
  for (int i = 0; i < COINS_COUNT; ++i) {
    const auto& expected = reference[i];
    SCOPED_TRACE(expected.coin_name);
    const CoinInfo* info = coinByName(expected.coin_name);
    ASSERT_EQ(&coins[i], info);
    if (expected.has_contract_address) {
      ASSERT_EQ(info, coinByChainAddress(1, expected.contract_address.bytes));
      ASSERT_EQ(nullptr,
                coinByChainAddress(257, expected.contract_address.bytes));
    }
    CoinType actual;
    memset(&actual, 0xA5, sizeof(actual));
    coinToProto(&actual, info);
    uint8_t a[CoinType_size], b[CoinType_size];
    pb_ostream_t first = pb_ostream_from_buffer(a, sizeof(a));
    pb_ostream_t second = pb_ostream_from_buffer(b, sizeof(b));
    ASSERT_TRUE(pb_encode(&first, CoinType_fields, &expected));
    ASSERT_TRUE(pb_encode(&second, CoinType_fields, &actual));
    ASSERT_EQ(first.bytes_written, second.bytes_written);
    EXPECT_EQ(0, memcmp(a, b, first.bytes_written));
    EXPECT_EQ(expected.address_type, actual.address_type);
    EXPECT_EQ(expected.address_type_p2sh, actual.address_type_p2sh);
    EXPECT_EQ(expected.maxfee_kb, actual.maxfee_kb);
    EXPECT_STREQ(expected.bech32_prefix, actual.bech32_prefix);
    EXPECT_STREQ("Bitcoin", held->coin_name);
  }
  EXPECT_EQ(nullptr, coinByShortcut("BTC-extra"));
  EXPECT_EQ(nullptr, coinByName("Bitcoin-extra"));
}

TEST(Coins, TableSanity) {
  for (int i = 0; i < COINS_COUNT; ++i) {
    const auto &coin = coins[i];

    if (!coin.has_contract_address) continue;

    // Pre-existing (not 7.x-release related): ZIL is a display-only leftover
    // whose ERC20 entry was dropped from the generated token table years ago.
    // Keep this allowlist exact so a newly introduced mismatch cannot hide in
    // it.
    static const char *const kLegacyNoTokenEntry[] = {"ZIL"};
    bool legacy = false;
    for (const char *t : kLegacyNoTokenEntry)
      if (strcmp(coin.coin_shortcut, t) == 0) {
        legacy = true;
        break;
      }
    if (legacy) continue;

    const TokenType *token;
    if (!tokenByTicker(1, coin.coin_shortcut, &token)) {
      EXPECT_TRUE(false) << "Can't uniquely find " << coin.coin_shortcut;
      continue;
    }

    EXPECT_TRUE(memcmp(coin.contract_address, token->address, 20) == 0)
        << "Contract address mismatch for " << coin.coin_shortcut;
  }
}

TEST(Coins, RetiredEthereumContractEntriesStayRemoved) {
  static const char *const kRetired[] = {"QTUM", "BNB", "GTO", "IOST",
                                         "CMT",  "MCO", "ODEM"};

  for (const char *shortcut : kRetired) {
    for (int i = 0; i < COINS_COUNT; ++i) {
      const auto &coin = coins[i];
      EXPECT_FALSE(coin.has_contract_address &&
                   strcmp(coin.coin_shortcut, shortcut) == 0)
          << shortcut << " returned as an Ethereum contract entry";
    }
  }
}

TEST(Coins, DigiByteTaprootIsEnabledForFirmware717) {
  const CoinInfo* coin = coinByName("DigiByte");
  ASSERT_NE(coin, nullptr);
  EXPECT_TRUE(coin->has_taproot);
  EXPECT_TRUE(coin->taproot);
  EXPECT_STREQ(coin->bech32_prefix, "dgb");
}

TEST(Coins, GroestlcoinIsRetiredForFirmware717) {
  for (const char *name : {"Groestlcoin", "GRS Testnet"})
    EXPECT_EQ(nullptr, coinByName(name)) << name;
  for (const char *ticker : {"GRS", "tGRS"})
    EXPECT_EQ(nullptr, coinByShortcut(ticker)) << ticker;
  EXPECT_EQ(nullptr, coinBySlip44(0x80000011));
  for (int i = 0; i < COINS_COUNT; ++i)
    EXPECT_STRNE("secp256k1-groestl", coins[i].curve_name)
        << coins[i].coin_name;
  EXPECT_EQ(nullptr, get_curve_by_name("secp256k1-groestl"));
}

TEST(Coins, BIP32AccountName) {
  struct {
    const char *coin_name;
    uint32_t address_n[10];
    size_t address_n_count;
    bool expected;
    std::string text;
  } vector[] = {{"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0, 0, 0},
                 5,
                 true,
                 "Bitcoin Account #0\nAddress #0"},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0, 0, 1},
                 5,
                 true,
                 "Bitcoin Account #0\nAddress #1"},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0, 1, 0},
                 5,
                 true,
                 "Bitcoin Account #0\nChange Address #0"},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 0, 1, 1},
                 5,
                 true,
                 "Bitcoin Account #0\nChange Address #1"},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 1, 2, 0},
                 5,
                 false,
                 ""},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 1, 2, 1},
                 5,
                 false,
                 ""},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 1, 1, 1, 1},
                 6,
                 false,
                 ""},
                {"Bitcoin",
                 {0x80000000 | 44, 0x80000000 | 0, 0x80000000 | 1, 1, 1},
                 5,
                 true,
                 "Bitcoin Account #1\nChange Address #1"},
                {"Ethereum",
                 {0x80000000 | 44, 0x80000000 | 60, 0x80000000 | 1, 0, 0},
                 5,
                 true,
                 "Ethereum Account #1"},
                {"SALT",
                 {0x80000000 | 44, 0x80000000 | 60, 0x80000000 | 1, 0, 0},
                 5,
                 true,
                 "Ethereum Account #1"},
                {"Ethereum",
                 {0x80000000 | 44, 0x80000000 | 60, 0x80000000 | 1, 1, 0},
                 5,
                 false,
                 ""},
                {"Ethereum",
                 {0x80000000 | 44, 0x80000000 | 60, 0x80000000 | 1, 0, 1},
                 5,
                 false,
                 ""},
                {"Cosmos",
                 {0x80000000 | 44, 0x80000000 | 118, 0x80000000 | 9, 0, 0},
                 5,
                 true,
                 "Cosmos Account #9"},
                {"THORChain",
                 {0x80000000 | 44, 0x80000000 | 931, 0x80000000 | 69, 0, 0},
                 5,
                 true,
                 "THORChain Account #69"},
                {"MAYAChain",
                 {0x80000000 | 44, 0x80000000 | 931, 0x80000000 | 69, 0, 0},
                 5,
                 true,
                 "MAYAChain Account #69"}};

  for (const auto &vec : vector) {
    char node_str[NODE_STRING_LENGTH];
    memset(node_str, 0, sizeof(node_str));
    ASSERT_EQ(bip32_node_to_string(node_str, sizeof(node_str),
                                   coinByName(vec.coin_name), vec.address_n,
                                   vec.address_n_count,
                                   /*whole_account=*/false,
                                   /*show_addridx=*/true),
              vec.expected)
        << "element: " << (&vec - &vector[0]) << "\n"
        << "coin: " << vec.coin_name << "\n"
        << "expected: " << vec.expected << "\n"
        << "text:     \"" << vec.text << "\n"
        << "node_str: \"" << node_str << "\n";
    if (vec.expected) {
      EXPECT_EQ(vec.text, node_str);
    }
  }
}

TEST(Coins, CoinByNameOrTicker) {
  const CoinInfo* ticker = coinByNameOrTicker("ZRX");
  const CoinInfo* name = coinByNameOrTicker("0x");
  ASSERT_NE(ticker, nullptr);
  ASSERT_NE(name, nullptr);
  ASSERT_EQ(name, ticker);
  EXPECT_EQ(ticker->coin_name, std::string("0x"));
}

TEST(Coins, CoinByChainAddress) {
  static const uint8_t zrx_address[] =
      "\xE4\x1d\x24\x89\x57\x1d\x32\x21\x89\x24\x6D\xaF\xA5\xeb\xDe\x1F"
      "\x46\x99\xF4\x98";
  const CoinInfo* zrx = coinByChainAddress(1, zrx_address);
  ASSERT_NE(zrx, nullptr);
  EXPECT_EQ(zrx->coin_name, std::string("0x"));
  EXPECT_EQ(zrx->coin_shortcut, std::string("ZRX"));

  // A uint8_t chain-id parameter made 257 alias chain 1.
  EXPECT_EQ(nullptr, coinByChainAddress(257, zrx_address));
}

TEST(Coins, TokenByChainAddress) {
  static const uint8_t zrx_address[] =
      "\xE4\x1d\x24\x89\x57\x1d\x32\x21\x89\x24\x6D\xaF\xA5\xeb\xDe\x1F"
      "\x46\x99\xF4\x98";
  const TokenType *zrx = tokenByChainAddress(1, zrx_address);
  ASSERT_NE(zrx, nullptr);
  EXPECT_EQ(zrx->ticker, std::string(" ZRX"));

  EXPECT_EQ(UnknownToken, tokenByChainAddress(257, zrx_address));

  const TokenType *by_ticker = nullptr;
  EXPECT_FALSE(tokenByTicker(257, "ZRX", &by_ticker));
  EXPECT_EQ(nullptr, by_ticker);
}

// 7.17 must not name fewer tokens than 7.16.0 did. A priority-only Uniswap
// list once dropped 103 of them (WETH, WBTC, LINK, UNI, ...), so a real Safe
// "spend ALL your WETH" warning showed only the contract address.
TEST(Coins, TokenTableNamesEveryToken7160Named) {
  static const struct {
    uint32_t chain_id;
    const char *address;
    const char *ticker;
    uint8_t decimals;
  } named[] = {
#define T(CHAIN_ID, ADDRESS, TICKER, DECIMALS) \
  {(CHAIN_ID), (ADDRESS), (TICKER), (DECIMALS)},
#include "tokens_v7160.inc"
#undef T
  };
  ASSERT_EQ(sizeof(named) / sizeof(named[0]), 153u);
  for (const auto &row : named) {
    const TokenType *token =
        tokenByChainAddress(row.chain_id, (const uint8_t *)row.address);
    ASSERT_NE(token, nullptr);
    ASSERT_NE(token, UnknownToken) << row.ticker;
    EXPECT_EQ(std::string(token->ticker), row.ticker);
    EXPECT_EQ(token->decimals, row.decimals) << row.ticker;
  }
}
