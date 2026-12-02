extern "C" {
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/app_layout.h"
#include "keepkey/firmware/contact_book.h"
#include "keepkey/firmware/home_sm.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
}
#include "gtest/gtest.h"
#include "kkconfirm_driver.h"
#include "test_board.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>
extern "C" {
/* After the C++ headers: it defines isprint() as a macro. */
#include "keepkey/board/confirm_sm.h"
}

void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);

TEST(AppConfirm, AllByteValuesHaveAnUnambiguousVisibleRepresentation) {
  for (unsigned value = 0; value < 256; ++value) {
    const uint8_t byte = value;
    char actual[5];
    char expected[5];
    if (value >= 0x21 && value <= 0x7e && value != 0x5c) {
      expected[0] = value;
      expected[1] = 0;
    } else {
      snprintf(expected, sizeof(expected), "\\x%02X", value);
    }
    ASSERT_TRUE(confirm_bytes_escape(&byte, 1, actual, sizeof(actual)));
    EXPECT_STREQ(expected, actual) << value;
  }
}

TEST(AppConfirm, PagesPreserveEveryEscapedByteIncludingHiddenSuffix) {
  kk_test_board_init();
  const std::string input = std::string(200, 'A') + "\n\t\\x00TAIL0199";
  char escaped[1024];
  ASSERT_TRUE(
      confirm_bytes_escape(reinterpret_cast<const uint8_t*>(input.data()),
                           input.size(), escaped, sizeof(escaped)));
  std::string joined;
  size_t offset = 0;
  unsigned pages = 0;
  while (offset < input.size()) {
    char page[128];
    size_t take = confirm_bytes_format_page(
        reinterpret_cast<const uint8_t*>(input.data() + offset),
        input.size() - offset, page, sizeof(page));
    ASSERT_GT(take, 0u);
    offset += take;
    joined += page;
    pages++;
  }
  EXPECT_GT(pages, 1u);
  EXPECT_EQ(escaped, joined);
  EXPECT_NE(std::string::npos, joined.find("TAIL0199"));
}

static bool is_text(const std::string& s) {
  return confirm_is_text(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

TEST(AppConfirm, TextIsPrintableUtf8) {
  EXPECT_TRUE(is_text(""));
  EXPECT_TRUE(is_text("Hello, world!"));
  EXPECT_TRUE(is_text(
      "app.safe.global wants you to sign in with your Ethereum account:\n"
      "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8\r\n\tURI: x"));
  EXPECT_TRUE(is_text("caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x91"));
  EXPECT_TRUE(is_text("\xc2\xa0\xef\xbf\xbd\xf4\x8f\xbf\xbf"));
  // 0x-prefixed ASCII is text: the title, not the body, tells it apart.
  EXPECT_TRUE(is_text("0xa15d670d"));
}

TEST(AppConfirm, BytesThatAreNotTextAreBinary) {
  // The real Safe safeTxHash from leg G12: starts with a continuation byte.
  const std::string hash =
      "\xa1\x5d\x67\x0d\x17\x62\x17\x51\xbb\x88\xf4\x93\xf8\xb3\x05\xc5"
      "\xbd\xe4\xee\xaa\x7a\xa4\xf9\x87\x5d\xa4\xd9\xbd\x2f\xad\x39\xb0";
  EXPECT_FALSE(is_text(hash));
  EXPECT_FALSE(is_text(std::string("a\0b", 3)));  // NUL
  EXPECT_FALSE(is_text("a\x1b[2Jb"));             // escape sequence
  EXPECT_FALSE(is_text("a\x7f"));                 // DEL
  EXPECT_FALSE(is_text("\x80"));                  // lone continuation
  EXPECT_FALSE(is_text("\xc3"));                  // truncated
  EXPECT_FALSE(is_text("\xe2\x82"));              // truncated
  EXPECT_FALSE(is_text("\xc3\x28"));              // bad continuation
  EXPECT_FALSE(is_text("\xc0\xaf"));              // overlong '/'
  EXPECT_FALSE(is_text("\xe0\x80\xaf"));          // overlong
  EXPECT_FALSE(is_text("\xf0\x80\x80\xaf"));      // overlong
  EXPECT_FALSE(is_text("\xed\xa0\x80"));          // surrogate
  EXPECT_FALSE(is_text("\xf4\x90\x80\x80"));      // above U+10FFFF
  EXPECT_FALSE(is_text("\xf8\x88\x80\x80\x80"));  // 5-byte form
  EXPECT_FALSE(is_text("\xc2\x85"));              // C1 control (NEL)
}

namespace {
/* Board init for the layout canvas the fit checks measure against, and a
 * reset of confirm and layout state even if a fatal ASSERT_* returns early. */
struct AddressScreenGuard {
  AddressScreenGuard() { kk_test_board_init(); }
  ~AddressScreenGuard() {
    kkconfirm_capture_finish();
    kkconfirm_drain();
    layoutHomeForced();
  }
};

struct Shown {
  std::vector<std::string> titles, bodies;
};

Shown showAddress(const char* desc, const char* address, int screens,
                  bool (*confirmAddress)(const char*, const char*) =
                      confirm_ethereum_address) {
  Shown shown;
  EXPECT_TRUE(kkconfirm_preload(screens, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(confirmAddress(desc, address));
  shown.bodies = kkconfirm_capture_finish();
  shown.titles = kkconfirm_captured_titles();
  EXPECT_EQ(0, kkconfirm_drain());
  return shown;
}
}  // namespace

/* The single-screen address layout is shared by Ethereum, the Cosmos family,
 * Ripple, Solana, TRON and TON. It holds one title row (ending before the
 * confirm icon) and two address rows; anything more is dropped from the
 * display with no marker. */
TEST(AppConfirm, EthereumLayoutFitChecksMatchRealLabelsAndAddresses) {
  AddressScreenGuard guard;
  /* Every label these handlers produce fits at account #0, so no network's
   * everyday address screen changes. Width depends on the digits, not just
   * how many: every two-digit account fits for every network, and the
   * narrowest margins are ETH Testnet and TON Testnet (some three-digit
   * accounts page) and ETH Classic (some four-digit ones). */
  for (const char* label :
       {"Ethereum Account #0", "Ethereum Account #99999", "ETH Classic Account #0",
        "ETH Classic Account #999", "ETH Testnet Account #0",
        "ETH Testnet Account #99", "Cosmos Account #0", "Osmosis Account #0",
        "THORChain Account #0", "MAYAChain Account #0", "Terra Account #0",
        "Kava Account #0", "Secret Account #0", "Binance Account #0",
        "Ripple Account #0", "TRON Account #0", "TON Account #0",
        "TON Testnet Account #99", "Solana", "m/44'/60'/0'/0/0"}) {
    EXPECT_TRUE(layout_address_title_fits(label)) << label;
  }
  for (const char* network :
       {"Ethereum", "ETH Classic", "ETH Testnet", "Cosmos", "Osmosis",
        "THORChain", "MAYAChain", "Terra", "Kava", "Secret", "Binance",
        "Ripple", "TRON", "TON", "TON Testnet"}) {
    for (int account = 0; account < 100; account++) {
      const std::string label =
          std::string(network) + " Account #" + std::to_string(account);
      EXPECT_TRUE(layout_address_title_fits(label.c_str())) << label;
    }
  }
  for (const char* label :
       {"Ethereum Account #2147483647", "Cosmos Account #2147483647",
        "ETH Classic Account #9999", "ETH Testnet Account #999",
        "TON Testnet Account #999", "m/44'/60'/2147483647'/0/0"}) {
    EXPECT_FALSE(layout_address_title_fits(label)) << label;
  }
  for (const char* address :
       {"0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8",
        "rh5ZnEVySAy7oGd3nebT3wrohGHsBxMBM4",
        "cosmos1934nqs0ke73lm5ej8hs9uuawkl3ztesg9jp5c5"}) {
    EXPECT_TRUE(layout_ethereum_address_body_fits(address)) << address;
  }
  /* Rare, but real shapes: these need a third address row. */
  for (const char* address :
       {"cosmos1ctw9ma9xcc2uw2c0xwzwn3d988em3s90ajm2d6",
        "secret1wkvx57p7h8tmvhyn9wqak4cv8mme2weudywaxq",
        "aQDW8fWCKnmJtCFMG1NMwwYynvJzN4TZVPL8MChnB2Hn"}) {
    EXPECT_FALSE(layout_ethereum_address_body_fits(address)) << address;
  }
}

TEST(AppConfirm, EthereumAddressScreenNeverClipsLabelOrAddress) {
  AddressScreenGuard guard;
  const char* eth = "0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8";

  /* Everything fits: the usual single screen. */
  Shown shown = showAddress("Ethereum Account #0", eth, 1);
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("Ethereum Account #0", shown.titles[0]);

  /* An address needing a third row pages, label first. */
  const char* cosmos = "cosmos1ctw9ma9xcc2uw2c0xwzwn3d988em3s90ajm2d6";
  shown = showAddress("Cosmos Account #0", cosmos, 3);
  ASSERT_EQ(3u, shown.titles.size());
  EXPECT_EQ("Account", shown.titles[0]);
  EXPECT_EQ("Cosmos Account #0", shown.bodies[0]);
  EXPECT_EQ("Address", shown.titles[1]);
  EXPECT_EQ(cosmos, shown.bodies[1]);
  EXPECT_EQ("Address QR", shown.titles[2]);

  /* A label too wide for the row pages too, even though this address would
   * fit both the single screen and confirm_address()'s compact layout: that
   * layout measures only against the display edge, so its title row could
   * still run under the confirm icon. */
  const char* wide = "ETH Classic Account #2147483647";
  ASSERT_TRUE(layout_ethereum_address_body_fits(eth));
  ASSERT_TRUE(layout_address_fits_one_line(eth));
  shown = showAddress(wide, eth, 3);
  ASSERT_EQ(3u, shown.titles.size());
  EXPECT_EQ("Account", shown.titles[0]);
  EXPECT_EQ(wide, shown.bodies[0]);
  EXPECT_EQ("Address", shown.titles[1]);
  EXPECT_EQ(eth, shown.bodies[1]);

  /* A raw path that does not fit is titled as the derivation it is. */
  const char* path = "m/44'/60'/2147483647'/0/0";
  shown = showAddress(path, eth, 3);
  ASSERT_EQ(3u, shown.titles.size());
  EXPECT_EQ("Derivation", shown.titles[0]);
  EXPECT_EQ(path, shown.bodies[0]);

  /* No label and an address that does not fit: no empty label screen. */
  const char* solana = "aQDW8fWCKnmJtCFMG1NMwwYynvJzN4TZVPL8MChnB2Hn";
  shown = showAddress("", solana, 2);
  ASSERT_EQ(2u, shown.titles.size());
  EXPECT_EQ("Address", shown.titles[0]);
  EXPECT_EQ(solana, shown.bodies[0]);
  EXPECT_EQ("Address QR", shown.titles[1]);

  /* Rejecting the first page approves nothing. */
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(confirm_ethereum_address("Cosmos Account #0", cosmos));
  EXPECT_EQ(0, kkconfirm_drain());
}

/* Staking transactions confirm each address on the Cosmos or Osmosis
 * layout: a role title beside the QR, the address in rows below it. */
const char* const kCosmosValidator =
    "cosmosvaloper1sjllsnramtg3ewxqwwrwjxfgc4n4ef9u2lcnj0";
const char* const kOsmosisValidator =
    "osmovaloper1sjllsnramtg3ewxqwwrwjxfgc4n4ef9ua8h4lf";

TEST(AppConfirm, StakingAddressScreensFitTheirTitlesAndAddresses) {
  AddressScreenGuard guard;
  /* Every title the Cosmos and Osmosis staking handlers pass. */
  for (const char* title :
       {"Delegator address", "Validator address", "Validator source address",
        "Validator dest. address", "Delegator Address", "Validator Address",
        "Validator Source Address", "Validator Dest. Address"}) {
    EXPECT_TRUE(layout_address_title_fits(title)) << title;
  }
  /* The old delegator titles ran into the confirm icon; the old validator
   * ones cleared it by a few pixels. */
  for (const char* title :
       {"Confirm delegator address", "Confirm Delegator Address"}) {
    EXPECT_FALSE(layout_address_title_fits(title)) << title;
  }
  for (const char* title :
       {"Confirm validator address", "Confirm Validator Address"}) {
    EXPECT_TRUE(layout_address_title_fits(title)) << title;
  }

  /* Any 52-character cosmosvaloper1 address fits the three Cosmos rows,
   * down to the widest bech32 string. */
  for (const std::string& address :
       {std::string("cosmos15cenya0tr7nm3tz2wn3h3zwkht2rxrq7q7h3dj"),
        std::string(kCosmosValidator), std::string(51, 'm') + "1"}) {
    EXPECT_TRUE(layout_cosmos_address_body_fits(address.c_str())) << address;
  }
  /* Osmosis account and validator addresses fit its two 160 px rows. */
  for (const char* address :
       {"osmo15cenya0tr7nm3tz2wn3h3zwkht2rxrq7g9ypmq", kOsmosisValidator}) {
    EXPECT_TRUE(layout_osmosis_address_body_fits(address)) << address;
  }
}

TEST(AppConfirm, StakingAddressScreenNeverClipsTitleOrAddress) {
  AddressScreenGuard guard;
  Shown shown = showAddress("Validator address", kCosmosValidator, 1,
                            confirm_cosmos_address);
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("Validator address", shown.titles[0]);

  shown = showAddress("Validator Address", kOsmosisValidator, 1,
                      confirm_osmosis_address);
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("Validator Address", shown.titles[0]);

  /* A title that would reach the confirm icon titles a full-width address
   * screen instead. The QR screen draws its title beside the icon, so it
   * does not repeat it. */
  const char* wide = "Confirm delegator address";
  const char* delegator = "cosmos15cenya0tr7nm3tz2wn3h3zwkht2rxrq7q7h3dj";
  shown = showAddress(wide, delegator, 2, confirm_cosmos_address);
  ASSERT_EQ(2u, shown.titles.size());
  EXPECT_EQ(wide, shown.titles[0]);
  EXPECT_EQ(delegator, shown.bodies[0]);
  EXPECT_EQ("Address QR", shown.titles[1]);

  /* So does an address too long for the rows: two 160 px rows cannot hold
   * the widest 52-character string. */
  const std::string long_osmo = std::string(51, 'm') + "1";
  ASSERT_FALSE(layout_osmosis_address_body_fits(long_osmo.c_str()));
  shown = showAddress("Validator Address", long_osmo.c_str(), 2,
                      confirm_osmosis_address);
  ASSERT_EQ(2u, shown.titles.size());
  EXPECT_EQ("Validator Address", shown.titles[0]);
  EXPECT_EQ(long_osmo, shown.bodies[0]);
  EXPECT_EQ("Validator Address", shown.titles[1]);

  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(confirm_cosmos_address(wide, delegator));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(AppConfirm, NanoAddressScreenNeverClipsLabelOrAddress) {
  AddressScreenGuard guard;
  const char* xrb =
      "xrb_3h7jxm7r1i6kfxf98hft3okdr8w4gdfozk3kxxa35yixp6r87bs3tw89qkba";
  /* Real addresses fit three rows. The widest possible one (all 'w', the
   * widest glyph in the alphabet) needs a fourth, below the display. */
  const std::string widest = "nano_" + std::string(60, 'w');
  EXPECT_TRUE(layout_nano_address_body_fits(xrb));
  EXPECT_FALSE(layout_nano_address_body_fits(widest.c_str()));

  Shown shown = showAddress("Nano Account #0", xrb, 1, confirm_nano_address);
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("Nano Account #0", shown.titles[0]);

  /* Wrapped at 140 px, this label used to run onto the address rows. */
  const char* label = "Nano Account #2147483647";
  shown = showAddress(label, xrb, 3, confirm_nano_address);
  ASSERT_EQ(3u, shown.titles.size());
  EXPECT_EQ("Account", shown.titles[0]);
  EXPECT_EQ(label, shown.bodies[0]);
  EXPECT_EQ("Address", shown.titles[1]);
  EXPECT_EQ(xrb, shown.bodies[1]);
  EXPECT_EQ("Address QR", shown.titles[2]);

  shown = showAddress("Nano Account #0", widest.c_str(), 3,
                      confirm_nano_address);
  ASSERT_EQ(3u, shown.titles.size());
  EXPECT_EQ("Account", shown.titles[0]);
  EXPECT_EQ(widest, shown.bodies[1]);
}

/* GetPublicKey's xpub screen: an account label on one title row, the key on
 * three rows below it. m/44'/0'/0' of the twelve-word test seed fits;
 * m/44'/0'/8' needs a fourth row, below the display. */
const char* const kXpubAccount0 =
    "xpub6D1weXBcFAo8CqBbpP4TbH5sxQH8ZkqC5pDEvJ95rNNBZC9zrKmZP2fXMuve7ZRBe18pW"
    "QQsGg68jkq24mZchHwYENd8cCiSb71u3KD4AFH";
const char* const kXpubAccount8 =
    "xpub6D1weXBcFAo8aKnpwZtz36ssJTpCWgtTR3JnfpLYrkAYDiRxho62HnZYNDMzAyyqWoL"
    "Dj5pryRLzxWYqoekoMq3CSXucJ5SNwCumMQhMFoy";

TEST(AppConfirm, XpubScreenNeverClipsLabelOrKey) {
  AddressScreenGuard guard;
  EXPECT_TRUE(layout_xpub_fits("Bitcoin Account #0", kXpubAccount0));
  EXPECT_TRUE(layout_xpub_fits("", kXpubAccount0));
  EXPECT_FALSE(layout_xpub_fits("Bitcoin Account #8", kXpubAccount8));
  EXPECT_FALSE(layout_xpub_fits("", kXpubAccount8));
  /* A label must end before the confirm icon, on one row. */
  const char* path = "m/44'/0'/2147483647'/2147483647'/2147483647'";
  EXPECT_FALSE(layout_xpub_fits(path, kXpubAccount0));
  EXPECT_FALSE(
      layout_xpub_fits("Bitcoin Account #0\nAddress #0", kXpubAccount0));

  Shown shown =
      showAddress("Bitcoin Account #0", kXpubAccount0, 1, confirm_xpub);
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("Bitcoin Account #0", shown.titles[0]);
  EXPECT_EQ(kXpubAccount0, shown.bodies[0]);

  /* The label, then the key on as many pages as it needs. */
  for (const char* label : {"Bitcoin Account #8", path, ""}) {
    SCOPED_TRACE(label);
    const size_t label_screens = label[0] ? 1 : 0;
    shown = showAddress(label, kXpubAccount8, label_screens + 2, confirm_xpub);
    ASSERT_EQ(label_screens + 2, shown.titles.size());
    if (label_screens) {
      EXPECT_EQ(label == path ? "Derivation" : "Account", shown.titles[0]);
      EXPECT_EQ(label, shown.bodies[0]);
    }
    EXPECT_EQ("Extended Public Key 1/2", shown.titles[label_screens]);
    EXPECT_EQ("Extended Public Key 2/2", shown.titles[label_screens + 1]);
    EXPECT_EQ(kXpubAccount8,
              shown.bodies[label_screens] + shown.bodies[label_screens + 1]);
  }

  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_FALSE(confirm_xpub("Bitcoin Account #8", kXpubAccount8));
  EXPECT_EQ(0, kkconfirm_drain());
}

/* Every address and public-key screen a host can ask for, fed the longest
 * value of each shape spelled in its widest glyphs, plus real ones. Whatever
 * screens it takes, every string reaches the display whole, and the text
 * drawn on them spells the complete address. */
namespace {
struct Drawn {
  size_t screen;
  std::string text;
};
bool drawn_capture;
bool drawn_all_complete;
std::vector<Drawn> drawn;
}  // namespace

extern "C" void emulator_drawn_string(const char* str, size_t placed) {
  if (!drawn_capture) return;
  if (str[placed] != '\0') drawn_all_complete = false;
  const std::string text(str, placed);
  const size_t screen = kkconfirm_captured_titles().size();
  for (auto d = drawn.rbegin(); d != drawn.rend() && d->screen == screen; ++d) {
    if (d->text == text) return; /* the same screen, redrawn */
  }
  drawn.push_back({screen, text});
}

namespace {
std::string widest(const std::string& prefix, const char* alphabet,
                   size_t length) {
  char wide = alphabet[0];
  for (const char* c = alphabet; *c; c++) {
    if (font_get_char(get_body_font(), *c)->width >
        font_get_char(get_body_font(), wide)->width) {
      wide = *c;
    }
  }
  return prefix + std::string(length - prefix.size(), wide);
}

const char* const kBase58 =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const char* const kRipple58 =
    "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
const char* const kBech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const char* const kHex = "0123456789abcdefABCDEF";
const char* const kBase64Url =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const char* const kNano = "13456789abcdefghijkmnopqrstuwxyz";

typedef bool (*AddressConfirm)(const char*, const char*);

bool confirm_standard(const char* desc, const char* key) {
  return confirm(ButtonRequestType_ButtonRequest_Address, desc, "%s", key);
}
bool confirm_hive_key(const char* desc, const char* key) {
  return confirm_bytes(ButtonRequestType_ButtonRequest_Address, desc,
                       (const uint8_t*)key, strlen(key)) &&
         confirm_qr(desc, key);
}

struct AddressCase {
  const char* path;
  AddressConfirm show;
  std::string desc, address;
};
}  // namespace

TEST(AppConfirm, EveryAddressScreenDrawsTheWholeAddress) {
  AddressScreenGuard guard;
  const std::vector<AddressCase> cases = {
      /* Bitcoin family, Monero, and signer addresses: confirm_address(). */
      {"GetAddress p2pkh", confirm_address, "Bitcoin Account #0\nAddress #0",
       widest("1", kBase58, 34)},
      {"GetAddress multisig", confirm_address, "Multisig (15 of 15)",
       widest("3", kBase58, 35)},
      {"GetAddress p2tr", confirm_address,
       "\x01 Bitcoin Account #2147483647\nChange Address #2147483647",
       widest("bc1p", kBech32, 62)},
      {"GetAddress p2wsh", confirm_address, "",
       "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"},
      {"GetAddress cashaddr p2sh32", confirm_address,
       "Bitcoin Cash Account #2147483647\nAddress #2147483647",
       widest("p", kBech32, 61)},
      {"GetAddress Zcash transparent", confirm_address,
       "Zcash Account #0\nAddress #0", widest("t1", kBase58, 35)},
      {"MoneroGetAddress integrated", confirm_address,
       "Monero Account #2147483647\nSubaddress 2147483647/2147483647",
       widest("4", kBase58, 106)},
      {"Ethereum SignMessage signer", confirm_address, "Confirm Signer",
       widest("0x", kHex, 42)},
      /* Account chains: confirm_ethereum_address(). */
      {"EthereumGetAddress", confirm_ethereum_address, "Ethereum Account #0",
       widest("0x", kHex, 42)},
      {"EthereumGetAddress raw path", confirm_ethereum_address,
       "m/44'/60'/2147483647'/0/0", widest("0x", kHex, 42)},
      {"TonGetAddress", confirm_ethereum_address, "TON Account #0",
       widest("", kBase64Url, 48)},
      {"TronGetAddress", confirm_ethereum_address, "TRON Account #0",
       widest("T", kBase58, 34)},
      {"SolanaGetAddress", confirm_ethereum_address, "Solana",
       widest("", kBase58, 44)},
      {"RippleGetAddress", confirm_ethereum_address, "Ripple Account #0",
       widest("r", kRipple58, 35)},
      {"CosmosGetAddress", confirm_ethereum_address, "Cosmos Account #0",
       widest("cosmos1", kBech32, 45)},
      {"OsmosisGetAddress", confirm_ethereum_address, "Osmosis Account #0",
       widest("osmo1", kBech32, 43)},
      {"ThorchainGetAddress", confirm_ethereum_address, "THORChain Account #0",
       widest("thor1", kBech32, 43)},
      {"MayachainGetAddress", confirm_ethereum_address, "MAYAChain Account #0",
       widest("maya1", kBech32, 43)},
      {"TendermintGetAddress", confirm_ethereum_address,
       "Secret Account #2147483647", widest("secret1", kBech32, 45)},
      {"TendermintGetAddress Binance", confirm_ethereum_address,
       "Binance Account #0", widest("bnb1", kBech32, 42)},
      /* Staking roles: the Cosmos and Osmosis layouts. */
      {"CosmosMsgRedelegate", confirm_cosmos_address,
       "Validator source address", widest("cosmosvaloper1", kBech32, 52)},
      {"OsmosisMsgRedelegate", confirm_osmosis_address,
       "Validator Source Address", widest("osmovaloper1", kBech32, 50)},
      {"NanoGetAddress", confirm_nano_address, "Nano Account #2147483647",
       widest("nano_", kNano, 65)},
      /* Keys. */
      {"GetPublicKey", confirm_xpub, "Bitcoin Account #0",
       widest("xpub", kBase58, 111)},
      /* m/44'/0'/8' of the twelve-word test seed: a real key one row too
       * long for the xpub screen. */
      {"GetPublicKey real", confirm_xpub, "Bitcoin Account #8",
       "xpub6D1weXBcFAo8aKnpwZtz36ssJTpCWgtTR3JnfpLYrkAYDiRxho62HnZYNDMzAyyqWoL"
       "Dj5pryRLzxWYqoekoMq3CSXucJ5SNwCumMQhMFoy"},
      {"EosGetPublicKey", confirm_standard, "EOS Account #2147483647",
       widest("EOS", kBase58, 53)},
      {"HiveGetPublicKey", confirm_hive_key, "Hive Posting Key",
       widest("STM", kBase58, 53)},
#if ZCASH_PRIVACY
      {"ZcashDisplayAddress", confirm_zcash_address,
       "Zcash #2147483647 Orchard", widest("u1", kBech32, 106)},
#endif
  };

  for (const AddressCase& c : cases) {
    SCOPED_TRACE(c.path);
    ASSERT_TRUE(kkconfirm_preload(12, 0));
    drawn.clear();
    drawn_all_complete = true;
    drawn_capture = true;
    kkconfirm_capture_start();
    const bool shown = c.show(c.desc.c_str(), c.address.c_str());
    drawn_capture = false;
    kkconfirm_capture_finish();
    kkconfirm_drain();
    ASSERT_TRUE(shown);

    EXPECT_TRUE(drawn_all_complete);
    std::string address_text;
    for (const Drawn& d : drawn) {
      if (!d.text.empty() && c.address.find(d.text) != std::string::npos) {
        address_text += d.text;
      }
    }
    EXPECT_EQ(c.address, address_text);
  }
}

#if !BITCOIN_ONLY
/* Alpha only: the contact book, and sends that name their recipient in a
 * sentence. The address, or the chain a contact belongs to, sits beside other
 * words, so no drawn string is a piece of it. Instead the text of the
 * screens, titles aside, must hold every value whole. */
namespace {
/* Certifies a one-contact book with a throwaway key and loads its proof, as a
 * host does ahead of a send. */
bool load_contact(const std::string& network, const std::string& address,
                  const std::string& label) {
  std::string entry;
  entry += static_cast<char>(network.size());
  entry += network;
  entry += static_cast<char>(CONTACT_BOOK_DEST_ADDRESS_TEXT);
  entry += static_cast<char>(address.size());
  entry += address;
  entry += static_cast<char>(label.size());
  entry += label;

  ContactBookManifest manifest = {};
  manifest.revision = 1;
  manifest.count = 1;
  const std::string leaf = "KKABLEAF" + entry;
  sha256_Raw(reinterpret_cast<const uint8_t*>(leaf.data()), leaf.size(),
             manifest.root);

  uint8_t signed_bytes[46], digest[32], key[32], pubkey[33], sig[64];
  memset(key, 0x42, sizeof(key));
  contact_book_manifest_bytes(&manifest, signed_bytes);
  sha256_Raw(signed_bytes, sizeof(signed_bytes), digest);
  ecdsa_get_public_key33(&secp256k1, key, pubkey);
  if (ecdsa_sign_digest(&secp256k1, key, digest, sig, NULL, NULL) != 0) {
    return false;
  }

  std::string proof("KKABPRF1");
  proof.append(reinterpret_cast<const char*>(signed_bytes) + 8, 38);
  proof.append(reinterpret_cast<const char*>(pubkey), sizeof(pubkey));
  proof.append(reinterpret_cast<const char*>(sig), sizeof(sig));
  proof += entry;
  proof.append(2, '\0'); /* index 0, depth 0 */
  return contact_book_process_proof(
      reinterpret_cast<const uint8_t*>(proof.data()), proof.size(), pubkey);
}

struct ValueCase {
  const char* path;
  bool (*show)(const char*, const char*);
  std::string first, second;
};

/* ClearsignAttestorSign certifying a book: fsm_msg_clearsign_attestor.h. */
bool confirm_contact_entry(const char* label, const char* network) {
  return confirm(ButtonRequestType_ButtonRequest_SignTx, "Certify Contact",
                 "%s\n%s", label, network);
}
bool confirm_contact_destination(const char*, const char* address) {
  return confirm(ButtonRequestType_ButtonRequest_SignTx, "Destination", "%s",
                 address);
}
/* The name page ahead of a send to a certified contact: contact_book.c. */
bool confirm_contact_on_send(const char* label, const char* network) {
  const char* address = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
  return load_contact(network, address, label) &&
         contact_book_confirm_address(network, address);
}
/* fsm_msg_osmosis.h, thorchain.c and ethereum.c. */
bool confirm_osmosis_recipient(const char*, const char* address) {
  return confirm_bytes(ButtonRequestType_ButtonRequest_ConfirmOutput,
                       "Send To", (const uint8_t*)address, strlen(address));
}
bool confirm_swap_destination(const char*, const char* address) {
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "Confirm to %s", address);
}
bool confirm_swap_aggregator(const char*, const char* address) {
  return confirm(ButtonRequestType_ButtonRequest_ConfirmOutput,
                 "Thorchain swap", "DEX aggregator %s", address);
}
bool confirm_typed_data_signer(const char*, const char* address) {
  return confirm(ButtonRequestType_ButtonRequest_SignTx, "Sign Typed Data",
                 "Sign with address %s?", address);
}
}  // namespace

TEST(AppConfirm, EveryAlphaOnlyAddressScreenDrawsTheWholeValue) {
  AddressScreenGuard guard;
  /* Labels are printable ASCII without '%'; networks are CAIP-2 text. */
  std::string printable;
  for (char c = 0x21; c < 0x7f; c++) {
    if (c != '%') printable += c;
  }
  const char* const kNetwork =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";
  const std::string label =
      widest("", printable.c_str(), CONTACT_BOOK_LABEL_MAX);
  const std::string network =
      widest("keepkey:", kNetwork, CONTACT_BOOK_NETWORK_MAX);

  const std::vector<ValueCase> cases = {
      {"contact book entry", confirm_contact_entry, label, network},
      {"contact book destination, longest text", confirm_contact_destination,
       "", widest("", printable.c_str(), CONTACT_BOOK_DESTINATION_MAX)},
      {"contact book destination, Monero", confirm_contact_destination, "",
       widest("4", kBase58, 95)},
      {"certified contact on a send", confirm_contact_on_send, label, network},
      {"certified contact on a Solana send", confirm_contact_on_send, "Alice",
       "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"},
      {"OsmosisMsgSend recipient", confirm_osmosis_recipient, "",
       widest("osmo1", kBech32, 63)},
      {"THORChain swap destination", confirm_swap_destination, "",
       widest("bc1p", kBech32, 62)},
      {"THORChain swap aggregator", confirm_swap_aggregator, "",
       widest("0x", kHex, 42)},
      {"EIP-712 signer", confirm_typed_data_signer, "",
       widest("0x", kHex, 42)},
  };

  for (const ValueCase& c : cases) {
    SCOPED_TRACE(c.path);
    ASSERT_TRUE(kkconfirm_preload(12, 0));
    drawn.clear();
    drawn_all_complete = true;
    drawn_capture = true;
    kkconfirm_capture_start();
    const bool shown = c.show(c.first.c_str(), c.second.c_str());
    drawn_capture = false;
    kkconfirm_capture_finish();
    const std::vector<std::string> titles = kkconfirm_captured_titles();
    kkconfirm_drain();
    contact_book_clear();
    ASSERT_TRUE(shown);

    EXPECT_TRUE(drawn_all_complete);
    /* Titles are drawn in capitals. */
    std::vector<std::string> drawn_titles;
    for (std::string title : titles) {
      std::transform(title.begin(), title.end(), title.begin(), ::toupper);
      drawn_titles.push_back(title);
    }
    std::string text;
    for (const Drawn& d : drawn) {
      if (std::find(drawn_titles.begin(), drawn_titles.end(), d.text) ==
          drawn_titles.end()) {
        text += d.text;
      }
    }
    EXPECT_NE(std::string::npos, text.find(c.first)) << text;
    EXPECT_NE(std::string::npos, text.find(c.second)) << text;
  }
}
#endif
