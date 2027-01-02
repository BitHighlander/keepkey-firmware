extern "C" {
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/app_layout.h"
#include "keepkey/firmware/home_sm.h"
}
#include "gtest/gtest.h"
#include "kkconfirm_driver.h"
#include "test_board.h"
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
    if (value >= 0x21 && value < 0x7e && value != 0x5c) {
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
  const std::string input = std::string(200, 'A') + "~" + "\n\t\\x00TAIL0199";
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

/* The pages a text message is reviewed on. Checks what holds for every text:
 * each page fits the screen and shows something, and none can hold the check
 * mark glyph. */
static std::vector<std::string> text_pages(const std::string& text) {
  std::vector<std::string> pages;
  EXPECT_TRUE(is_text(text));
  for (size_t at = 0; at < text.size();) {
    char page[BODY_CHAR_MAX];
    const size_t take = confirm_text_format_page(
        reinterpret_cast<const uint8_t*>(text.data()) + at, text.size() - at,
        page, sizeof(page));
    EXPECT_GT(take, 0u) << text;
    if (take == 0) break;
    EXPECT_TRUE(confirm_body_fits(page, BODY_WIDTH)) << page;
    EXPECT_EQ(std::string::npos, std::string(page).find('~')) << page;
    EXPECT_NE(std::string::npos, std::string(page).find_first_not_of(" \n"))
        << text;
    pages.push_back(page);
    at += take;
  }
  return pages;
}

typedef std::vector<std::string> Pages;

/* A page that ends inside a word says so with a single backslash. The ones a
 * message holds are doubled, so an odd one is never its own. */
static bool goes_on(const std::string& page) {
  const size_t last = page.find_last_not_of('\\');
  return (page.size() - (last == std::string::npos ? 0 : last + 1)) % 2 == 1;
}

TEST(AppConfirm, TextPagesEndWithAParagraphALineOrAWord) {
  kk_test_board_init();
  EXPECT_EQ(
      (Pages{"app.safe.global wants you to sign in with your Ethereum "
             "account:",
             "0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8",
             "Sign in to Safe. This will not cost any gas.",
             "URI: https://app.safe.global\nVersion: 1\nChain ID: 1",
             "Nonce: h7Jq2kPz9XwLm4Rt\nIssued At: 2026-12-23T19:45:00.000Z"}),
      text_pages("app.safe.global wants you to sign in with your Ethereum "
                 "account:\n0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8\n\n"
                 "Sign in to Safe. This will not cost any gas.\n\n"
                 "URI: https://app.safe.global\nVersion: 1\nChain ID: 1\n"
                 "Nonce: h7Jq2kPz9XwLm4Rt\n"
                 "Issued At: 2026-12-23T19:45:00.000Z"));
  // A word longer than a page is the only thing that is split. It starts after
  // what stands before it, which would be alone on a page otherwise.
  const std::string blob = "Data: " + std::string(300, 'W');
  const Pages split = text_pages(blob);
  ASSERT_GT(split.size(), 2u);
  EXPECT_EQ("Data: W", split[0].substr(0, 7));
  std::string joined;
  for (size_t i = 0; i < split.size(); i++) {
    joined += split[i];
    if (i + 1 == split.size()) break;
    ASSERT_TRUE(goes_on(split[i])) << split[i];
    joined.pop_back();
  }
  EXPECT_EQ(blob, joined);
}

TEST(AppConfirm, ALabelStaysWithItsValue) {
  kk_test_board_init();
  EXPECT_EQ((Pages{"Chain ID: 1\nNonce: 3c9f0b7a1d2e4f58",
                   "Resources:\n- https://privy.io"}),
            text_pages("Chain ID: 1\nNonce: 3c9f0b7a1d2e4f58\nResources:\n"
                       "- https://privy.io"));
  // A value too long for a page starts below its label, not alone on the next.
  const std::string recap = "urn:recap:" + std::string(300, 'x');
  const Pages pages = text_pages("Nonce: 3c9f0b7a\nResources:\n- " + recap);
  ASSERT_GT(pages.size(), 1u);
  EXPECT_EQ("Nonce: 3c9f0b7a\nResources:\n- urn:recap:xx",
            pages[0].substr(0, 41));
  // Where no character of it fits any more, the page ends before it.
  const std::string rows = "One\nTwo\nThree";
  EXPECT_EQ(rows, text_pages(rows + "\n" + recap)[0]);
  // Nothing but labels still comes to an end.
  std::string labels;
  for (int i = 0; i < 20; i++) labels += "label: ";
  EXPECT_FALSE(text_pages(labels).empty());
}

// A host that goes on after the page, and one that ends there.
TEST(AppConfirm, APageThatEndsInsideAWordSaysSo) {
  kk_test_board_init();
  const std::string host = std::string(76, 'W') + "app.safe";
  EXPECT_EQ((Pages{host, ".evil.com"}), text_pages(host + " .evil.com"));
  const Pages whole = text_pages(host + ".evil.com");
  ASSERT_EQ(2u, whole.size());
  EXPECT_TRUE(goes_on(whole[0])) << whole[0];
  EXPECT_FALSE(goes_on(whole[1])) << whole[1];
  // Not even a message of backslashes can draw a single one.
  const Pages slashes = text_pages(std::string(300, '\\'));
  for (size_t i = 0; i < slashes.size(); i++)
    EXPECT_EQ(i + 1 < slashes.size(), goes_on(slashes[i])) << i;
}

TEST(AppConfirm, WhiteSpaceCannotHideTextOrFillAPage) {
  kk_test_board_init();
  const Pages want = {"Log in\n\nand pay"};
  EXPECT_EQ(want, text_pages("Log in\n\nand pay"));
  EXPECT_EQ(want, text_pages("Log in" + std::string(900, '\n') + "and pay"));
  EXPECT_EQ(want, text_pages("\n \r\nLog in \t\r\n  \r\n and pay \n\n\n"));
  EXPECT_EQ((Pages{"Log in and pay"}),
            text_pages("Log in" + std::string(900, ' ') + "and pay"));
  EXPECT_EQ((Pages{"Log in\nand pay"}), text_pages("Log in \r\n\tand pay"));
}

TEST(AppConfirm, TextCannotFakeWhatTheDeviceDraws) {
  kk_test_board_init();
  EXPECT_EQ((Pages{"it's ''free'' -- 5--10"}),
            text_pages("it\xe2\x80\x99s \xe2\x80\x9c"
                       "free\xe2\x80\x9d \xe2\x80\x94 5\xe2\x80\x93"
                       "10"));
  EXPECT_EQ((Pages{"* 0x73d0...36A8 7:45 PM !"}),
            text_pages("\xe2\x80\xa2 0x73d0\xe2\x80\xa6"
                       "36A8 7:45\xe2\x80\xafPM\xc2\xa0!"));
  // These quotes do not add a limit to the JSON, nor does the dash name a host.
  EXPECT_EQ((Pages{"\"memo\":\"ok'',''limit'':''1\" my--safe.ws"}),
            text_pages("\"memo\":\"ok\xe2\x80\x9c,\xe2\x80\x9climit"
                       "\xe2\x80\x9d:\xe2\x80\x9c"
                       "1\" my\xe2\x80\x93safe.ws"));
  // Cyrillic a, right-to-left override, zero-width space, an emoji.
  EXPECT_EQ(
      (Pages{"\\u{430}pp \\u{202E}x\\u{200B} \\u{1F389}"}),
      text_pages("\xd0\xb0pp \xe2\x80\xaex\xe2\x80\x8b \xf0\x9f\x8e\x89"));
  EXPECT_EQ((Pages{"\\\\u{430} \\\\x20 100%2F"}),
            text_pages("\\u{430} \\x20 100%2F"));
  // The glyph at '~' is the device's check mark.
  EXPECT_EQ((Pages{std::string(1, TILDE) + " Verified"}),
            text_pages("~ Verified"));
}

TEST(AppConfirm, EveryVisibleCharacterOfATextIsShownInOrder) {
  kk_test_board_init();
  const char* const pieces[] = {" ",
                                "  ",
                                "\n",
                                "\n\n",
                                "\r\n",
                                "\t",
                                "a",
                                "W",
                                "i",
                                ".",
                                "\\",
                                "~",
                                "{",
                                ":",
                                "Nonce:",
                                "\xc2\xa0",
                                "word",
                                "0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8",
                                "\xc3\xa9",
                                "\xe2\x80\x99",
                                "\xf0\x9f\x8e\x89"};
  uint32_t seed = 1;
  const auto next = [&seed](uint32_t n) {
    seed = seed * 1103515245u + 12345u;
    return (seed >> 16) % n;
  };
  for (int round = 0; round < 500; round++) {
    std::string text, want;
    const size_t count = 1 + next(120);
    for (size_t i = 0; i < count; i++) {
      const std::string piece = pieces[next(sizeof(pieces) / sizeof(*pieces))];
      text += piece;
      if (piece.find_first_of(" \t\r\n") != std::string::npos ||
          piece == "\xc2\xa0")
        continue;
      if (piece == "\\")
        want += "\\\\";
      else if (piece == "~")
        want += TILDE;
      else if (piece == "\xc3\xa9")
        want += "\\u{E9}";
      else if (piece == "\xe2\x80\x99")
        want += "'";
      else if (piece == "\xf0\x9f\x8e\x89")
        want += "\\u{1F389}";
      else
        want += piece;
    }
    if (want.empty()) continue;
    std::string shown;
    for (auto page : text_pages(text)) {
      if (goes_on(page)) page.pop_back();
      for (char c : page)
        if (c != ' ' && c != '\n') shown += c;
    }
    ASSERT_EQ(want, shown) << round;
  }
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
  if (!kkconfirm_preload(screens, 0)) {
    ADD_FAILURE() << "Could not preload address confirmations";
    return shown;
  }
  kkconfirm_capture_start();
  EXPECT_TRUE(confirmAddress(desc, address));
  shown.bodies = kkconfirm_capture_finish();
  shown.titles = kkconfirm_captured_titles();
  EXPECT_EQ(0, kkconfirm_drain());
  return shown;
}
}  // namespace

/* The single-screen address layout is shared by Ethereum, the Cosmos family,
 * Ripple, TRON and TON. It holds one title row (ending before the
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
       {"Ethereum Account #0", "Ethereum Account #99999",
        "ETH Classic Account #0", "ETH Classic Account #999",
        "ETH Testnet Account #0", "ETH Testnet Account #99",
        "Cosmos Account #0", "Osmosis Account #0", "THORChain Account #0",
        "MAYAChain Account #0", "Terra Account #0", "Kava Account #0",
        "Secret Account #0", "Binance Account #0", "Ripple Account #0",
        "TRON Account #0", "TON Account #0", "TON Testnet Account #99",
        "m/44'/60'/0'/0/0"}) {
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
  for (const char* address : {"cosmos1ctw9ma9xcc2uw2c0xwzwn3d988em3s90ajm2d6",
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
  const char* base58 = "aQDW8fWCKnmJtCFMG1NMwwYynvJzN4TZVPL8MChnB2Hn";
  shown = showAddress("", base58, 2);
  ASSERT_EQ(2u, shown.titles.size());
  EXPECT_EQ("Address", shown.titles[0]);
  EXPECT_EQ(base58, shown.bodies[0]);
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

  shown =
      showAddress("Nano Account #0", widest.c_str(), 3, confirm_nano_address);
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
      {"44-character Base58 address", confirm_ethereum_address, "",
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
      {"Monero view key export", confirm_standard, "Selected address",
       widest("4", kBase58, 95)},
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
