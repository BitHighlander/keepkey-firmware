extern "C" {
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/mayachain.h"
#include "keepkey/firmware/thorchain.h"
#include "keepkey/firmware/tendermint.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
}

#include "gtest/gtest.h"
#include <cstring>
#include <string>
#include <vector>

// confirm() auto-accept driver, defined in thorchain.cpp (same binary).
// kkconfirm_preload(nYes, nNo) queues nYes accepted confirm screens then
// nNo rejected ones; kkconfirm_drain() == 0 proves the exact screen count.
bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_captured_titles(void);
std::vector<std::string> kkconfirm_capture_finish(void);

TEST(Mayachain, OmittedSwapFieldsCannotImpersonateLiteralMemoFields) {
  std::vector<std::vector<std::string>> reviews;
  for (const char* memo : {"=:ETH.ETH", "=:ETH.ETH:self",
                           "=:ETH.ETH:self:none"}) {
    ASSERT_TRUE(kkconfirm_preload(3, 0));
    kkconfirm_capture_start();
    EXPECT_EQ(MAYACHAIN_MEMO_CONFIRMED,
              mayachain_parseConfirmMemo(memo, strlen(memo)));
    reviews.push_back(kkconfirm_capture_finish());
    EXPECT_EQ(0, kkconfirm_drain());
    ASSERT_EQ(3u, reviews.back().size());
  }
  EXPECT_NE(reviews[0][1], reviews[1][1]);
  EXPECT_NE(reviews[1][2], reviews[2][2]);
  EXPECT_EQ("Confirm to self", reviews[1][1]);
  EXPECT_EQ("Confirm limit none", reviews[2][2]);
}

// Alpha keeps empty positional fields, so an empty dest or limit must not
// read as the literal "self" or "none" either.
TEST(Mayachain, EmptySwapFieldsCannotImpersonateLiteralMemoFields) {
  std::vector<std::vector<std::string>> reviews;
  for (const char* memo : {"=:ETH.ETH::0:kk:75", "=:ETH.ETH:self:0:kk:75",
                           "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45::kk:75",
                           "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:none:kk:75"}) {
    ASSERT_TRUE(kkconfirm_preload(4, 0));
    kkconfirm_capture_start();
    EXPECT_EQ(MAYACHAIN_MEMO_CONFIRMED,
              mayachain_parseConfirmMemo(memo, strlen(memo)))
        << memo;
    reviews.push_back(kkconfirm_capture_finish());
    EXPECT_EQ(0, kkconfirm_drain());
    ASSERT_EQ(4u, reviews.back().size()) << memo;
  }
  EXPECT_EQ("Destination field empty", reviews[0][1]);
  EXPECT_EQ("Confirm to self", reviews[1][1]);
  EXPECT_EQ("Limit field empty", reviews[2][2]);
  EXPECT_EQ("Confirm limit none", reviews[3][2]);
}

/* Every MAYAChain screen scales by the denom's own exponent, and they all ask
 * the same function: the send screen renders the amount without a suffix (the
 * denom gets its own screen), so it cannot use the formatter and would
 * otherwise carry a second, divergent copy of the rule -- which is exactly how
 * it came to scale every host-chosen denom by CACAO's 1e10. */
TEST(Mayachain, DecimalsAreKeyedOnTheDenomNotTheChain) {
  EXPECT_EQ(10, mayachain_decimalsForDenom("cacao"));
  EXPECT_EQ(10, mayachain_decimalsForDenom("MAYA.CACAO"));
  EXPECT_EQ(0, mayachain_decimalsForDenom("maya"));
  EXPECT_EQ(0, mayachain_decimalsForDenom("btc/btc"));
  EXPECT_EQ(0, mayachain_decimalsForDenom("ETH.ETH"));
  EXPECT_EQ(0, mayachain_decimalsForDenom(""));
  EXPECT_EQ(0, mayachain_decimalsForDenom(nullptr));
}

TEST(Mayachain, FormatsOnlyCacaoWithTenDecimals) {
  char rendered[96];

  ASSERT_TRUE(mayachain_formatAmount(10000000000ULL, "cacao", rendered,
                                     sizeof(rendered)));
  EXPECT_STREQ("1 cacao", rendered);

  /* MsgDeposit names the same coin by its pool identifier. Rendering this at
   * zero decimals showed 1 CACAO as "10000000000 MAYA.CACAO". */
  ASSERT_TRUE(mayachain_formatAmount(10000000000ULL, "MAYA.CACAO", rendered,
                                     sizeof(rendered)));
  EXPECT_STREQ("1 MAYA.CACAO", rendered);

  ASSERT_TRUE(mayachain_formatAmount(10000000000ULL, "maya", rendered,
                                     sizeof(rendered)));
  EXPECT_STREQ("10000000000 maya", rendered);

  ASSERT_TRUE(
      mayachain_formatAmount(1, "future-denom", rendered, sizeof(rendered)));
  EXPECT_STREQ("1 future-denom", rendered);
  EXPECT_FALSE(mayachain_formatAmount(1, "", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      mayachain_formatAmount(1, "ETH.ETH\n", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      mayachain_formatAmount(1, "ETH.\\ETH", rendered, sizeof(rendered)));
}

TEST(Mayachain, RejectingAssetScreenAbortsSendHandler) {
  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  hdnode_fill_public_key(&node);

  MayachainSignTx sign_tx = {};
  sign_tx.has_msg_count = true;
  sign_tx.msg_count = 1;
  sign_tx.has_chain_id = true;
  std::strcpy(sign_tx.chain_id, "mayachain-mainnet-v1");
  ASSERT_TRUE(mayachain_signTxInit(&node, &sign_tx));

  MayachainMsgAck ack = {};
  ack.has_send = true;
  ack.send.has_to_address = true;
  std::strcpy(ack.send.to_address,
              "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k");
  ack.send.has_amount = true;
  ack.send.amount = 1;
  ack.send.has_denom = true;
  std::memset(ack.send.denom, 'a', 68);
  ack.send.denom[68] = '\0';

  // A denom this long pages the amount/recipient review in two. Both pages
  // are accepted; the independent Asset screen is refused. The handler must
  // abort before serializing this send.
  ASSERT_TRUE(kkconfirm_preload(2, 1));
  fsm_test_clearLastFailure();
  kkconfirm_capture_start();
  fsm_msgMayachainMsgAck(&ack);
  const auto titles = kkconfirm_captured_titles();
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(mayachain_signingIsInited());
  EXPECT_EQ(0, kkconfirm_drain());
  // The refused screen is the last one drawn: it must be the Asset screen,
  // carrying the whole denom, after the amount and then the recipient.
  ASSERT_EQ(3u, screens.size());
  EXPECT_EQ(0u, screens[0].rfind("Send 1 a", 0)) << screens[0];
  EXPECT_EQ(ack.send.to_address, screens[1]);
  EXPECT_EQ("Asset", titles[2]);
  EXPECT_EQ(ack.send.denom, screens[2]);
}

TEST(Mayachain, MemoWithMisdeclaredLengthIsRefused) {
  /* What this covers, stated exactly, because the THORChain wording does not
     transfer: on Maya an embedded NUL hides nothing today. Both call sites
     pass strnlen() (fsm_msg_mayachain.h) and the signer hashes strlen(memo)
     (mayachain.c), so parsing and signing already stop at the same byte and
     nothing past a zero is signed. THORChain differs because two of its
     callers pass an externally declared length -- a BTC OP_RETURN script
     length and an ABI length word -- and there the suffix really was signed
     unseen; that case is covered in thorchain.cpp.

     So this asserts the narrower property Maya actually has: a declared length
     that does not describe its own content is refused rather than
     clear-signed, and the parser stays safe by construction if Maya ever gains
     a length-passing caller of its own. */
  static const char kEmbeddedNul[] =
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0\0:affiliate:75";
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kEmbeddedNul, sizeof(kEmbeddedNul) - 1));

  /* A TRAILING NUL inside the declared length is refused on the same grounds:
     the length still misdescribes its content, and the caller's UNPARSED path
     discloses the raw bytes anyway. */
  static const char kTrailingNul[] =
      "ADD:ETH.ETH:0xc5b2608927ea95ed43f842f553e3a27b09c050e8:420\0";
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kTrailingNul, sizeof(kTrailingNul) - 1));

  /* Over-long memos are refused rather than truncated. memoBuf is 256 bytes
     and the copy needs room for the terminator the memzero'd tail supplies. */
  static const char kOversize[257] = {'=', ':', 'E', 'T', 'H'};
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kOversize, sizeof(kOversize)));

  /* A memo whose first three fields are missing is UNPARSED, not CANCELLED:
     nothing was shown, so the caller must still disclose the raw bytes. This
     is the distinction the bool return could not express. */
  static const char kTooFewFields[] = "SWAP";
  EXPECT_EQ(
      MAYACHAIN_MEMO_UNPARSED,
      mayachain_parseConfirmMemo(kTooFewFields, sizeof(kTooFewFields) - 1));

  /* A colon where the chain/asset dot belongs shifts every later field. The
     tokenizer splits on ":." interchangeably, so this yields the same three
     tokens as "SWAP:ETH.USDT:dest:limit" and would be reviewed as asset USDT
     on chain ETH -- while the protocol reads USDT as the DESTINATION. It has
     to reach the raw-byte path instead. */
  static const char kColonForDot[] = "SWAP:ETH:USDT:dest:limit";
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kColonForDot, sizeof(kColonForDot) - 1));

  /* No dot at all is the same defect. */
  static const char kNoDot[] = "SWAP:ETH:dest";
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kNoDot, sizeof(kNoDot) - 1));
}

TEST(Mayachain, StructuredMemoRequiresExactSafeTokensAndCanonicalBps) {
  static const char* const kUnparsed[] = {
      "SWAP-extra:ETH.ETH:destination:100",
      "swap:ETH.ETH:destination:100",
      "ADDITION:ETH.ETH:destination",
      "WITHDRAWAL:ETH.ETH:100",
      "WITHDRAW:ETH.ETH:01",
      "WITHDRAW:ETH.ETH:100x",
      "WITHDRAW:ETH.ETH:10001",
      "WITHDRAW:ETH.ETH:4294967296",
      "WITHDRAW:ETH.ETH:-1",
      "SWAP:ETH.ETH:destination with space:100",
      "SWAP:ETH.ETH:destination\nnext:100",
  };

  for (const char* memo : kUnparsed) {
    EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
              mayachain_parseConfirmMemo(memo, std::strlen(memo)))
        << memo;
  }

  static const char kNonAscii[] = "SWAP:ETH.ETH:dest\x80:100";
  EXPECT_EQ(MAYACHAIN_MEMO_UNPARSED,
            mayachain_parseConfirmMemo(kNonAscii, sizeof(kNonAscii) - 1));
}

TEST(Mayachain, MayachainGetAddress) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0x03, 0x15, 0x19, 0x71, 0x3b, 0x8b, 0x42, 0xbd, 0xc3, 0x67, 0x11,
       0x2d, 0x33, 0x13, 0x2c, 0xf1, 0x4c, 0xed, 0xf9, 0x28, 0xac, 0x57,
       0x71, 0xd4, 0x44, 0xba, 0x45, 0x9b, 0x94, 0x97, 0x11, 0x7b, 0xa3},
      &secp256k1_info};
  char addr[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "maya", addr));
  EXPECT_EQ(std::string("maya1ls33ayg26kmltw7jjy55p32ghjna09zp7z4etj"), addr);
}

TEST(Mayachain, MayachainSignTx) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},  // address_n
      true, 6359,                    // account_number
      true, "mayachain-mainnet-v1",  // chain_id
      true, 3000,                    // fee_amount
      true, 200000,                  // gas
      true, "",                      // memo
      true, 19,                      // sequence
      true, 1                        // msg_count
  };
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));

  /* "cacao" is the denomination this vector was recorded with: the third
     parameter was added by 50164a2ee, which replaced a hardcoded "cacao" in
     the JSON with a caller-supplied denom. Passing it reproduces the exact
     bytes the expected signature below was computed over. */
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(
      100, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", "cacao"));

  uint8_t public_key[33];
  uint8_t signature[64];

  ASSERT_TRUE(mayachain_signTxFinalize(public_key, signature));

  // Expected value recomputed independently (python-ecdsa, RFC6979/secp256k1,
  // low-s) over the exact sign-doc JSON this fixture produces:
  //   {"account_number":"6359","chain_id":"mayachain-mainnet-v1","fee":
  //   {"amount":[{"amount":"3000","denom":"cacao"}],"gas":"200000"},"memo":
  //   "","msgs":[{"type":"mayachain/MsgSend","value":{"amount":[{"amount":
  //   "100","denom":"cacao"}],"from_address":
  //   "maya1ls33ayg26kmltw7jjy55p32ghjna09zp7z4etj","to_address":
  //   "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k"}}],"sequence":"19"}
  // The bytes recorded when this file was written never matched: the file
  // was not in the unit build (see 28c74a0e) so the vector was never
  // validated, and it did not verify against this fixture's key/JSON.
  EXPECT_TRUE(
      memcmp(signature,
             (uint8_t*)"\xdf\x2f\x66\x37\x03\x08\x32\xd2\xce\x87\xfe\x47\x8d"
                       "\xdf\xe6\xd8\x21\xd2\x6b\x03\x8b\x44\xfa\xc8\x98\xe6"
                       "\xdf\x79\xe3\xfd\x10\x5d\x40\x3f\x05\x0d\x00\xad\xf9"
                       "\x7d\x3e\xd3\xa7\x3d\xa6\x9b\x19\x74\x0c\x6a\xbc\xf6"
                       "\x94\x09\x57\x29\xa3\xf0\xc3\x62\xc9\xf0\xfa\x71",
             64) == 0);
}

// Denom validation: only [a-z0-9./\-] is allowed; anything else is rejected
TEST(Mayachain, MayachainDenomValidation) {
  EXPECT_TRUE(mayachain_isValidDenom("cacao"));
  EXPECT_TRUE(mayachain_isValidDenom("maya"));
  EXPECT_TRUE(mayachain_isValidDenom("eth.eth"));
  EXPECT_TRUE(mayachain_isValidDenom("btc/btc"));
  EXPECT_TRUE(mayachain_isValidDenom("cross-chain"));

  EXPECT_FALSE(mayachain_isValidDenom(""));          // empty → caller "cacao"
  EXPECT_FALSE(mayachain_isValidDenom("CACAO"));     // uppercase rejected
  EXPECT_FALSE(mayachain_isValidDenom("cacao\""));   // quote injection
  EXPECT_FALSE(mayachain_isValidDenom("cacao\\n"));  // backslash injection
  EXPECT_FALSE(mayachain_isValidDenom(" cacao"));    // leading space
  EXPECT_FALSE(mayachain_isValidDenom("ca cao"));    // embedded space
}

// The signer function itself must reject an invalid denom — not merely
// rely on the FSM caller to pre-validate — so it stays safe if reused or
// called directly. An empty denom is refused too (see the note in the body).
TEST(Mayachain, MayachainSignTxUpdateMsgSendRejectsInvalidDenom) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,
      true, "mayachain-mainnet-v1",
      true, 3000,
      true, 200000,
      true, "",
      true, 19,
      true, 1};

  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));
  EXPECT_FALSE(mayachain_signTxUpdateMsgSend(
      100, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", "cacao\""));

  /* The audited serializer never defaults: an empty (or absent) denom is
     refused without consuming the message, and the FSM handler applies the
     "cacao" default before anything is displayed so the screen and the signed
     bytes cannot disagree. This used to assert that "" succeeded; that was the
     pre-audit behaviour (see SendSerializerRefusesInvalidDenomWithoutConsuming
     Message). */
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));
  EXPECT_FALSE(mayachain_signTxUpdateMsgSend(
      100, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", ""));
  EXPECT_TRUE(mayachain_signTxUpdateMsgSend(
      100, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", "cacao"));
  mayachain_signAbort();
}

/* ===================================================================== *
 *  mayachain_parseConfirmMemo — swap-memo clear-signing.
 *  Mirrors the thorchain.cpp memo tests; see kkconfirm_preload docs there.
 * ===================================================================== */

static bool parseMayaMemo(const char* memo, size_t size) {
  return mayachain_parseConfirmMemo(memo, size) == MAYACHAIN_MEMO_CONFIRMED;
}
/* strlen(memo), NOT strlen(memo) + 1 -- see the same note in thorchain.cpp.
 * Maya inherited THORChain's memo grammar and its canonical-length refusal. */
static bool parseMayaMemo(const char* memo) {
  return parseMayaMemo(memo, strlen(memo));
}

// Classic full-form swap memo = 4 screens (4th is the affiliate fee screen),
// but the asset screen is 4 rows against a 3-row body, so it pages into
// 1/2 + 2/2 = 5 presses. See thorchain.cpp for the same memo.
TEST(Mayachain, MemoSwapFullFormShowsAffiliate) {
  ASSERT_TRUE(kkconfirm_preload(5, 0));
  EXPECT_TRUE(
      parseMayaMemo("SWAP:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7:"
                    "0x41e5560054824ea6b0732e656e3ad64e20e94e45:420:kk:75"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// No '.' in the asset field (no chain.asset pair): raw-memo fallback
TEST(Mayachain, MemoSwapNoChainAssetPair) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMayaMemo("=:e:0xdest:0/1/0:kk:75"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Empty limit must NOT shift the affiliate into the limit slot: 4 screens
TEST(Mayachain, MemoSwapEmptyLimitDoesNotShift) {
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  EXPECT_TRUE(parseMayaMemo("=:ETH.ETH:0xdest::kk:75"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// No affiliate: exactly the 3 historical screens
TEST(Mayachain, MemoSwapNoAffiliate) {
  ASSERT_TRUE(kkconfirm_preload(3, 0));
  EXPECT_TRUE(parseMayaMemo("SWAP:ETH.ETH:0xdest:420"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// ADD with a pool address: 2 screens (unchanged behavior)
TEST(Mayachain, MemoAddWithPool) {
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  EXPECT_TRUE(
      parseMayaMemo("ADD:BTC.BTC:maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// WITHDRAW with basis points: 1 screen; without: malformed
TEST(Mayachain, MemoWithdraw) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(parseMayaMemo("WITHDRAW:BTC.BTC:5000"));
  EXPECT_FALSE(parseMayaMemo("wd:BTC.BTC"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Garbage / oversized memos fall back to raw-memo confirmation
// BTC OP_RETURN passes RAW memo bytes with no NUL and size = byte count.
// Every byte must survive the copy — the historical off-by-one dropped
// the last char (1-char affiliate vanished: 3 screens instead of 4).
TEST(Mayachain, MemoRawBytesNoNulKeepsLastChar) {
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  const char raw[] = "=:ETH.ETH:0xdest:420:k";
  EXPECT_TRUE(parseMayaMemo(raw, sizeof(raw) - 1)); /* no NUL counted */
  EXPECT_EQ(0, kkconfirm_drain());
}

// A raw memo that fills the internal buffer's entire documented capacity
// (size == 256, the parser's own <=256 contract) must ALSO keep its last
// byte — this is the boundary the copy-length clamp missed.
TEST(Mayachain, MemoExactBufferCapacityKeepsLastChar) {
  const std::string prefix = "=:ETH.ETH:0x";
  const std::string suffix = ":420:k";  // 1-char affiliate as the last byte
  std::string memo =
      prefix + std::string(256 - prefix.size() - suffix.size(), 'd') + suffix;
  ASSERT_EQ(memo.size(), 256u);

  /* 6 presses, not 4: the 240-char destination needs 8 rows, so its screen
   * pages 3 ways (1 + 3 + 1 + 1). Every byte of the memo reaches the screen. */
  ASSERT_TRUE(kkconfirm_preload(6, 0));
  EXPECT_TRUE(parseMayaMemo(memo.c_str(), memo.size())); /* no NUL counted */
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Mayachain, MemoGarbageAndOversized) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMayaMemo("hello world"));
  EXPECT_FALSE(parseMayaMemo("SWAP:ETH.ETH:0xdest:420", 257));
  EXPECT_EQ(0, kkconfirm_drain());
}

/* The MAYAChain session gates, mirroring THORChain's: the envelope is refused
   before anything is hashed, a message past the declared budget is refused
   rather than underflowing the countdown, and msgs[] elements are separated. */
TEST(Mayachain, SessionGatesMatchThorchains) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx base = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,                    // account_number
      true, "mayachain-mainnet-v1",  // chain_id
      true, 3000,                    // fee_amount
      true, 200000,                  // gas
      true, "",                      // memo
      true, 19,                      // sequence
      true, 1                        // msg_count
  };
  const char* const kTo = "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k";

  MayachainSignTx tx = base;
  tx.has_msg_count = false;
  EXPECT_FALSE(mayachain_signTxInit(&node, &tx));
  EXPECT_FALSE(mayachain_signingIsInited());

  tx = base;
  tx.msg_count = 0;
  EXPECT_FALSE(mayachain_signTxInit(&node, &tx));
  EXPECT_FALSE(mayachain_signingIsInited());

  tx = base;
  // Newlines re-flow confirm()'s body, letting the host choose which part of
  // the approval sentence the owner actually reads.
  strcpy(tx.chain_id, "mayachain\n\n\n");
  EXPECT_FALSE(mayachain_signTxInit(&node, &tx));
  EXPECT_FALSE(mayachain_signingIsInited());

  // Budget: one declared message, so the second must be refused rather than
  // wrapping msgs_remaining to 0xFFFFFFFF.
  tx = base;
  ASSERT_TRUE(mayachain_signTxInit(&node, &tx));
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(100, kTo, "cacao"));
  EXPECT_TRUE(mayachain_signingIsFinished());
  EXPECT_FALSE(mayachain_signTxUpdateMsgSend(100, kTo, "cacao"));
  EXPECT_TRUE(mayachain_signingIsFinished());
  mayachain_signAbort();

  // An armed session that hashed nothing is not a finished document.
  tx = base;
  ASSERT_TRUE(mayachain_signTxInit(&node, &tx));
  EXPECT_FALSE(mayachain_signingIsFinished());
  mayachain_signAbort();
}

/* Two messages must be comma-separated in the signed document: without the
   separator the device hashes "...}{..." -- not JSON -- so the signature can
   never match what the network canonicalizes, and the owner approved both
   screens for a signature no node will accept. The expected document is
   assembled here rather than captured from the code under test. */
TEST(Mayachain, TwoMessagesAreCommaSeparatedInTheSignedDocument) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  char from_address[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "maya", from_address));

  MayachainSignTx tx = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,
      true, "mayachain-mainnet-v1",
      true, 3000,
      true, 200000,
      true, "",
      true, 19,
      true, 2};
  const char* const kTo = "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k";

  ASSERT_TRUE(mayachain_signTxInit(&node, &tx));
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(100, kTo, "cacao"));
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(200, kTo, "cacao"));
  EXPECT_TRUE(mayachain_signingIsFinished());

  uint8_t public_key[33];
  uint8_t signature[64];
  ASSERT_TRUE(mayachain_signTxFinalize(public_key, signature));

  auto msg = [&](const char* amount) {
    return std::string(
               "{\"type\":\"mayachain/MsgSend\",\"value\":{\"amount\":[{"
               "\"amount\":\"") +
           amount + "\",\"denom\":\"cacao\"}],\"from_address\":\"" +
           from_address + "\",\"to_address\":\"" + kTo + "\"}}";
  };
  const std::string doc =
      std::string(
          "{\"account_number\":\"6359\",\"chain_id\":\"mayachain-mainnet-v1\","
          "\"fee\":{\"amount\":[{\"amount\":\"3000\",\"denom\":\"cacao\"}],"
          "\"gas\":\"200000\"},\"memo\":\"\",\"msgs\":[") +
      msg("100") + "," + msg("200") + "],\"sequence\":\"19\"}";

  uint8_t expected_hash[SHA256_DIGEST_LENGTH];
  sha256_Raw((const uint8_t*)doc.c_str(), doc.size(), expected_hash);
  uint8_t expected_sig[64];
  ASSERT_EQ(0, ecdsa_sign_digest(&secp256k1, node.private_key, expected_hash,
                                 expected_sig, NULL, NULL));
  EXPECT_EQ(0, memcmp(signature, expected_sig, sizeof(expected_sig)))
      << "the signed document is not the comma-separated msgs[] array";

  mayachain_signAbort();
}

// A signature over two messages is proof the whole document was correctly
// formed, not just any one message: a missing comma between msgs[0] and
// msgs[1] changes every byte of the hash, so this only passes if the
// sign-doc is byte-exact JSON.
TEST(Mayachain, MayachainSignTxTwoMessages) {
  // has_message/msgs_remaining are static file-scope state left behind by
  // whichever test ran before this one in the same binary (the real FSM
  // handler always calls mayachain_signAbort() between sessions -- this
  // test must do the same to start from a clean slate).
  mayachain_signAbort();

  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},  // address_n
      true, 6359,                    // account_number
      true, "mayachain-mainnet-v1",  // chain_id
      true, 3000,                    // fee_amount
      true, 200000,                  // gas
      true, "",                      // memo
      true, 19,                      // sequence
      true, 2                        // msg_count
  };
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));

  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(
      100, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", "cacao"));
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(
      200, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k", "cacao"));

  uint8_t public_key[33];
  uint8_t signature[64];

  ASSERT_TRUE(mayachain_signTxFinalize(public_key, signature));

  // Expected value recomputed independently (python-ecdsa, RFC6979/secp256k1,
  // low-s), methodology cross-checked against the single-message vector
  // above, over the exact two-message sign-doc JSON this fixture produces:
  //   {"account_number":"6359","chain_id":"mayachain-mainnet-v1","fee":
  //   {"amount":[{"amount":"3000","denom":"cacao"}],"gas":"200000"},"memo":
  //   "","msgs":[{"type":"mayachain/MsgSend","value":{"amount":[{"amount":
  //   "100","denom":"cacao"}],"from_address":
  //   "maya1ls33ayg26kmltw7jjy55p32ghjna09zp7z4etj","to_address":
  //   "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k"}},{"type":
  //   "mayachain/MsgSend","value":{"amount":[{"amount":"200","denom":
  //   "cacao"}],"from_address":
  //   "maya1ls33ayg26kmltw7jjy55p32ghjna09zp7z4etj","to_address":
  //   "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k"}}],"sequence":"19"}
  EXPECT_TRUE(
      memcmp(signature,
             (uint8_t*)"\xce\xe7\x0b\xd1\x1b\x2a\xdb\x09\xf5\x56\xc1\x40\x1b"
                       "\xa9\xfa\x29\x25\x55\x59\xac\x30\x11\xe6\x4c\xc8\x13"
                       "\x7d\x8f\xf4\x13\xa3\x6a\x58\xf2\xab\x5f\x40\x70\x7d"
                       "\x4c\xd8\x6f\x72\xb3\xf6\x87\xd1\xec\xa8\x61\xa5\x2e"
                       "\xbf\x9e\xcb\x8a\xc1\x27\x43\x8b\x8e\xbb\x50\x8f",
             64) == 0);
}

/* MemoWithEmptyPositionalFieldIsNotStructured (audited assembly, inherited
   from the 7.14.x strtok parser) asserted that "::" makes a memo UNPARSED
   because strtok() collapsed empty positions. alpha's parser splits on ':' and
   KEEPS empty fields, so such a memo is structured and correctly labelled;
   that property is asserted for the current parser by
   MemoSwapEmptyLimitDoesNotShift. The UNPARSED expectation is stale by
   design and is deliberately not carried over. Likewise the assembly's
   kExtraDot assertion in MemoWithMisdeclaredLengthIsRefused is not carried
   over: dots after the chain/asset field are data in the current grammar. */

TEST(Mayachain, LongestValidDenomSerializes) {
  /* The amount/denom segment is the longest thing
     mayachain_signTxUpdateMsgSend() formats, and its scratch buffer used to be
     65 bytes against a documented 124-byte maximum. tendermint_snprintf() fails
     closed, so nothing was mis-signed -- but the refusal came after the
     confirmation screen had already been approved. A denomination at the
     protocol maximum must serialize, not fail late. */
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,
      true, "mayachain-mainnet-v1",
      true, 3000,
      true, 200000,
      true, "",
      true, 19,
      true, 1};
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));

  /* 68 visible characters: MayachainMsgSend.denom's max_size of 69 less NUL. */
  char denom[69];
  std::memset(denom, 'a', 68);
  denom[68] = '\0';
  ASSERT_EQ(68u, std::strlen(denom));

  /* A uint64 at its widest, so the segment is at its documented maximum. */
  EXPECT_TRUE(mayachain_signTxUpdateMsgSend(
      18446744073709551615ULL, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k",
      denom));
}

TEST(Mayachain, MultiMessageSignTxSeparatesMsgsWithComma) {
  /* Regression for the missing comma between "msgs":[...] entries: before the
     has_message guard, two MsgSends serialized back-to-back ("}}{") and the
     user approved a signature over invalid JSON. The expected document below
     is constructed BY HAND in this test -- independent of the serializer under
     test -- and signed with the same key, so the comparison fails if the
     serializer's bytes drift from the amino StdSignDoc in any way, comma
     included. */
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,                    // account_number
      true, "mayachain-mainnet-v1",  // chain_id
      true, 3000,                    // fee_amount
      true, 200000,                  // gas
      true, "",                      // memo
      true, 19,                      // sequence
      true, 2                        // msg_count
  };
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));
  EXPECT_FALSE(mayachain_signingIsFinished());

  const char* const to = "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k";
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(100, to, "cacao"));
  EXPECT_FALSE(mayachain_signingIsFinished());
  ASSERT_TRUE(mayachain_signTxUpdateMsgSend(42, to, "cacao"));
  EXPECT_TRUE(mayachain_signingIsFinished());

  uint8_t public_key[33];
  uint8_t signature[64];
  ASSERT_TRUE(mayachain_signTxFinalize(public_key, signature));

  char from[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "maya", from));

  char doc[1024];
  int n = snprintf(
      doc, sizeof(doc),
      "{\"account_number\":\"6359\",\"chain_id\":\"mayachain-mainnet-v1\","
      "\"fee\":{\"amount\":[{\"amount\":\"3000\",\"denom\":\"cacao\"}],"
      "\"gas\":\"200000\"},\"memo\":\"\",\"msgs\":["
      "{\"type\":\"mayachain/MsgSend\",\"value\":{\"amount\":[{\"amount\":"
      "\"100\",\"denom\":\"cacao\"}],\"from_address\":\"%s\",\"to_address\":"
      "\"%s\"}},"
      "{\"type\":\"mayachain/MsgSend\",\"value\":{\"amount\":[{\"amount\":"
      "\"42\",\"denom\":\"cacao\"}],\"from_address\":\"%s\",\"to_address\":"
      "\"%s\"}}"
      "],\"sequence\":\"19\"}",
      from, to, from, to);
  ASSERT_GT(n, 0);
  ASSERT_LT((size_t)n, sizeof(doc));

  uint8_t hash[SHA256_DIGEST_LENGTH];
  sha256_Raw((const uint8_t*)doc, (size_t)n, hash);
  uint8_t expected[64];
  ASSERT_EQ(0, ecdsa_sign_digest(&secp256k1, node.private_key, hash, expected,
                                 NULL, NULL));
  EXPECT_EQ(0, memcmp(signature, expected, 64));

  mayachain_signAbort();
}

TEST(Mayachain, ZeroOrOmittedMessagesFailInitialization) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0xb9, 0x9a, 0x39, 0x3a, 0x5a, 0x53, 0x0d, 0x90, 0xef, 0x6e, 0x46,
       0x4e, 0x8e, 0x2f, 0x2b, 0x8b, 0x5c, 0x64, 0xa7, 0x97, 0x29, 0xcd,
       0x60, 0x3b, 0x1f, 0xba, 0x33, 0x81, 0x7d, 0x1a, 0x75, 0xa1},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  MayachainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 6359,
      true, "mayachain-mainnet-v1",
      true, 3000,
      true, 200000,
      true, "",
      true, 19,
      true, 0  // msg_count
  };
  EXPECT_FALSE(mayachain_signTxInit(&node, &msg));
  EXPECT_FALSE(mayachain_signingIsInited());
  EXPECT_FALSE(mayachain_signingIsFinished());
  EXPECT_FALSE(mayachain_signTxUpdateMsgSend(1, "ignored", "cacao"));

  msg.has_msg_count = false;
  msg.msg_count = 1;
  EXPECT_FALSE(mayachain_signTxInit(&node, &msg));
  EXPECT_FALSE(mayachain_signingIsInited());

  msg.has_msg_count = true;
  strcpy(msg.chain_id, "");
  EXPECT_FALSE(mayachain_signTxInit(&node, &msg));
  strcpy(msg.chain_id, "maya\nchain");
  EXPECT_FALSE(mayachain_signTxInit(&node, &msg));
}

TEST(Mayachain, DepositAssetAndSignerFailClosed) {
  HDNode node = {};
  node.curve = &secp256k1_info;
  MayachainSignTx msg = {};
  msg.has_chain_id = true;
  strcpy(msg.chain_id, "mayachain");
  msg.has_msg_count = true;
  msg.msg_count = 1;
  ASSERT_TRUE(mayachain_signTxInit(&node, &msg));

  MayachainMsgDeposit deposit = {};
  deposit.has_asset = true;
  strcpy(deposit.asset, "ETH.ETH\n");
  deposit.has_signer = true;
  strcpy(deposit.signer, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k");
  EXPECT_FALSE(mayachain_signTxUpdateMsgDeposit(&deposit));

  strcpy(deposit.asset, "ETH:ETH");
  EXPECT_FALSE(mayachain_signTxUpdateMsgDeposit(&deposit));
  strcpy(deposit.asset, "ETH.ETH");
  strcpy(deposit.signer, "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n");
  EXPECT_FALSE(mayachain_signTxUpdateMsgDeposit(&deposit));

  strcpy(deposit.signer, "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k");
  EXPECT_TRUE(mayachain_signTxUpdateMsgDeposit(&deposit));
  EXPECT_TRUE(mayachain_signingIsFinished());
  mayachain_signAbort();
}

TEST(Mayachain, AssetGrammarRejectsSafeTextOutsideContract) {
  for (const char* value : {"MAYA.CACAO", "ETH.USDT-0x123", "BTC/BTC"})
    EXPECT_TRUE(mayachain_isValidAsset(value));
  for (const char* value : {"MAYA:CACAO", "MAYA_CACAO", "MAYA+CACAO", ""})
    EXPECT_FALSE(mayachain_isValidAsset(value));
  EXPECT_FALSE(mayachain_isValidAsset(nullptr));
}

TEST(Mayachain, SendSerializerRefusesInvalidDenomWithoutConsumingMessage) {
  HDNode node = {};
  node.curve = &secp256k1_info;
  node.private_key[31] = 1;
  hdnode_fill_public_key(&node);
  MayachainSignTx tx = {};
  tx.has_chain_id = tx.has_msg_count = true;
  strcpy(tx.chain_id, "mayachain");
  tx.msg_count = 1;
  ASSERT_TRUE(mayachain_signTxInit(&node, &tx));
  const char* recipient = "maya1g9el7lzjwh9yun2c4jjzhy09j98vkhfxfqkl5k";
  for (const char* denom : {static_cast<const char*>(nullptr), "", "ca:cao",
                            "ca_cao", "ca\"cao", "ca\ncao"}) {
    EXPECT_FALSE(mayachain_signTxUpdateMsgSend(1, recipient, denom));
    EXPECT_FALSE(mayachain_signingIsFinished());
  }
  EXPECT_TRUE(mayachain_signTxUpdateMsgSend(1, recipient, "cacao"));
  EXPECT_TRUE(mayachain_signingIsFinished());
  mayachain_signAbort();
}

/* A swap memo whose carrier does not name the network (a BTC OP_RETURN, a
 * Cosmos send memo) is shown by the Mayachain parser only when its chain field
 * is one THORChain does not have. Anything else keeps the THORChain screens. */
TEST(Mayachain, MemoIsMayaOnlyFollowsTheChainField) {
  auto mayaOnly = [](const char* m) {
    return mayachain_memoIsMayaOnly(m, strlen(m));
  };
  EXPECT_TRUE(
      mayaOnly("=:MAYA.CACAO:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm"));
  EXPECT_TRUE(mayaOnly("=:DASH.DASH:XdestAddress"));
  EXPECT_TRUE(mayaOnly("SWAP:KUJI.KUJI:kujira1dest:0"));
  EXPECT_TRUE(mayaOnly("=:maya.cacao:maya1dest"));
  EXPECT_TRUE(mayaOnly("+:MAYA.CACAO"));
  // Maya-only chains whose name is not four letters.
  EXPECT_TRUE(
      mayaOnly("=:ARB.ARB:0x41e5560054824ea6b0732e656e3ad64e20e94e45::kk:30"));
  EXPECT_TRUE(mayaOnly("=:xrd.XRD:account_rdx1dest"));
  EXPECT_FALSE(mayaOnly("=:AR.ARB:x"));
  EXPECT_FALSE(mayaOnly("=:ARBX.ARB:x"));
  // Chains both networks serve cannot be told apart from the bytes.
  EXPECT_FALSE(mayaOnly("=:BTC.BTC:bc1qdest"));
  EXPECT_FALSE(
      mayaOnly("=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45"));
  EXPECT_FALSE(mayaOnly("=:THOR.RUNE:thor1dest"));
  // Near misses and malformed shapes.
  EXPECT_FALSE(mayaOnly("=:MAYAX.CACAO:x"));
  EXPECT_FALSE(mayaOnly("=:MAY.CACAO:x"));
  EXPECT_FALSE(mayaOnly("=:MAYA:CACAO"));
  EXPECT_FALSE(mayaOnly("=:MAYA"));
  EXPECT_FALSE(mayaOnly("=:"));
  EXPECT_FALSE(mayaOnly("="));
  EXPECT_FALSE(mayaOnly(""));
  EXPECT_FALSE(mayaOnly("=:MA\x01A.CACAO:x"));
  EXPECT_FALSE(mayaOnly("=:M@YA.CACAO:x"));
  // The declared length bounds the scan: a chain field cut short is not Maya.
  const char* m = "=:MAYA.CACAO:x";
  EXPECT_FALSE(mayachain_memoIsMayaOnly(m, 6));
  EXPECT_TRUE(mayachain_memoIsMayaOnly(m, 7));
}

TEST(Mayachain, EmptyRoutingFieldIsDistinctFromLiteralText) {
  for (std::string field : {"", "(empty)"}) {
    const std::string memo = "=:MAYA.CACAO:dest:0:kk:30:" + field + ":token:1";
    ASSERT_TRUE(kkconfirm_preload(16, 0));
    kkconfirm_capture_start();
    const auto result = mayachain_parseConfirmMemo(memo.c_str(), memo.size());
    const auto screens = kkconfirm_capture_finish();
    kkconfirm_drain();
    ASSERT_EQ(MAYACHAIN_MEMO_CONFIRMED, result);
    const std::string wanted = field.empty() ? "DEX aggregator (empty field)"
                                             : "DEX aggregator (empty)";
    bool found = false;
    for (const auto& screen : screens) found |= screen == wanted;
    EXPECT_TRUE(found) << wanted;
  }
}

TEST(Mayachain, AnyMemoShowsMayaTitleOnlyForMayaOnlyChains) {
  const char* maya =
      "=:MAYA.CACAO:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm:0:kk:30";
  ASSERT_TRUE(kkconfirm_preload(10, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED,
            thorchain_parseConfirmAnyMemo(maya, strlen(maya)));
  std::vector<std::string> titles = kkconfirm_captured_titles();
  kkconfirm_capture_finish();
  kkconfirm_drain();
  ASSERT_FALSE(titles.empty());
  for (const auto& t : titles) EXPECT_EQ("Mayachain swap", t);

  const char* arb =
      "=:ARB.ARB:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0:kk:30";
  ASSERT_TRUE(kkconfirm_preload(10, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED,
            thorchain_parseConfirmAnyMemo(arb, strlen(arb)));
  titles = kkconfirm_captured_titles();
  kkconfirm_capture_finish();
  kkconfirm_drain();
  ASSERT_FALSE(titles.empty());
  for (const auto& t : titles) EXPECT_EQ("Mayachain swap", t);

  // A BTC.BTC memo exists on both networks, so it keeps the THORChain screens.
  const char* shared =
      "=:BTC.BTC:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq:0/1/0:kk:30";
  ASSERT_TRUE(kkconfirm_preload(10, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED,
            thorchain_parseConfirmAnyMemo(shared, strlen(shared)));
  titles = kkconfirm_captured_titles();
  kkconfirm_capture_finish();
  kkconfirm_drain();
  ASSERT_FALSE(titles.empty());
  for (const auto& t : titles) EXPECT_EQ("Thorchain swap", t);
}

TEST(Mayachain, AnyMemoChecksAllNetworkFields) {
  auto check = [](const char* m, const char* title) {
    ASSERT_TRUE(kkconfirm_preload(10, 0));
    kkconfirm_capture_start();
    EXPECT_EQ(title ? THORCHAIN_MEMO_CONFIRMED : THORCHAIN_MEMO_UNPARSED,
              thorchain_parseConfirmAnyMemo(m, strlen(m))) << m;
    const auto titles = kkconfirm_captured_titles();
    kkconfirm_capture_finish();
    kkconfirm_drain();
    EXPECT_EQ(!title, titles.empty()) << m;
    for (const auto& t : titles) EXPECT_EQ(title ? title : "", t) << m;
  };
  check("-:BTC.BTC:10000:MAYA.CACAO", "Mayachain withdraw liquidity");
#define MAYA_ADDR "maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm"
#define THOR_ADDR "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n"
#define SMAYA_ADDR "smaya1ls33ayg26kmltw7jjy55p32ghjna09zp2mf0av"
#define TTHOR_ADDR "tthor1ls33ayg26kmltw7jjy55p32ghjna09zp6z69y8"
  check("+:BTC.BTC:" MAYA_ADDR, "Mayachain add liquidity");
  check("a:BTC.BTC::" MAYA_ADDR, "Mayachain add liquidity");
  for (auto m : {"=:BTC.BTC:" MAYA_ADDR, "s:BTC.BTC:x/" MAYA_ADDR,
                 "=:BTC.BTC:::" MAYA_ADDR, "=:BTC.BTC:::::" MAYA_ADDR,
                 "SWAP:BTC.BTC:::::agg:arb.ARB", "=:BTC.BTC::::::" MAYA_ADDR})
    check(m, "Mayachain swap");
  check("=:THOR.RUNE:x/" MAYA_ADDR, nullptr);
  check("wd:MAYA.CACAO:1:THOR.RUNE", nullptr);
  check("ADD:BTC.BTC:" THOR_ADDR ":" MAYA_ADDR, nullptr);
  // Testnet accounts have a five-character prefix. Check the whole address.
  check("=:BTC.BTC:x:0:" SMAYA_ADDR ":30", "Mayachain swap");
  check("=:BTC.BTC:x:0:" TTHOR_ADDR ":30", "Thorchain swap");
  check("+:BTC.BTC:" SMAYA_ADDR, "Mayachain add liquidity");
  check("=:THOR.RUNE:x/" SMAYA_ADDR, nullptr);
  check("=:MAYA.CACAO:x:0:" TTHOR_ADDR ":30", nullptr);
  check("=:BTC.BTC:" TTHOR_ADDR ":0:" SMAYA_ADDR ":30", nullptr);
  check("ADD:BTC.BTC:" SMAYA_ADDR ":" TTHOR_ADDR, nullptr);
  check("=:BTC.BTC:smaya1ls33ayg26kmltw7jjy55p32ghjna09zp2mf0ax",
        "Thorchain swap");  // Wrong checksum.
  // A name may begin like an address; only a whole address is evidence.
  check("=:GAIA.ATOM:cosmos1dest:0:maya1:30", "Thorchain swap");
  check("=:BTC.BTC:maya1name", "Thorchain swap");
  check("a:BTC.BTC::maya1aff", "Thorchain add liquidity");
  check("=:MAYA.CACAO:" MAYA_ADDR ":0:thor1:30", "Mayachain swap");
  // Nor is another chain's address of the same length and beginning.
  check("=:SOL.SOL:mAyA1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:100000000",
        "Thorchain swap");
  check("=:BTC.BTC:maya1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", "Thorchain swap");
#undef MAYA_ADDR
#undef THOR_ADDR
#undef SMAYA_ADDR
#undef TTHOR_ADDR
}

TEST(Mayachain, AnyMemoKeepsRefusalAndUnparsedDistinct) {
  const char* maya = "=:MAYA.CACAO:maya1quvzjwjtt3kharaqk8pd8e84qctjsw22wqttrm";
  // A refused screen is a refusal, not a parse failure.
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EXPECT_EQ(THORCHAIN_MEMO_CANCELLED,
            thorchain_parseConfirmAnyMemo(maya, strlen(maya)));
  kkconfirm_drain();
  // Not a memo: nothing shown, the caller must disclose the raw bytes.
  const char* text = "hello world";
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmAnyMemo(text, strlen(text)));
  EXPECT_EQ(0, kkconfirm_drain());
  // A declared length that includes an embedded NUL is refused by both parsers.
  const char embedded[] = "=:MAYA.CACAO:maya1dest\0:kk:30";
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmAnyMemo(embedded, sizeof(embedded) - 1));
  EXPECT_EQ(0, kkconfirm_drain());
}
