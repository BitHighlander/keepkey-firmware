#include "kkconfirm_driver.h"
extern "C" {
#include "keepkey/board/messages.h"
#include "keepkey/board/usb.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/ethereum_contracts/thortx.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/thorchain.h"
#include "keepkey/firmware/tendermint.h"
#include "messages-ethereum.pb.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
}

// Share the one-time bootstrap with the restored FSM tests.
void kk_test_board_init(void);

#include "gtest/gtest.h"
#include <cstring>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

extern "C" {
#include "keepkey/board/confirm_sm.h"
}

// Mirrors the bound inside thorchain_parseConfirmMemo().
static const size_t THORCHAIN_MEMO_MAX_FOR_TEST = 256;

/*
 * confirm() auto-accept driver for unit tests.
 *
 * In the emulator/unittest build (always DEBUG_LINK), confirm_helper()
 * busy-polls the emulator's UDP "usb" port for tiny messages and returns
 * once it has seen a ButtonAck plus a DebugLinkDecision. Each confirm
 * screen therefore consumes exactly one ButtonAck + one DebugLinkDecision
 * from the socket queue. Preloading exactly N accept pairs before invoking
 * the code under test auto-accepts exactly N screens, and
 * kkconfirm_drain() == 0 afterwards proves exactly N screens were shown
 * (fewer screens leave packets queued; more screens HANG the test until the
 * CI job hits its timeout and reports "cancelled", which reads like flake
 * rather than a wrong expectation — so get the count right).
 *
 * Screen counts are value-dependent now that confirm() pages a body too long
 * for BODY_ROWS: the same format string is one screen for a 3-row body and
 * two for a 4-row one. Long test vectors are the ones to check.
 *
 * These helpers have external linkage so mayachain.cpp can share the
 * one-time board/usb initialization.
 */

static bool kkconfirm_sendTiny(uint16_t msgId, const uint8_t* payload,
                               uint8_t len) {
  static int fd = -1;
  if (fd < 0) fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) return false;

  uint8_t frame[64] = {0};
  frame[0] = '?';
  frame[1] = '#';
  frame[2] = '#';
  frame[3] = msgId >> 8;
  frame[4] = msgId & 0xff;
  frame[8] = len;  // bytes 5..7 are the high bits of the big-endian size
  if (len) memcpy(&frame[9], payload, len);

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(kkconfirm_main_port());  // emulator main "usb" port
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return sendto(fd, frame, sizeof(frame), 0, (struct sockaddr*)&addr,
                sizeof(addr)) == (ssize_t)sizeof(frame);
}

/* One ButtonAck + one DebugLinkDecision, i.e. what a single screen eats. */
#define KKCONFIRM_MSGS_PER_SCREEN 2

// Queue nYes accepted screens followed by nNo rejected screens, plus one
// trailing rejection as a sentinel.
//
// The sentinel is what keeps a wrong count cheap. A screen the test did not
// budget for consumes it, is rejected, and the code under test returns false
// immediately, so the test FAILS in milliseconds. Without it that extra
// screen blocks forever on an answer nobody queued and the only symptom is a
// CI job burning its whole timeout and reporting "cancelled" — which reads
// like infrastructure flake rather than a wrong expectation. confirm() paging
// long bodies makes screen counts value-dependent, so this is a mistake worth
// catching in the harness instead of in a 30-minute timeout.
bool kkconfirm_preload(int nYes, int nNo);

// Consume and count any tiny messages left in the queue, discounting the
// sentinel kkconfirm_preload() always queues. 0 keeps meaning exactly what it
// meant before — every preloaded screen was shown and no more. A NEGATIVE
// count means the sentinel was consumed: more screens than the test expected.
//
// A refusal showing zero screens can return before loopback delivery.
// confirm_test_utils.cpp waits for a marker behind the queued decisions
// so a transient empty read cannot be mistaken for a consumed sentinel.
int kkconfirm_drain(void);

// Vectors computed with the trezor-crypto library directly (see
// unittests/firmware/thorchain.cpp notes). The test file was previously
// absent from CMakeLists.txt so none of these values were ever validated;
// all expected values here are derived from the actual crypto library.

TEST(Thorchain, MemoWithEmbeddedNulIsNotParsed) {
  /* The control at the end of this test drives real confirm screens, so the
     board/usb one-time init inside kkconfirm_preload() has to have run before
     any of it: without it confirm()'s message path trips
     "MessagesMap != NULL" and ABORTS the whole binary.

     Budget the WHOLE test with one preload: 0 screens for the two refusals
     plus the 3 screens the control's ADD memo confirms. That makes the count
     assert both halves at once -- a refusal that displayed anything would eat
     an accept pair, leaving the control short and landing it on the reject
     sentinel, so the CONFIRMED expectation below fails. */
  ASSERT_TRUE(kkconfirm_preload(3, 0));

  /* thorchain_parseConfirmMemo() copies an explicit byte count and then hands
     the buffer to strtok, which stops at the first NUL. A memo such as
     "=:ETH.ETH:<dest>:0\0:affiliate:75" is signed in FULL -- the EVM caller
     passes the true ABI length -- but parsing and confirmation stopped at the
     zero byte, so the affiliate suffix was never shown. */
  static const char kHiddenSuffix[] =
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0\0:affiliate:75";
  EXPECT_EQ(
      THORCHAIN_MEMO_UNPARSED,
      thorchain_parseConfirmMemo(kHiddenSuffix, sizeof(kHiddenSuffix) - 1));

  /* A TRAILING NUL inside the declared length is refused too.

     An earlier fix exempted this case, reasoning that nothing is hidden behind
     bytes that are all zero. It was adopted to make two fixtures pass -- and
     those fixtures were wrong, declaring 59 bytes for a 58-byte memo. Relaxing
     firmware disclosure to satisfy a test is the one move this release's
     invariant forbids.

     It is also inconsistent: a length word that does not describe its own
     content is a non-canonical ABI encoding, which the offset-word validation
     already refuses. A declaration the device cannot trust does not become
     trustworthy because the bytes it misdescribes happen to be zero. */
  static const char kTrailingNul[] =
      "ADD:ETH.ETH:0xc5b2608927ea95ed43f842f553e3a27b09c050e8:420\0";
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmMemo(kTrailingNul, sizeof(kTrailingNul) - 1));

  /* The SAME memo with a truthful length parses normally. This is the control:
     it shows the rule rejects the misdeclaration, not the memo.

     Parsing it is not silent -- it is the ADD-liquidity branch, which confirms
     3 screens (asset+chain, paired address, affiliate fee) before returning
     CONFIRMED. drain() == 0 therefore proves BOTH that the truthful-length
     path disclosed all 3 (which is what makes refusing the misdeclared length
     lossless) and that the two refusals above disclosed nothing: UNPARSED
     means nothing was displayed and nothing was confirmed. */
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED,
            thorchain_parseConfirmMemo(kTrailingNul, sizeof(kTrailingNul) - 2));
  EXPECT_EQ(0, kkconfirm_drain());

  /* Over-long memos are refused rather than truncated. */
  static const char kOversize[THORCHAIN_MEMO_MAX_FOR_TEST + 1] = {'=', ':', 'E',
                                                                  'T'};
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmMemo(kOversize, sizeof(kOversize)));

  /* Fewer than three tokens is UNPARSED, not CANCELLED: nothing was shown, so
     the caller must still disclose the raw bytes itself. That distinction is
     the whole point of the tri-state return. */
  static const char kTooFewFields[] = "SWAP";
  EXPECT_EQ(
      THORCHAIN_MEMO_UNPARSED,
      thorchain_parseConfirmMemo(kTooFewFields, sizeof(kTooFewFields) - 1));

  /* A colon where the chain/asset dot belongs shifts every later field. The
     tokenizer splits on ":." interchangeably, so this yields the same three
     tokens as "SWAP:ETH.USDT:dest:limit" and would be reviewed as asset USDT
     on chain ETH -- while the protocol reads USDT as the DESTINATION. It has
     to reach the raw-byte path instead. */
  static const char kColonForDot[] = "SWAP:ETH:USDT:dest:limit";
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmMemo(kColonForDot, sizeof(kColonForDot) - 1));

  /* No dot at all is the same defect. */
  static const char kNoDot[] = "SWAP:ETH:dest";
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmMemo(kNoDot, sizeof(kNoDot) - 1));
}

TEST(Thorchain, StructuredMemoRequiresExactSafeTokensAndCanonicalBps) {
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
    EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
              thorchain_parseConfirmMemo(memo, std::strlen(memo)))
        << memo;
  }

  static const char kNonAscii[] = "SWAP:ETH.ETH:dest\x80:100";
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED,
            thorchain_parseConfirmMemo(kNonAscii, sizeof(kNonAscii) - 1));
}

TEST(Thorchain, ThorchainGetAddress) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0x03, 0xb7, 0x32, 0x9f, 0x67, 0x8e, 0x0a, 0xc1, 0x21, 0x4b, 0x77,
       0x23, 0x57, 0x54, 0x66, 0x21, 0x9c, 0x77, 0xfe, 0xdb, 0xdd, 0x95,
       0x5c, 0x33, 0x29, 0x1a, 0x74, 0xf1, 0x8b, 0xf5, 0xc8, 0xa4, 0xe2},
      &secp256k1_info};
  char addr[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "thor", addr));
  /* This file was never in the build, so this vector was never checked. Its
     old expectation, "...fn8nzm88u80q", is 42 characters and fails its own
     bech32 checksum -- a 20-byte payload encodes to 43. The value below is
     bech32(hrp="thor", ripemd160(sha256(pubkey))) computed independently of
     this firmware; the device agrees with it. */
  EXPECT_EQ(std::string("thor1am058pdux3hyulcmfgj4m3hhrlfn8nzmpq9u6l"), addr);
}

// Shared fixtures
static const HDNode kSignNode = {
    0,
    0,
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0x04, 0xde, 0xc0, 0xcc, 0x01, 0x3c, 0xd8, 0xab, 0x70, 0x87, 0xca,
     0x14, 0x96, 0x0b, 0x76, 0x8c, 0x3d, 0x83, 0x45, 0x24, 0x48, 0xaa,
     0x00, 0x64, 0xda, 0xe6, 0xfb, 0x04, 0xb5, 0xd9, 0x34, 0x76},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    &secp256k1_info};

static const ThorchainSignTx kSignTx = {
    5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
    true, 0,
    true, "thorchain",
    true, 5000,
    true, 200000,
    true, "",
    true, 0,
    true, 1};

/* A VALID thor address: the previous constant failed its own bech32
   checksum, so every test using it exercised the address check rather
   than the property it was named for. */
static const char* kToAddr = "thor1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5e949nr";

// Denom validation: only [a-z0-9./\-] is allowed; anything else is rejected
TEST(Thorchain, ThorchainDenomValidation) {
  EXPECT_TRUE(thorchain_isValidDenom("rune"));
  EXPECT_TRUE(thorchain_isValidDenom("tcy"));
  EXPECT_TRUE(thorchain_isValidDenom("rujira"));
  EXPECT_TRUE(thorchain_isValidDenom("eth.eth"));
  EXPECT_TRUE(thorchain_isValidDenom("btc/btc"));
  EXPECT_TRUE(thorchain_isValidDenom("cross-chain"));

  EXPECT_FALSE(thorchain_isValidDenom(""));        // empty → caller uses "rune"
  EXPECT_FALSE(thorchain_isValidDenom("RUNE"));    // uppercase rejected
  EXPECT_FALSE(thorchain_isValidDenom("rune\""));  // quote injection
  EXPECT_FALSE(thorchain_isValidDenom("rune\\n"));  // backslash injection
  EXPECT_FALSE(thorchain_isValidDenom(" rune"));    // leading space
  EXPECT_FALSE(thorchain_isValidDenom("ru ne"));    // embedded space
}

// An invalid denom is refused before it reaches the signed document: the
// pending message is not consumed and the hash is unchanged, so the same
// transaction still completes with the default denom and the known signature.
TEST(Thorchain, ThorchainSignTxInvalidDenom) {
  HDNode node = kSignNode;
  hdnode_fill_public_key(&node);

  ASSERT_TRUE(thorchain_signTxInit(&node, &kSignTx));
  // Quote-injection attempt must be rejected at the signing layer
  EXPECT_FALSE(thorchain_signTxUpdateMsgSend(100000, kToAddr,
                                             "rune\",\"from_address\":\"evil"));
  thorchain_signAbort();
}

/* MemoWithEmptyPositionalFieldIsNotStructured (audited assembly, inherited
   from the 7.14.x strtok parser) asserted that "::" makes a memo UNPARSED
   because strtok() collapsed empty positions and mislabelled the affiliate as
   the limit. alpha replaced that parser with one that splits on ':' and KEEPS
   empty fields, so the memo is now structured AND every position is labelled
   correctly; the property the old test protected -- an empty field is never
   compacted into a different label -- is asserted for the new parser by
   MemoSwapEmptyLimitDoesNotShift (which also carries the old test's "::t:10"
   vector), MemoSwapFeeWithEmptyAffiliateIsStillShown,
   MemoSaversEmptyPairedAddressDoesNotShift (the old test's savers memo) and
   MemoAddShowsAffiliateAndFee below, each by the text of every screen. The UNPARSED expectation itself is stale
   by design and is deliberately not carried over. */

TEST(Thorchain, AmountFormattingCoversProtocolMaximumAndFailsClosed) {
  char max_asset[THORCHAIN_ASSET_SUFFIX_LEN] = {};
  std::memset(max_asset, 'A', sizeof(max_asset) - 1);

  char rendered[21 + THORCHAIN_ASSET_SUFFIX_LEN + 1];
  ASSERT_TRUE(thorchain_formatAmount(UINT64_MAX, max_asset, rendered,
                                     sizeof(rendered)));
  EXPECT_NE(std::string::npos, std::string(rendered).find(max_asset));

  char too_small[8];
  EXPECT_FALSE(thorchain_formatAmount(UINT64_MAX, max_asset, too_small,
                                      sizeof(too_small)));
  EXPECT_FALSE(thorchain_formatAmount(1, "", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      thorchain_formatAmount(1, "ETH.ETH\n", rendered, sizeof(rendered)));
  EXPECT_FALSE(
      thorchain_formatAmount(1, "ETH.\"ETH", rendered, sizeof(rendered)));
}

TEST(Thorchain, DenomValidationRejectsJsonAndDisplayAmbiguity) {
  EXPECT_TRUE(thorchain_isValidDenom("rune"));
  EXPECT_TRUE(thorchain_isValidDenom("eth.eth"));
  EXPECT_TRUE(thorchain_isValidDenom("btc/btc"));
  EXPECT_TRUE(thorchain_isValidDenom("cross-chain"));
  EXPECT_FALSE(thorchain_isValidDenom(""));
  EXPECT_FALSE(thorchain_isValidDenom("RUNE"));
  EXPECT_FALSE(thorchain_isValidDenom("rune\""));
  EXPECT_FALSE(thorchain_isValidDenom("rune\\n"));
  EXPECT_FALSE(thorchain_isValidDenom("ru ne"));
}

/* The audited assembly kept this signing vector under the name
   ThorchainSignTxInvalidDenom. alpha has its own test of that name (a
   quote-injection denom must be refused), so this one carries the base name
   it was derived from: an independently computed signature over the exact
   StdSignDoc for a default-denom (rune) MsgSend. */
TEST(Thorchain, ThorchainSignTx) {
  HDNode node = kSignNode;
  hdnode_fill_public_key(&node);

  const ThorchainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},  // address_n
      true, 0,            // account_number
      true, "thorchain",  // chain_id
      true, 5000,         // fee_amount
      true, 200000,       // gas
      true, "",           // memo
      true, 0,            // sequence
      true, 1             // msg_count
  };
  ASSERT_TRUE(thorchain_signTxInit(&node, &msg));

  /* The old recipient, "thor18vhdczjut44gpsy804crfhnd5nq003nz0nf20v", is the
     well-known cosmos1 test address with its prefix hand-edited to "thor" and
     the cosmos checksum left behind. It fails bech32_decode(), so this call
     returned false and the test could never have passed -- which nobody
     noticed, because the file was not compiled. Same 20-byte payload,
     correct thor checksum. */
  const char* const to = "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n";
  for (const char* denom : {"RUNE", "rune\"", "rune\\n", " rune", "ru ne"}) {
    SCOPED_TRACE(denom);
    EXPECT_FALSE(thorchain_signTxUpdateMsgSend(100000, to, denom));
    EXPECT_FALSE(thorchain_signingIsFinished());
  }
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(100000, to, NULL));
  ASSERT_TRUE(thorchain_signingIsFinished());

  uint8_t public_key[33];
  uint8_t signature[64];

  ASSERT_TRUE(thorchain_signTxFinalize(public_key, signature));

  /* Recomputed for the corrected recipient, and independently of this
     firmware: SHA256 of the amino StdSignDoc
     {"account_number":"0","chain_id":"thorchain","fee":{...,"denom":"rune"}],
      "gas":"200000"},"memo":"","msgs":[{"type":"thorchain/MsgSend",...}],
      "sequence":"0"}
     signed with RFC6979-deterministic secp256k1 and low-S normalised. The
     device produces the same 64 bytes. */
  EXPECT_TRUE(
      memcmp(signature,
             (uint8_t*)"\xbd\x32\x29\xe7\xf5\x31\xdb\x80\xc2\x74\xff\xc5\xfc"
                       "\x6f\x43\xbf\x0f\xbc\xf9\x93\x4c\xca\x60\x3b\x40\xd6"
                       "\x58\x3a\x7b\xb2\x75\xac\x51\xe9\xbe\xf7\x6f\xed\x97"
                       "\xab\x1a\x73\x1e\xc8\x7e\x40\x53\x15\xac\xa1\x1c\x92"
                       "\x34\x6c\xef\xee\x16\x01\x35\x0f\x80\x3b\x3e\x5b",
             64) == 0);
}

TEST(Thorchain, MultiMessageSignTxSeparatesMsgsWithComma) {
  HDNode node = {
      0,
      0,
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0x04, 0xde, 0xc0, 0xcc, 0x01, 0x3c, 0xd8, 0xab, 0x70, 0x87, 0xca,
       0x14, 0x96, 0x0b, 0x76, 0x8c, 0x3d, 0x83, 0x45, 0x24, 0x48, 0xaa,
       0x00, 0x64, 0xda, 0xe6, 0xfb, 0x04, 0xb5, 0xd9, 0x34, 0x76},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
      &secp256k1_info};
  hdnode_fill_public_key(&node);

  const ThorchainSignTx msg = {
      5,    {0x80000000 | 44, 0x80000000 | 931, 0x80000000, 0, 0},
      true, 0,
      true, "thorchain",
      true, 5000,
      true, 200000,
      true, "",
      true, 0,
      true, 2};
  ASSERT_TRUE(thorchain_signTxInit(&node, &msg));

  const char* const to = "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n";
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(100000, to, NULL));
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(42, to, "rune"));
  ASSERT_TRUE(thorchain_signingIsFinished());

  uint8_t public_key[33];
  uint8_t signature[64];
  ASSERT_TRUE(thorchain_signTxFinalize(public_key, signature));

  char from[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "thor", from));
  char doc[1024];
  const int n = snprintf(
      doc, sizeof(doc),
      "{\"account_number\":\"0\",\"chain_id\":\"thorchain\","
      "\"fee\":{\"amount\":[{\"amount\":\"5000\",\"denom\":\"rune\"}],"
      "\"gas\":\"200000\"},\"memo\":\"\",\"msgs\":["
      "{\"type\":\"thorchain/MsgSend\",\"value\":{\"amount\":[{\"amount\":"
      "\"100000\",\"denom\":\"rune\"}],\"from_address\":\"%s\","
      "\"to_address\":\"%s\"}},"
      "{\"type\":\"thorchain/MsgSend\",\"value\":{\"amount\":[{\"amount\":"
      "\"42\",\"denom\":\"rune\"}],\"from_address\":\"%s\","
      "\"to_address\":\"%s\"}}],\"sequence\":\"0\"}",
      from, to, from, to);
  ASSERT_GT(n, 0);
  ASSERT_LT((size_t)n, sizeof(doc));

  uint8_t hash[SHA256_DIGEST_LENGTH];
  sha256_Raw((const uint8_t*)doc, (size_t)n, hash);
  uint8_t expected[64];
  ASSERT_EQ(0, ecdsa_sign_digest(&secp256k1, node.private_key, hash, expected,
                                 nullptr, nullptr));
  EXPECT_EQ(0, memcmp(signature, expected, sizeof(expected)));
  thorchain_signAbort();
}

TEST(Thorchain, ZeroOrOmittedMessagesFailInitialization) {
  HDNode node = {};
  ThorchainSignTx msg = {0,    {}, true, 0,  true, "thorchain", true, 0,
                         true, 0,  true, "", true, 0,           true, 0};
  EXPECT_FALSE(thorchain_signTxInit(&node, &msg));
  EXPECT_FALSE(thorchain_signingIsInited());
  EXPECT_FALSE(thorchain_signingIsFinished());
  EXPECT_FALSE(thorchain_signTxUpdateMsgSend(1, "ignored", NULL));

  msg.has_msg_count = false;
  msg.msg_count = 1;
  EXPECT_FALSE(thorchain_signTxInit(&node, &msg));
  EXPECT_FALSE(thorchain_signingIsInited());

  msg.has_msg_count = true;
  strcpy(msg.chain_id, "");
  EXPECT_FALSE(thorchain_signTxInit(&node, &msg));
  strcpy(msg.chain_id, "thor\nchain");
  EXPECT_FALSE(thorchain_signTxInit(&node, &msg));
}

TEST(Thorchain, DepositAssetAndSignerFailClosed) {
  HDNode node = {};
  node.curve = &secp256k1_info;
  ThorchainSignTx msg = {};
  msg.has_chain_id = true;
  strcpy(msg.chain_id, "thorchain");
  msg.has_msg_count = true;
  msg.msg_count = 1;
  ASSERT_TRUE(thorchain_signTxInit(&node, &msg));

  ThorchainMsgDeposit deposit = {};
  deposit.has_asset = true;
  strcpy(deposit.asset, "ETH.\"ETH");
  deposit.has_signer = true;
  strcpy(deposit.signer, "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n");
  EXPECT_FALSE(thorchain_signTxUpdateMsgDeposit(&deposit));

  strcpy(deposit.asset, "ETH.ETH");
  strcpy(deposit.signer, "cosmos18vhdczjut44gpsy804crfhnd5nq003nz0nf20v");
  EXPECT_FALSE(thorchain_signTxUpdateMsgDeposit(&deposit));

  strcpy(deposit.signer, "thor18vhdczjut44gpsy804crfhnd5nq003nzf5s36n");
  EXPECT_TRUE(thorchain_signTxUpdateMsgDeposit(&deposit));
  EXPECT_TRUE(thorchain_signingIsFinished());
  thorchain_signAbort();
}

TEST(Thorchain, DeclaredDepositAssetValidatorEnforcesGrammar) {
  EXPECT_TRUE(thorchain_isValidAsset("THOR.RUNE"));
  EXPECT_TRUE(thorchain_isValidAsset("BTC/BTC"));
  // Trade (CHAIN~SYMBOL) and secured (CHAIN-SYMBOL) assets, as thornode's
  // NewAsset splits them.
  EXPECT_TRUE(thorchain_isValidAsset("BTC~BTC"));
  EXPECT_TRUE(thorchain_isValidAsset("ETH~USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48"));
  EXPECT_TRUE(thorchain_isValidAsset("BTC-BTC"));
  EXPECT_FALSE(thorchain_isValidAsset("BTC~BTC:x"));
  EXPECT_FALSE(thorchain_isValidAsset("BTC~BTC\"\n"));
  EXPECT_FALSE(thorchain_isValidAsset("THOR:RUNE"));
  EXPECT_FALSE(thorchain_isValidAsset("THOR_RUNE"));
  EXPECT_FALSE(thorchain_isValidAsset(nullptr));
}

/* The envelope has to be refused before anything is hashed. msg_count is the
   message budget, so an absent or zero count leaves the session with nothing
   to spend; chain_id is serialized into the sign doc and printed on the final
   approval sentence, so host-chosen control bytes must never get that far. */
TEST(Thorchain, SignTxInitRefusesMalformedEnvelope) {
  HDNode node = kSignNode;
  hdnode_fill_public_key(&node);

  ThorchainSignTx tx = kSignTx;
  tx.has_msg_count = false;
  EXPECT_FALSE(thorchain_signTxInit(&node, &tx));
  EXPECT_FALSE(thorchain_signingIsInited());

  tx = kSignTx;
  tx.msg_count = 0;
  EXPECT_FALSE(thorchain_signTxInit(&node, &tx));
  EXPECT_FALSE(thorchain_signingIsInited());

  tx = kSignTx;
  // Newlines re-flow confirm()'s body, letting the host choose which part of
  // the approval sentence the owner actually reads.
  strcpy(tx.chain_id, "thorchain\n\n\n");
  EXPECT_FALSE(thorchain_signTxInit(&node, &tx));
  EXPECT_FALSE(thorchain_signingIsInited());

  thorchain_signAbort();
}

/* msgs_remaining is unsigned: one message past the declared budget used to
   wrap it to 0xFFFFFFFF, so thorchain_signingIsFinished() never came true and
   the FSM looped issuing ThorchainMsgRequest with the session left armed. */
TEST(Thorchain, SignTxUpdateRefusesAfterMsgBudgetIsSpent) {
  HDNode node = kSignNode;
  hdnode_fill_public_key(&node);

  ASSERT_TRUE(thorchain_signTxInit(&node, &kSignTx));  // msg_count == 1
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(100000, kToAddr, "rune"));
  EXPECT_TRUE(thorchain_signingIsFinished());

  EXPECT_FALSE(thorchain_signTxUpdateMsgSend(100000, kToAddr, "rune"));
  EXPECT_TRUE(thorchain_signingIsFinished());

  thorchain_signAbort();
}

/* msgs[] is a JSON array, so its elements are comma-separated. The expected
   document is assembled here rather than captured from the code under test:
   without the separator the device hashes "...}{..." -- not JSON -- and the
   signature can never match what the network canonicalizes, so the owner
   approves two transfers and gets an unusable signature. */
TEST(Thorchain, TwoMessagesAreCommaSeparatedInTheSignedDocument) {
  HDNode node = kSignNode;
  hdnode_fill_public_key(&node);

  char from_address[46];
  ASSERT_TRUE(tendermint_getAddress(&node, "thor", from_address));

  ThorchainSignTx tx = kSignTx;
  tx.msg_count = 2;

  ASSERT_TRUE(thorchain_signTxInit(&node, &tx));
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(100000, kToAddr, "rune"));
  ASSERT_TRUE(thorchain_signTxUpdateMsgSend(200000, kToAddr, "rune"));
  EXPECT_TRUE(thorchain_signingIsFinished());

  uint8_t public_key[33];
  uint8_t signature[64];
  ASSERT_TRUE(thorchain_signTxFinalize(public_key, signature));

  const std::string msg1 =
      std::string(
          "{\"type\":\"thorchain/MsgSend\",\"value\":{\"amount\":"
          "[{\"amount\":\"100000\",\"denom\":\"rune\"}],"
          "\"from_address\":\"") +
      from_address + "\",\"to_address\":\"" + kToAddr + "\"}}";
  const std::string msg2 =
      std::string(
          "{\"type\":\"thorchain/MsgSend\",\"value\":{\"amount\":"
          "[{\"amount\":\"200000\",\"denom\":\"rune\"}],"
          "\"from_address\":\"") +
      from_address + "\",\"to_address\":\"" + kToAddr + "\"}}";
  const std::string doc =
      std::string(
          "{\"account_number\":\"0\",\"chain_id\":\"thorchain\","
          "\"fee\":{\"amount\":[{\"amount\":\"5000\",\"denom\":"
          "\"rune\"}],\"gas\":\"200000\"},\"memo\":\"\","
          "\"msgs\":[") +
      msg1 + "," + msg2 + "],\"sequence\":\"0\"}";

  uint8_t digest[SHA256_DIGEST_LENGTH];
  sha256_Raw((const uint8_t*)doc.data(), doc.size(), digest);
  EXPECT_EQ(0, ecdsa_verify_digest(&secp256k1, public_key, signature, digest));

  thorchain_signAbort();
}

/* ===================================================================== *
 *  thorchain_parseConfirmMemo — swap-memo clear-signing.
 *  Screen counts are asserted exactly: kkconfirm_preload(N, 0) accepts N
 *  screens and kkconfirm_drain() == 0 proves N screens were shown.
 * ===================================================================== */

/* thorchain_parseConfirmMemo returns a THREE-valued ThorchainMemoResult, and
 * THORCHAIN_MEMO_CONFIRMED is 0 -- so returning it as a bool inverts the sense
 * of every test in this file. Compare against the enum. UNPARSED and CANCELLED
 * both read as false here, which is what these tests mean by "not confirmed";
 * the tests that care which one it is check the enum directly. */
static bool parseMemo(const char* memo, size_t size) {
  return thorchain_parseConfirmMemo(memo, size) == THORCHAIN_MEMO_CONFIRMED;
}
/* strlen(memo), NOT strlen(memo) + 1. `size` is the DECLARED length and every
 * byte inside it is covered by the signature, so declaring the terminator is
 * declaring a byte the memo does not contain. The device refuses that as a
 * non-canonical length (a length word that does not describe its own content),
 * which is deliberate -- exempting a trailing NUL to make fixtures pass is
 * exactly what the release invariant forbids. The fixture is what was wrong. */
static bool parseMemo(const char* memo) {
  return parseMemo(memo, strlen(memo));
}

void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);

// Accepts exactly `screens` screens of `memo` and returns their bodies, so a
// test can check what each position is labelled, not just how many screens.
static std::vector<std::string> memoScreens(const char* memo, int screens,
                                            ThorchainMemoResult* result) {
  std::vector<std::string> shown;
  if (!kkconfirm_preload(screens, 0)) return shown;
  kkconfirm_capture_start();
  *result = thorchain_parseConfirmMemo(memo, strlen(memo));
  shown = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain()) << memo;
  return shown;
}

// Classic full-form swap memo: asset + dest + limit + affiliate + fee bps
// = 4 screens (the 4th is the new affiliate fee screen), but the asset screen
// pages: "Confirm swap asset USDT-0xdac...ec7\n on chain ETH" is 4 rows and a
// body only gets BODY_ROWS=3, so it is shown as 1/2 + 2/2 = 5 presses. Before
// confirm() paged, that 4th row — the tail of the USDT contract address — was
// simply dropped from the screen.
TEST(Thorchain, MemoSwapFullFormShowsAffiliate) {
  ASSERT_TRUE(kkconfirm_preload(5, 0));
  EXPECT_TRUE(
      parseMemo("SWAP:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7:"
                "0x41e5560054824ea6b0732e656e3ad64e20e94e45:420:kk:75"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// An affiliate FEE with an EMPTY affiliate slot must still be disclosed. The
// bytes "75" are inside the signed length whether or not the slot naming their
// recipient is filled in, and the empty-field-preserving split keeps them in
// field 5 rather than shifting them into the limit. Gating the screen on the
// affiliate alone showed the user no fee at all.
TEST(Thorchain, MemoSwapFeeWithEmptyAffiliateIsStillShown) {
  ThorchainMemoResult result = THORCHAIN_MEMO_UNPARSED;
  const std::vector<std::string> shown =
      memoScreens("=:ETH.ETH:0xdest:0::75", 4, &result);
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result);
  ASSERT_EQ(4u, shown.size());
  EXPECT_EQ("Confirm to 0xdest", shown[1]);
  EXPECT_EQ("No minimum output (limit 0)", shown[2]);
  EXPECT_EQ("Affiliate fee 75 bps to (none given)", shown[3]);
}

// The limit is the least the swap must pay out, in THORChain's 1e8 units for
// every asset, so it is shown as an amount of the output asset. The memos are
// from swaps KeepKey Desktop made (native, BTC OP_RETURN and EVM router
// deposits all carry this grammar). Only a canonical decimal is scaled: any
// other spelling is shown verbatim, and an output on the MAYA chain is never
// scaled (CACAO is 1e10, and a BTC OP_RETURN memo may be MAYAChain's).
TEST(Thorchain, MemoSwapLimitIsShownAsTheMinimumReceived) {
  const struct {
    const char* memo;
    const char* limit_screen;
  } cases[] = {
      {"=:BTC.BTC:bc1q8w2ypqgx39gucxcypqv2m90wz9rvhmmrcnpdjs:6074:keep:30",
       "Receive at least 0.00006074 BTC.BTC"},
      {"=:ETH.USDT-0XDAC17F958D2EE523A2206206994597C13D831EC7:"
       "0x27de622cc44c55b53caF299eCedccdAB29aC98A8:298660057580:keep:30",
       "Receive at least 2986.6005758 ETH.USDT"},
      {"=:THOR.RUNE:thor13d4tzmehhmt4r8w9s4n0g0lw7h3ggpyv9rhczx:19279214390:"
       "keep:30",
       "Receive at least 192.7921439 THOR.RUNE"},
      {"=:GAIA.ATOM:cosmos12ngfd0l294kyplm6xaxwp0lx63al9ch5lqg7p5:6161177290:"
       "keep:30",
       "Receive at least 61.6117729 GAIA.ATOM"},
      {"=:ETH.ETH:0xdest:18446744073709551615:kk:30",
       "Receive at least 184467440737.09551615 ETH.ETH"},
      {"=:ETH.ETH:0xdest:0:kk:30", "No minimum output (limit 0)"},
      // Not a canonical decimal: shown exactly as written.
      {"=:ETH.ETH:0xdest:0/1/0:kk:30", "Confirm limit 0/1/0"},
      {"=:ETH.ETH:0xdest:1e8:kk:30", "Confirm limit 1e8"},
      {"=:ETH.ETH:0xdest:0100:kk:30", "Confirm limit 0100"},
      {"=:ETH.ETH:0xdest:18446744073709551616:kk:30",
       "Confirm limit 18446744073709551616"},
      {"=:ETH.ETH:0xdest::kk:30", "Limit field empty"},
      // MAYA-chain outputs keep the raw limit, in any case spelling.
      {"=:MAYA.CACAO:maya13d4tzmehhmt4r8w9s4n0g0lw7h3ggpyv95f55k:123:kk:30",
       "Confirm limit 123"},
      {"=:maya.cacao:maya13d4tzmehhmt4r8w9s4n0g0lw7h3ggpyv95f55k:123:kk:30",
       "Confirm limit 123"},
      // A symbol too long to label is shown raw rather than cut.
      {"=:ETH.ABCDEFGHIJKLMNOPQRSTU:0xdest:5:kk:30", "Confirm limit 5"},
  };
  for (const auto& c : cases) {
    ThorchainMemoResult result = THORCHAIN_MEMO_UNPARSED;
    const size_t asset_pages =
        strstr(c.memo, "USDT-0X") != NULL ? 2u : 1u;  // see FullForm above
    const std::vector<std::string> shown =
        memoScreens(c.memo, (int)asset_pages + 3, &result);
    EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result) << c.memo;
    ASSERT_EQ(asset_pages + 3, shown.size()) << c.memo;
    EXPECT_EQ(c.limit_screen, shown[asset_pages + 1]) << c.memo;
  }
}

// The same memo without the fee: one screen fewer, which is what makes the
// count above evidence that the fee got its own screen.
TEST(Thorchain, MemoSwapNoFeeIsThreeScreens) {
  ASSERT_TRUE(kkconfirm_preload(3, 0));
  EXPECT_TRUE(parseMemo("=:ETH.ETH:0xdest:0"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Abbreviated asset with no '.' (no chain.asset pair) is not parseable
// thorchain data: raw-memo fallback
TEST(Thorchain, MemoSwapNoChainAssetPair) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("=:e:0xdest:0/1/0:kk:75"));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Thorchain, SwapSeparatesRefundAddress) {
  ThorchainMemoResult result;
  auto pages = memoScreens("=:BTC.BTC:bc1dest/cosmos1refund::kk:30", 5, &result);
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result);
  EXPECT_EQ("Confirm to bc1dest", pages.at(1));
  EXPECT_EQ("Refund to cosmos1refund", pages.at(2));
}

// Empty limit field must NOT shift the affiliate into the limit slot: it
// must still take 4 screens (empty limit + separate affiliate screen).
// The old strtok tokenizer collapsed the empty field and displayed the
// affiliate ("kk") as the limit in 3 screens.
TEST(Thorchain, MemoSwapEmptyLimitDoesNotShift) {
  ThorchainMemoResult result = THORCHAIN_MEMO_UNPARSED;
  std::vector<std::string> shown =
      memoScreens("=:ETH.ETH:0xdest::kk:75", 4, &result);
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result);
  ASSERT_EQ(4u, shown.size());
  EXPECT_EQ("Confirm to 0xdest", shown[1]);
  EXPECT_EQ("Limit field empty", shown[2]);
  EXPECT_EQ("Affiliate fee 75 bps to kk", shown[3]);

  // v7.16.0's case: an omitted limit before affiliate `t` (strtok used to
  // show `t` as the limit).
  shown = memoScreens("=:ETH.ETH:0xdest::t:10", 4, &result);
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result);
  ASSERT_EQ(4u, shown.size());
  EXPECT_EQ("Limit field empty", shown[2]);
  EXPECT_EQ("Affiliate fee 10 bps to t", shown[3]);
  shown = memoScreens("=:BTC.BTC:dest::t1/t2/t3/t4/t5:10", 4, &result);
  EXPECT_EQ("Affiliate fee 10 bps each to t1/t2/t3/t4/t5", shown.at(3));
}

// v7.16.0's savers case: "+:BTC/BTC::t:10" leaves the paired address empty
// before the affiliate. A savers asset ("BTC/BTC") has no CHAIN.ASSET pair, so
// the structured parser does not claim it at all: nothing is shown under a
// label, and the caller pages the raw memo (thorchain_confirm_full_memo). It
// can therefore never show `t` as the paired address.
TEST(Thorchain, MemoSaversEmptyPairedAddressDoesNotShift) {
  ThorchainMemoResult result = THORCHAIN_MEMO_CONFIRMED;
  const std::vector<std::string> shown =
      memoScreens("+:BTC/BTC::t:10", 0, &result);
  EXPECT_EQ(THORCHAIN_MEMO_UNPARSED, result);
  EXPECT_TRUE(shown.empty());
}

TEST(Thorchain, MemoSwapNoAffiliate) {
  ASSERT_TRUE(kkconfirm_preload(3, 0));
  EXPECT_TRUE(parseMemo("SWAP:ETH.ETH:0xdest:420"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Affiliate present but fee absent: affiliate screen still shows (fee "0")
TEST(Thorchain, MemoSwapAffiliateNoFee) {
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  EXPECT_TRUE(parseMemo("SWAP:ETH.ETH:0xdest:420:kk"));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Thorchain, SwapDistinguishesOmittedEmptyAndLiteralFields) {
  struct Review {
    const char* memo;
    const char* dest;
    const char* limit;
  };
  const Review cases[] = {
      {"SWAP:ETH.ETH", "Destination field omitted", "Limit field omitted"},
      {"SWAP:ETH.ETH:self", "Confirm to self", "Limit field omitted"},
      {"SWAP:ETH.ETH:self:none", "Confirm to self", "Confirm limit none"},
      {"SWAP:ETH.ETH::", "Destination field empty", "Limit field empty"},
  };
  for (const auto& review : cases) {
    ThorchainMemoResult result = THORCHAIN_MEMO_UNPARSED;
    auto shown = memoScreens(review.memo, 3, &result);
    ASSERT_EQ(THORCHAIN_MEMO_CONFIRMED, result) << review.memo;
    ASSERT_EQ(3u, shown.size());
    EXPECT_EQ(review.dest, shown[1]);
    EXPECT_EQ(review.limit, shown[2]);
  }
}

// Rejecting a screen aborts the whole confirmation
TEST(Thorchain, MemoSwapRejectPropagates) {
  ASSERT_TRUE(kkconfirm_preload(2, 1));
  EXPECT_FALSE(parseMemo("SWAP:ETH.ETH:0xdest:420"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// ADD with a pool address: 2 screens (unchanged behavior)
TEST(Thorchain, MemoAddWithPool) {
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  EXPECT_TRUE(
      parseMemo("ADD:BTC.BTC:thor18vhdczjut44gpsy804crfhnd5nq003nz0nf20v"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// ADD without a pool address: 1 screen (unchanged behavior)
TEST(Thorchain, MemoAddWithoutPool) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(parseMemo("+:BTC.BTC"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// WITHDRAW with basis points: 1 screen (unchanged behavior)
TEST(Thorchain, MemoWithdraw) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(parseMemo("WITHDRAW:BTC.BTC:5000"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// WITHDRAW without basis points is malformed (unchanged behavior)
TEST(Thorchain, MemoWithdrawMissingBps) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("wd:BTC.BTC"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Garbage memos fall back to raw-memo confirmation
TEST(Thorchain, MemoGarbage) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("hello world"));
  EXPECT_FALSE(parseMemo("NOTATHING:ETH.ETH:0xdest"));
  EXPECT_FALSE(parseMemo(""));
  EXPECT_EQ(0, kkconfirm_drain());
}

// BTC OP_RETURN passes RAW memo bytes with no NUL and size = byte count
// (transaction.c). Every byte must survive the copy: dropping the last
// character turns affiliate "kk" into "k" — or a fee of 75 bps into 7.
// This memo's affiliate is 1 char, so the historical off-by-one would
// lose it entirely and show only 3 screens instead of 4.
TEST(Thorchain, MemoRawBytesNoNulKeepsLastChar) {
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  const char raw[] = "=:ETH.ETH:0xdest:420:k";
  EXPECT_TRUE(parseMemo(raw, sizeof(raw) - 1)); /* no NUL counted */
  EXPECT_EQ(0, kkconfirm_drain());
}

// A raw memo that fills the internal buffer's entire documented capacity
// (size == 256, the parser's own <=256 contract) must ALSO keep its last
// byte — this is the boundary the copy-length clamp missed.
TEST(Thorchain, MemoExactBufferCapacityKeepsLastChar) {
  const std::string prefix = "=:ETH.ETH:0x";
  const std::string suffix = ":420:k";  // 1-char affiliate as the last byte
  std::string memo =
      prefix + std::string(256 - prefix.size() - suffix.size(), 'd') + suffix;
  ASSERT_EQ(memo.size(), 256u);

  /* 6 presses, not 4: the 240-char destination needs 8 rows, so its screen
   * pages 3 ways (1 + 3 + 1 + 1). Every byte of the memo reaches the screen. */
  ASSERT_TRUE(kkconfirm_preload(6, 0));
  EXPECT_TRUE(parseMemo(memo.c_str(), memo.size())); /* no NUL counted */
  EXPECT_EQ(0, kkconfirm_drain());
}

// Oversized input (> 256) is rejected outright
TEST(Thorchain, MemoOversized) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("SWAP:ETH.ETH:0xdest:420", 257));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Symmetric withdraw: pool + basis points on a single screen.
TEST(Thorchain, MemoWithdrawSymmetric) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_TRUE(parseMemo("WITHDRAW:BTC.BTC:10000"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Asymmetric withdraw: the 4th field selects a SINGLE-SIDED payout asset —
// it directs money, so it gets its own screen instead of signing unseen with
// screens identical to the symmetric form.
TEST(Thorchain, MemoWithdrawAsymmetricShowsPayoutAsset) {
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  EXPECT_TRUE(parseMemo("-:BTC.BTC:10000:THOR.RUNE"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Rejecting the payout-asset screen aborts the withdrawal.
TEST(Thorchain, MemoWithdrawAsymmetricRejectPropagates) {
  ASSERT_TRUE(kkconfirm_preload(1, 1));  // approve summary, reject asset
  EXPECT_FALSE(parseMemo("wd:BTC.BTC:5000:BTC.BTC"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// More fields than any withdraw grammar defines cannot be labeled and must
// not be hidden — mirrors the SWAP (>9) and ADD (>5) caps.
TEST(Thorchain, MemoWithdrawTooManyFieldsRejected) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("WITHDRAW:BTC.BTC:10000:THOR.RUNE:extra"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// DEX-aggregator swap: aggregator addr, final token and min-out are all
// router-executed and must be shown — asset/chain + dest + limit + affiliate +
// aggregator + final + min = 7 screens (none hidden).
TEST(Thorchain, MemoSwapAggregatorShowsAllFields) {
  kkconfirm_capture_start();
  ASSERT_TRUE(kkconfirm_preload(7, 0));
  EXPECT_TRUE(parseMemo(
      "SWAP:ETH.ETH:0xdest:420:kk:75:0xaggregator:0xfinaltoken:1000"));
  const auto shown = kkconfirm_capture_finish();
  EXPECT_EQ("Intermediate min 0.0000042 ETH.ETH", shown.at(2));
  EXPECT_EQ(0, kkconfirm_drain());
}

// A '|' outbound-memo suffix (MinAmountOut|OUTBOUND_MEMO) is forwarded to the
// outbound contract and can contain ':' our split would scatter. It must be
// disclosed in full: swap header + the fully-paged raw memo = 2 screens here
// (memo < one page). Nothing falls back to blind-signing.
TEST(Thorchain, MemoSwapPipeOutboundIsFullyPaged) {
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  const char memo[] = "=:ETH.ETH:0xdest|OUT:0xfinal:1";  // ':' after the pipe
  EXPECT_TRUE(parseMemo(memo, strlen(memo)));  // no NUL in the paged bytes
  EXPECT_EQ(0, kkconfirm_drain());
}

// More fields than any swap grammar defines (>9) is structure we cannot label;
// refuse it rather than sign an undisplayed tail. Rejected before any screen.
TEST(Thorchain, MemoSwapTooManyFieldsRejected) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("SWAP:ETH.ETH:a:b:c:d:e:f:g:h"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// ADD:POOL:PAIREDADDR:AFFILIATE:FEE — affiliate + fee must not be hidden:
// add asset + pool + affiliate-fee = 3 screens.
TEST(Thorchain, MemoAddShowsAffiliateAndFee) {
  ThorchainMemoResult result = THORCHAIN_MEMO_UNPARSED;
  const std::vector<std::string> shown =
      memoScreens("ADD:BTC.BTC:thor18vhdczjut44gpsy804crfhnd5nq003nz0nf20v"
                  ":affil:50",
                  3, &result);
  EXPECT_EQ(THORCHAIN_MEMO_CONFIRMED, result);
  ASSERT_EQ(3u, shown.size());
  EXPECT_EQ("Confirm to thor18vhdczjut44gpsy804crfhnd5nq003nz0nf20v",
            shown[1]);
  EXPECT_EQ("Affiliate fee 50 bps to affil", shown[2]);
}

// ADD with more than its 5 defined fields is refused (no hidden tail).
TEST(Thorchain, MemoAddTooManyFieldsRejected) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(parseMemo("ADD:BTC.BTC:pool:affil:50:extra"));
  EXPECT_EQ(0, kkconfirm_drain());
}

static std::string memoBody() {
  std::string body;
  for (const auto& page : kkconfirm_capture_finish()) body += page;
  return body;
}

TEST(Thorchain, FullMemoShortAsciiIsOnePage) {
  const char memo[] = "=:ETH.ETH:0xdest:420:kk:75";
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thorchain_confirm_full_memo("Memo", memo, strlen(memo)));
  EXPECT_EQ(memo, memoBody());
  EXPECT_EQ(0, kkconfirm_drain());
}

// A memo too long for one screen is paged, and every byte lands on some page.
//
// The vector is a real DEX-aggregator swap memo (the 9-field grammar
// thorchain_parseConfirmMemo documents), 206 printable bytes. The pager
// measures rendered rows, so the break point is not a byte count: it fills
// three BODY_ROWS rows, which lands at 121 bytes on page 1 and the remaining
// 85 on page 2.
//
// It used to be a 67-byte '%'-and-space string carried over from the branch
// whose pager rendered a space AS a space, so word-wrap pushed the last word
// onto a fourth row and forced a second page. This pager escapes every byte
// outside 0x21..0x7e, so a space is disclosed as the four glyphs "\x20" and
// there is no word-wrap for it to exploit — that 67-byte memo now measures to
// three rows and is one page that shows all 67 bytes. Nothing is hidden by
// that, so this test needed a vector that genuinely exceeds one screen; it is
// asserting that paging happens and is complete, not that any particular
// string is two screens.
TEST(Thorchain, FullMemoLongAsciiPagesAll) {
  const char memo[] =
      "=:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7"
      ":0x41e5560054824ea6b0732e656e3ad64e20e94e45:420/1/0:kk:75"
      ":0x1111111254eeb25477b68fb85ed929f73a960582"
      ":0xdac17f958d2ee523a2206206994597c13d831ec7:100000000";
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thorchain_confirm_full_memo("Memo", memo, strlen(memo)));
  EXPECT_EQ(memo, memoBody());
  EXPECT_EQ(0, kkconfirm_drain());
}

// Rejecting any page aborts the whole disclosure (so the handler aborts
// signing). Same two-page vector as above, for the same reason.
TEST(Thorchain, FullMemoRejectPropagates) {
  const char memo[] =
      "=:ETH.USDT-0xdac17f958d2ee523a2206206994597c13d831ec7"
      ":0x41e5560054824ea6b0732e656e3ad64e20e94e45:420/1/0:kk:75"
      ":0x1111111254eeb25477b68fb85ed929f73a960582"
      ":0xdac17f958d2ee523a2206206994597c13d831ec7:100000000";
  ASSERT_TRUE(kkconfirm_preload(1, 1));  // approve page 1, reject page 2
  EXPECT_FALSE(thorchain_confirm_full_memo("Memo", memo, strlen(memo)));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Non-printable memo bytes are disclosed in complete renderer-measured hex
// pages, never hidden behind a byte-count summary.
//
// Four pages, not two: this pager spells a non-printable byte as the escape
// "\x01" — four glyphs, unambiguously not text — where the other branch
// emitted a bare two-digit "01" that a printable memo could imitate. Four
// glyphs per byte is 29 bytes to a three-row page, so 100 bytes is
// 29+29+29+13. The count went UP because each byte is disclosed more
// explicitly; do not shrink it back by shortening the escape.
TEST(Thorchain, FullMemoBinaryPagesAsHex) {
  char memo[100];
  memset(memo, 0x01, sizeof(memo));
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thorchain_confirm_full_memo("Memo", memo, sizeof(memo)));
  std::string escaped;
  for (size_t i = 0; i < sizeof(memo); ++i) escaped += "\\x01";
  EXPECT_EQ(escaped, memoBody());
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Thorchain, FullMemoEmptyShowsEmpty) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(thorchain_confirm_full_memo("Memo", "", 0));
  EXPECT_EQ("(no data)", memoBody());
  EXPECT_EQ(0, kkconfirm_drain());
}

// Renderer-aware paging must split a payload the OLED cannot fit, rather than
// trusting a byte count. This began as the 69-byte word-wrap exploit from the
// second-pass audit, where a byte-count pager called it one screen while the
// renderer pushed the final signed word onto a fourth row.
//
// That exact vector no longer pages, and the reason matters: this tree renders
// bytes through develop's confirm_byte_token(), which escapes everything
// outside 0x21..0x7e -- SPACE included -- as the four glyphs \x20. With no
// literal space left there is no word-wrap point, so the original exploit is
// closed by the escaping rather than by the pager, and the 67-byte payload now
// measures as a single page that FITS (verified: 1 screen).
//
// The payload is doubled to 134 bytes so it genuinely overflows and the pager
// is still the thing under test. Measured, not assumed: 2 pages exactly.
// If you change this vector, re-measure -- preload one screen too few and the
// test hangs instead of failing.
TEST(Confirmation, ExactLengthPagerMeasuresRenderedRows) {
  const char payload[] =
      "%%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%%"
      "%%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%%";
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  EXPECT_TRUE(confirm_bytes(ButtonRequestType_ButtonRequest_SignMessage,
                            "Signed Message", (const uint8_t*)payload,
                            strlen(payload)));
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST(Confirmation, ExactLengthPagerRejectPropagates) {
  const char payload[] =
      "%%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%%"
      "%%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%%";
  ASSERT_TRUE(kkconfirm_preload(1, 1));
  EXPECT_FALSE(confirm_bytes(ButtonRequestType_ButtonRequest_SignMessage,
                             "Signed Message", (const uint8_t*)payload,
                             strlen(payload)));
  EXPECT_EQ(0, kkconfirm_drain());
}

/* =====================================================================
 *  thor_isThorchainTx — chain-scoped router pin.
 *
 *  A THORChain deposit uses a DIFFERENT router address on every EVM chain,
 *  so the pin must match on (chain_id, address) together. Before this was
 *  chain-scoped, only Ethereum-mainnet deposits ever matched and an
 *  Avalanche deposit fell into the blind-sign gate (the AVAX->ETH bug).
 * ===================================================================== */

// Lowercase-hex 40-char router -> 20 raw bytes.
static void hex20(const char* hex, uint8_t out[20]) {
  for (int i = 0; i < 20; i++) {
    auto nib = [](char c) -> int {
      return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
    };
    out[i] = (uint8_t)((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
  }
}

static void make_deposit_msg(EthereumSignTx* msg, const uint8_t to[20],
                             const uint8_t* data, size_t data_len,
                             uint32_t chain_id, bool has_chain) {
  memset(msg, 0, sizeof(*msg));
  msg->has_to = true;
  msg->to.size = 20;
  memcpy(msg->to.bytes, to, 20);
  msg->has_data_initial_chunk = true;
  msg->data_initial_chunk.size = (pb_size_t)data_len;
  memcpy(msg->data_initial_chunk.bytes, data, data_len);
  msg->has_chain_id = has_chain;
  msg->chain_id = chain_id;
}

static const char* THOR_ETH_ROUTER = "d37bbe5744d730a1d98d8dc97c42f0ca46ad7146";
static const char* THOR_AVAX_ROUTER =
    "00dc6100103bc402d490aee3f9a5560cbd91f1d4";
static const uint8_t DEPOSIT_WITH_EXPIRY[4] = {0x44, 0xbc, 0x93, 0x7b};

TEST(Thorchain, IsThorchainTxEthRouterOnEthereum) {
  uint8_t to[20];
  hex20(THOR_ETH_ROUTER, to);
  EthereumSignTx msg;
  make_deposit_msg(&msg, to, DEPOSIT_WITH_EXPIRY, 4, 1, true);
  EXPECT_TRUE(thor_isThorchainTx(&msg));
}

TEST(Thorchain, IsThorchainTxAvaxRouterOnAvalanche) {
  uint8_t to[20];
  hex20(THOR_AVAX_ROUTER, to);
  EthereumSignTx msg;
  make_deposit_msg(&msg, to, DEPOSIT_WITH_EXPIRY, 4, 43114, true);
  EXPECT_TRUE(thor_isThorchainTx(&msg));  // the AVAX->ETH bug fix
}

// The AVAX router on the Ethereum chain (or vice versa) must NOT match — the
// pin is (chain, address) together, so a router borrowed onto the wrong chain
// can't inherit the trusted deposit UX.
TEST(Thorchain, IsThorchainTxRejectsRouterOnWrongChain) {
  uint8_t avax[20], eth[20];
  hex20(THOR_AVAX_ROUTER, avax);
  hex20(THOR_ETH_ROUTER, eth);
  EthereumSignTx msg;
  make_deposit_msg(&msg, avax, DEPOSIT_WITH_EXPIRY, 4, 1, true);
  EXPECT_FALSE(thor_isThorchainTx(&msg));  // AVAX router, ETH chain
  make_deposit_msg(&msg, eth, DEPOSIT_WITH_EXPIRY, 4, 43114, true);
  EXPECT_FALSE(thor_isThorchainTx(&msg));  // ETH router, AVAX chain
}

// A chain with no pinned THORChain router never clear-signs (falls to blind
// sign), even with a real deposit selector to some address.
TEST(Thorchain, IsThorchainTxRejectsUnpinnedChain) {
  uint8_t to[20];
  hex20(THOR_ETH_ROUTER, to);
  EthereumSignTx msg;
  make_deposit_msg(&msg, to, DEPOSIT_WITH_EXPIRY, 4, 137 /*polygon*/, true);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
}

// A tx with NO chain_id at all gets no router: ethereum.c defaults an absent
// chain_id to mainnet for hashing, but an identity pin must never be
// inherited from a default the host merely omitted.
TEST(Thorchain, IsThorchainTxRejectsMissingChainId) {
  uint8_t to[20];
  hex20(THOR_ETH_ROUTER, to);
  EthereumSignTx msg;
  make_deposit_msg(&msg, to, DEPOSIT_WITH_EXPIRY, 4, 0, false);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
}

// A random contract carrying the deposit selector must not match — this is the
// drain-vector guard the pin exists for.
TEST(Thorchain, IsThorchainTxRejectsUnpinnedAddress) {
  uint8_t to[20];
  hex20("00000000000000000000000000000000deadbeef", to);
  EthereumSignTx msg;
  make_deposit_msg(&msg, to, DEPOSIT_WITH_EXPIRY, 4, 43114, true);
  EXPECT_FALSE(thor_isThorchainTx(&msg));
}

/* =====================================================================
 *  thor_confirmThorTx on the Avalanche router — the full confirm path
 *  (router label, vault, native amount, structured memo, raw memo pages)
 *  runs for a non-mainnet deposit, and the exact-end memo bounds hold.
 * ===================================================================== */

// Assemble a canonical depositWithExpiry(address,address,uint256,string,
// uint256) calldata. declared_len overrides the ABI memo-length word so the
// adversarial case (length says more than is present) can be exercised.
static std::vector<uint8_t> build_thor_deposit(const uint8_t vault[20],
                                               const std::string& memo,
                                               uint32_t declared_len) {
  std::vector<uint8_t> d(DEPOSIT_WITH_EXPIRY, DEPOSIT_WITH_EXPIRY + 4);
  auto push_word = [&](const uint8_t* w) { d.insert(d.end(), w, w + 32); };
  auto push_u = [&](uint64_t v) {
    uint8_t w[32] = {0};
    for (int i = 0; i < 8; i++) w[31 - i] = (uint8_t)((v >> (8 * i)) & 0xff);
    push_word(w);
  };
  uint8_t vw[32] = {0};
  memcpy(vw + 12, vault, 20);
  push_word(vw);          // word0: vault
  push_u(0);              // word1: asset = native (address zero)
  push_u(1000000000ULL);  // word2: amount (router-ignored hint for native)
  push_u(0xa0);           // word3: memo offset (canonical for expiry variant)
  push_u(1893456000ULL);  // word4: expiry
  push_u(declared_len);   // word5: memo length
  d.insert(d.end(), memo.begin(), memo.end());
  while (d.size() % 32 != 4) d.push_back(0);  // pad memo to a 32-byte boundary
  return d;
}

// A 67-byte memo (longer than the once-hardcoded 64) must display in full
// through the memo screens, not silently truncate its trailing fields — on the
// AVALANCHE router, proving the whole confirm path is chain-scoped.
TEST(Thorchain, ConfirmThorTxAvaxLongMemoDecodesFully) {
  uint8_t vault[20];
  hex20("15a18266c5331ac3a7f6bc5cdf25bcc55561b4fa", vault);
  const std::string memo =
      "=:ETH.ETH:0x141D9959cAe3853b035000490C03991eB70Fc4aC:323935:keep:30";
  ASSERT_EQ(memo.size(), 67u);
  auto data = build_thor_deposit(vault, memo, (uint32_t)memo.size());

  uint8_t avax[20];
  hex20(THOR_AVAX_ROUTER, avax);
  EthereumSignTx msg;
  make_deposit_msg(&msg, avax, data.data(), data.size(), 43114, true);
  // Avalanche's RouterV6 reverts unless msg.value equals the amount word, and
  // the device refuses a deposit that can only revert.
  msg.has_value = true;
  msg.value.size = 4;
  memcpy(msg.value.bytes, "\x3b\x9a\xca\x00", 4);  // 1000000000

  // 9 screens, and the count is the evidence — see the harness contract at the
  // top of this file. Deposit path: router, Asgard vault, amount, expiry. Memo
  // parse: asset+chain, dest, limit, affiliate fee. Raw memo: one page (67
  // escaped bytes still fit BODY_ROWS, so confirm_bytes pages it once). A bare
  // kkconfirm_drain() here proved only that the call returned true: deleting
  // thorchain_confirm_full_memo() or the affiliate screen drops the count to
  // 8, which an over-budget preload silently swallows — exactly the
  // display-vs-execute regression this test is named for.
  ASSERT_TRUE(kkconfirm_preload(9, 0));
  EXPECT_TRUE(thor_confirmThorTx((uint32_t)data.size(), &msg));
  EXPECT_EQ(0, kkconfirm_drain());
}

// A memo-length word claiming more bytes than are present must be REJECTED —
// otherwise the router would execute a longer memo than the device displayed
// (display-vs-execute divergence). Fail closed -> blind-sign path.
TEST(Thorchain, ConfirmThorTxRejectsOverlongDeclaredMemo) {
  uint8_t vault[20];
  hex20("15a18266c5331ac3a7f6bc5cdf25bcc55561b4fa", vault);
  const std::string memo = "=:ETH.ETH:0xdest:0:keep:30";
  // Declare 200 bytes while only ~26 (padded to 32) are present.
  auto data = build_thor_deposit(vault, memo, 200);

  uint8_t avax[20];
  hex20(THOR_AVAX_ROUTER, avax);
  EthereumSignTx msg;
  make_deposit_msg(&msg, avax, data.data(), data.size(), 43114, true);

  msg.has_value = true;
  msg.value.size = 4;
  memcpy(msg.value.bytes, "\x3b\x9a\xca\x00", 4);
  ASSERT_EQ(nullptr, thor_depositRefusal(&msg));
  // Zero screens: the ABI memo bounds are checked before the first confirm(),
  // so budgeting 0 accepts (the sentinel pair alone) asserts the refusal shows
  // NOTHING. An over-budget preload could not tell a clean refusal apart from
  // one that had already taken the router and vault holds.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_FALSE(thor_confirmThorTx((uint32_t)data.size(), &msg));
  EXPECT_EQ(0, kkconfirm_drain());
}
