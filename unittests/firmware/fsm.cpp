extern "C" {
#include "keepkey/transport/interface.h"
#include "keepkey/board/usb.h"
#include "keepkey/board/messages.h"
#include "keepkey/board/keepkey_display.h"
#include "keepkey/board/memory.h"
#include "keepkey/board/keepkey_flash.h"
#include "pb_encode.h"
#include "trezor/crypto/sha2.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/bip39.h"
#include "trezor/crypto/curves.h"
#include "trezor/crypto/memzero.h"
#include "keepkey/firmware/authenticator.h"
#include "keepkey/firmware/ctap2.h"
#include "keepkey/firmware/ctap2/cbor.h"
#include "trezor/crypto/aes/aes.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/hmac.h"
#include "trezor/crypto/nist256p1.h"
#include "keepkey/firmware/bip85.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/ethereum.h"
#include "keepkey/firmware/ethereum_tokens.h"
#include "keepkey/firmware/ethereum_contracts/thortx.h"
#include "keepkey/firmware/eip712_stream.h"
#include "keepkey/firmware/erc7730_catalog.h"
#include "keepkey/firmware/erc7730_workflow.h"
#include "keepkey/firmware/recovery_cipher.h"
#include "keepkey/firmware/fsm.h"
#if !BITCOIN_ONLY
#include "keepkey/firmware/hive.h"
#include "keepkey/firmware/ripple.h"
#include "trezor/crypto/address.h"
#include "trezor/crypto/base58.h"
#include "trezor/crypto/cash_addr.h"
#endif
#include "keepkey/firmware/home_sm.h"
#include "keepkey/firmware/mayachain.h"
#include "keepkey/firmware/osmosis.h"
#include "keepkey/firmware/pin_sm.h"
#include "keepkey/firmware/reset.h"
#include "keepkey/firmware/txin_check.h"
#include "keepkey/firmware/signing.h"
#include "keepkey/firmware/signing_session.h"
#include "keepkey/firmware/transaction.h"
#include "keepkey/firmware/solana.h"
#include "keepkey/firmware/solana_review.h"
#include "keepkey/firmware/signed_metadata.h"
#include "keepkey/firmware/contact_book.h"
#include "keepkey/firmware/signtx_tendermint.h"
#include "keepkey/firmware/tendermint.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/rand/rng_health.h"
#include "storage.h"
#include "keepkey/firmware/thorchain.h"
#include "trezor/crypto/secp256k1.h"

bool keepkey_before_message_dispatch(MessageType msg_id);
}

#include "gtest/gtest.h"

#include <cstring>
#include <algorithm>
#include <string>
#include <functional>
#include <vector>
#include <unistd.h>

// After the C++ headers: confirm_sm.h defines an isprint() macro.
extern "C" {
#include "keepkey/board/confirm_sm.h"
}

// The shared bootstrap initializes the canvas and timer queues exactly once.
// Calling timer_init() again relinks the static runnable nodes into a cycle.
#include "test_board.h"
void kk_test_set_poll_hook(std::function<void()>);
void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);
bool kkconfirm_preload(int nYes, int nNo);
bool kkconfirm_preload_no_sentinel(int nYes, int nNo);
bool kkconfirm_answerButtonRequest(bool accept);
bool kkconfirm_waitForTiny(uint16_t id);
int kkconfirm_drain(void);
std::vector<uint16_t> kkconfirm_readResponseIds(void);
bool kkconfirm_sendTiny(uint16_t msgId, const uint8_t* payload, uint8_t len);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);
bool kkconfirm_openDebugPeer(void);
bool kkconfirm_readDebugFrame(uint8_t frame[64]);
std::vector<std::string> kkconfirm_capture_titles(void);
extern "C" void keepkey_user_activity(void);  // lib/firmware/home_sm.c

// Auto-lock reads home_clock_ms(). The real 1 ms tick would make the deadline
// checks below racy, so this binary's clock moves only when a test says so.
static uint32_t fake_clock_ms = 0;
static bool inject_button_during_clock_read = false;
static bool pending_button_interrupt = false;
static unsigned idle_clock_critical_depth = 0;
static unsigned delivered_button_interrupts = 0;

extern "C" uint32_t home_clock_ms(void) {
  if (inject_button_during_clock_read) {
    inject_button_during_clock_read = false;
    if (idle_clock_critical_depth != 0) {
      pending_button_interrupt = true;
    } else {
      ++delivered_button_interrupts;
      keepkey_user_activity();
    }
  }
  return fake_clock_ms;
}

// Model the device's interrupt mask: a physical edge remains pending until
// the complete idle-clock update finishes, rather than reentering its RMWs.
extern "C" void home_idle_clock_enter(void) { ++idle_clock_critical_depth; }
extern "C" void home_idle_clock_leave(void) {
  EXPECT_GT(idle_clock_critical_depth, 0u);
  if (idle_clock_critical_depth == 0) return;
  --idle_clock_critical_depth;
  if (idle_clock_critical_depth == 0 && pending_button_interrupt) {
    pending_button_interrupt = false;
    ++delivered_button_interrupts;
    keepkey_user_activity();
  }
}

static void advance_clock(uint32_t ms) { fake_clock_ms += ms; }

TEST(Fsm, CoinTableRetainsPredecessorPageCapacity) {
  const CoinTable response = {};
  EXPECT_EQ(24u, sizeof(response.table) / sizeof(response.table[0]));
#if !BITCOIN_ONLY
  kk_test_board_init();
  fsm_init();
  for (uint32_t count : {10u, 24u}) {
    fsm_test_clearLastFailure();
    GetCoinTable request = {};
    request.has_start = request.has_end = true;
    request.start = 0;
    request.end = count;
    fsm_msgGetCoinTable(&request);
    EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  }
#endif
}

TEST(Fsm, AuthenticatorCredentialSourceIsWipedOnEveryExit) {
  char credential[] = "site:user:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  ASSERT_EQ(LARGESEED, addAuthAccount(credential));

  for (size_t i = 0; i < sizeof(credential); ++i) {
    EXPECT_EQ('\0', credential[i]);
  }
}

TEST(Fsm, ZcashPrivacyWireSurfaceMatchesBuildVariant) {
  fsm_init();
  const MessageType inbound[] = {MessageType_MessageType_ZcashSignPCZT,
                                 MessageType_MessageType_ZcashPCZTAction,
                                 MessageType_MessageType_ZcashGetOrchardFVK,
                                 MessageType_MessageType_ZcashTransparentOutput,
                                 MessageType_MessageType_ZcashTransparentInput,
                                 MessageType_MessageType_ZcashDisplayAddress};
  const MessageType outbound[] = {
      MessageType_MessageType_ZcashPCZTActionAck,
      MessageType_MessageType_ZcashSignedPCZT,
      MessageType_MessageType_ZcashOrchardFVK,
      MessageType_MessageType_ZcashTransparentSigned,
      MessageType_MessageType_ZcashAddress,
      MessageType_MessageType_ZcashTransparentAck};
  for (MessageType type : inbound) {
    EXPECT_EQ(ZCASH_PRIVACY != 0,
              message_fields(NORMAL_MSG, type, IN_MSG) != nullptr)
        << type;
  }
  for (MessageType type : outbound) {
    EXPECT_EQ(ZCASH_PRIVACY != 0,
              message_fields(NORMAL_MSG, type, OUT_MSG) != nullptr)
        << type;
  }
}

TEST(Fsm, Bip85WireSurfaceIsPresentInBothVariants) {
  fsm_init();
  EXPECT_NE(nullptr,
            message_fields(NORMAL_MSG, MessageType_MessageType_GetBip85Mnemonic,
                           IN_MSG));
}

TEST(Fsm, Bip85PrivateDisplayRefusesDebugMemoryReads) {
  kk_test_board_init();
  fsm_init();
  DebugLinkFlashDump dump = {};
  dump.has_address = dump.has_length = true;
  dump.address = 0x20000000;
  dump.length = 32;
  bip85_set_private_display(true);
  fsm_test_clearLastFailure();
  fsm_msgDebugLinkFlashDump(&dump);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
  bip85_set_private_display(false);
}

TEST(Fsm, Bip85DerivationMatchesPublishedVectors) {
  // BIP-85 BIP-39 English vectors, m/83696968'/39'/0'/words'/0'.
  const char* root_xprv =
      "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLL"
      "HRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
  HDNode root = {};
  ASSERT_EQ(0, hdnode_deserialize_private(root_xprv, 0x0488ade4, SECP256K1_NAME,
                                          &root, nullptr));
  struct Vector {
    uint32_t words;
    const char* mnemonic;
  };
  const Vector vectors[] = {
      {12,
       "girl mad pet galaxy egg matter matrix prison refuse sense ordinary "
       "nose"},
      {18,
       "near account window bike charge season chef number sketch tomorrow "
       "excuse sniff circle vital hockey outdoor supply token"},
      {24,
       "puppy ocean match cereal symbol another shed magic wrap hammer bulb "
       "intact gadget divorce twin tonight reason outdoor destroy simple truth "
       "cigar social volcano"},
  };
  char child[256] = {};
  for (const Vector& vector : vectors) {
    ASSERT_TRUE(bip85_derive_from_root_for_test(&root, vector.words, 0, child,
                                                sizeof(child)));
    EXPECT_STREQ(vector.mnemonic, child);
  }
  ASSERT_TRUE(
      bip85_derive_from_root_for_test(&root, 12, 1, child, sizeof(child)));
  EXPECT_STRNE(vectors[0].mnemonic, child);
  ASSERT_TRUE(
      bip85_derive_from_root_for_test(&root, 12, 0, child, sizeof(child)));
  EXPECT_STREQ(vectors[0].mnemonic, child);
  EXPECT_FALSE(
      bip85_derive_from_root_for_test(&root, 15, 0, child, sizeof(child)));
  EXPECT_FALSE(bip85_derive_from_root_for_test(&root, 12, 0x80000000, child,
                                               sizeof(child)));
}

#if !BITCOIN_ONLY
static void expectSigningSessionsCleared(bool initialize) {
  HDNode node = {};
  node.curve = &secp256k1_info;

  TendermintSignTx tendermint = {};
  tendermint.has_msg_count = true;
  tendermint.msg_count = 1;
  tendermint.has_chain_id = true;
  std::strcpy(tendermint.chain_id, "chain-1");
  tendermint.has_chain_name = true;
  std::strcpy(tendermint.chain_name, "Cosmos");
  tendermint.has_denom = true;
  std::strcpy(tendermint.denom, "uatom");
  tendermint.has_message_type_prefix = true;
  std::strcpy(tendermint.message_type_prefix, "cosmos-sdk");
  ASSERT_TRUE(tendermint_signTxInit(&node, &tendermint, sizeof(tendermint),
                                    "uatom", TENDERMINT_SIGNING_GENERIC));

  OsmosisSignTx osmosis = {};
  osmosis.has_msg_count = true;
  osmosis.msg_count = 1;
  osmosis.has_chain_id = true;
  std::strcpy(osmosis.chain_id, "osmosis-1");
  ASSERT_TRUE(osmosis_signTxInit(&node, &osmosis));

  ThorchainSignTx thorchain = {};
  thorchain.has_msg_count = true;
  thorchain.msg_count = 1;
  thorchain.has_chain_id = true;
  std::strcpy(thorchain.chain_id, "thorchain-1");
  ASSERT_TRUE(thorchain_signTxInit(&node, &thorchain));

  MayachainSignTx mayachain = {};
  mayachain.has_msg_count = true;
  mayachain.msg_count = 1;
  mayachain.has_chain_id = true;
  std::strcpy(mayachain.chain_id, "mayachain-mainnet-v1");
  ASSERT_TRUE(mayachain_signTxInit(&node, &mayachain));

  ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));
  ASSERT_TRUE(osmosis_signingIsInited());
  ASSERT_TRUE(thorchain_signingIsInited());
  ASSERT_TRUE(mayachain_signingIsInited());

  if (initialize) {
    kk_test_board_init();
    fsm_init();
    fsm_msgInitialize(nullptr);
  } else {
    fsm_abort_workflows();
  }

  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));
  EXPECT_FALSE(osmosis_signingIsInited());
  EXPECT_FALSE(thorchain_signingIsInited());
  EXPECT_FALSE(mayachain_signingIsInited());
}

TEST(Fsm, AbortWorkflowsClearsEveryObservableSigningSession) {
  expectSigningSessionsCleared(false);
}

TEST(Fsm, InitializeClearsEveryObservableSigningSession) {
  expectSigningSessionsCleared(true);
}

#endif

TEST(Fsm, MissingBitcoinAckPayloadTerminatesSigning) {
  fsm_init();

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);

  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  TxAck missing = {};
  fsm_msgTxAck(&missing);
  EXPECT_FALSE(signing_is_active());

  TxAck stale = {};
  stale.has_tx = true;
  fsm_msgTxAck(&stale);
  EXPECT_FALSE(signing_is_active());
}

TEST(Fsm, AutoLockTerminatesSigningWhileWaitingAwayFromHome) {
  /* Production initializes the OLED before the main loop can auto-lock. Use
   * the firmware suite's one-time board bootstrap to mirror that precondition
   * without reinitializing and corrupting the static timer queues. */
  kk_test_board_init();

  fsm_init();
  layoutHomeForced();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  leave_home();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  EXPECT_TRUE(signing_is_active());

  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());

  /* Restore a deterministic home state for subsequent tests. */
  layoutHomeForced();
}

/* The lock path aborts signing, and signing_abort() draws the home screen,
 * which resets the idle timer. If that reset stands, the very next tick sees
 * an idle device and replaces the screensaver with the home screen. */
TEST(Fsm, AutoLockKeepsTheScreensaverAfterAbortingSigning) {
  kk_test_board_init();
  fsm_init();
  layoutHomeForced();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  leave_home();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  toggle_screensaver();
  ASSERT_FALSE(signing_is_active());
  ASSERT_EQ(SCREENSAVER, home_get_state());

  advance_clock(1000);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state())
      << "a locked device must stay on the screensaver, not wake to home";

  // ~49.7 days of further idling must not wrap the counter into "activity".
  // It holds STORAGE_MIN_SCREENSAVER_TIMEOUT + 1000 here; this brings an
  // unsaturated counter to exactly 0.
  advance_clock(UINT32_MAX - (STORAGE_MIN_SCREENSAVER_TIMEOUT + 1000) + 1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state())
      << "the idle counter wrapped and woke the locked screen";

  layoutHomeForced();
}

namespace {
void receiveEncodedMessage(MessageType type, const uint8_t* encoded,
                           size_t size) {
  uint8_t frame[64] = {'?', '#', '#'};
  frame[3] = type >> 8;
  frame[4] = type & 0xff;
  frame[5] = size >> 24;
  frame[6] = size >> 16;
  frame[7] = size >> 8;
  frame[8] = size;
  size_t sent = std::min(size, sizeof(frame) - 9);
  std::memcpy(frame + 9, encoded, sent);
  usb_test_receive(frame, sizeof(frame));
  while (sent < size) {
    std::memset(frame + 1, 0, sizeof(frame) - 1);
    const size_t chunk = std::min(size - sent, sizeof(frame) - 1);
    std::memcpy(frame + 1, encoded + sent, chunk);
    usb_test_receive(frame, sizeof(frame));
    sent += chunk;
  }
}

void receiveMessage(MessageType type, const pb_field_t* fields,
                    const void* msg) {
  uint8_t encoded[4096] = {};
  pb_ostream_t stream = pb_ostream_from_buffer(encoded, sizeof(encoded));
  ASSERT_TRUE(pb_encode(&stream, fields, msg));
  receiveEncodedMessage(type, encoded, stream.bytes_written);
}

// firmware-unit never maps emulated flash; tests whose handlers commit storage
// borrow a zeroed image for their duration.
struct ScopedFlash {
  std::vector<uint8_t> bytes = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = emulator_flash_base;
  ScopedFlash() {
    emulator_flash_base = bytes.data();
    storage_init();
  }
  ~ScopedFlash() {
    storage_reset();
    emulator_flash_base = previous;
  }
};

// GetPublicKey accepts the same InputScriptType enum as GetAddress. BIP-86
// uses an ordinary xpub/tpub containing the untweaked account public node.
TEST(Fsm, TaprootPublicKeyExportsTheStandardAccountNode) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic,
              "abandon abandon abandon abandon abandon abandon abandon "
              "abandon abandon abandon abandon about");
  storage_loadDevice(&load);
  storage_commit();

  for (const char* coin : {"Bitcoin", "Testnet"}) {
    GetPublicKey get = {};
    get.has_coin_name = true;
    std::strcpy(get.coin_name, coin);
    get.address_n_count = 3;
    get.address_n[0] = 0x80000000u | 86;
    get.address_n[1] = 0x80000000u | (std::strcmp(coin, "Testnet") == 0);
    get.address_n[2] = 0x80000000u;
    get.has_script_type = true;
    get.script_type = InputScriptType_SPENDADDRESS;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                   &get);
    ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());
    size_t arena_size = 0;
    const PublicKey control = *reinterpret_cast<const PublicKey*>(
        fsm_test_responseArena(&arena_size));
    ASSERT_TRUE(control.has_xpub);
    ASSERT_FALSE(control.node.has_private_key);
    ASSERT_EQ(33u, control.node.public_key.size);
    if (std::strcmp(coin, "Bitcoin") == 0) {
      // Published BIP-86 account-0 xpub for the mnemonic above.
      EXPECT_STREQ(
          "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoG"
          "Vky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ",
          control.xpub);
    } else {
      ASSERT_EQ(0, std::strncmp(control.xpub, "tpub", 4));
    }

    get.script_type = InputScriptType_SPENDTAPROOT;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                   &get);
    ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());
    const PublicKey* result =
        reinterpret_cast<const PublicKey*>(fsm_test_responseArena(&arena_size));
    ASSERT_TRUE(result->has_xpub);
    EXPECT_STREQ(control.xpub, result->xpub);
    EXPECT_FALSE(result->node.has_private_key);
    EXPECT_EQ(0,
              std::memcmp(&control.node, &result->node, sizeof(control.node)));
    EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  }
}

#if !BITCOIN_ONLY
TEST(Fsm, TaprootPublicKeyRefusesCoinsWithoutTaproot) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();
  GetPublicKey get = {};
  get.has_coin_name = true;
  std::strcpy(get.coin_name, "Litecoin");
  get.address_n_count = 3;
  get.address_n[0] = 0x80000000u | 86;
  get.address_n[1] = 0x80000000u | 2;
  get.address_n[2] = 0x80000000u;
  get.has_script_type = true;
  get.script_type = InputScriptType_SPENDTAPROOT;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                 &get);
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_TRUE(fsm_test_derivedNodeIsZero());
}
#endif

// Groestlcoin left the coin table in 7.17. Every coin_name handler must answer
// a clean Failure, never fall back to Bitcoin, and the curve is gone too.
TEST(Fsm, RetiredGroestlcoinIsRefusedByEveryCoinHandler) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();
  const uint32_t path[] = {0x80000000u | 44, 0x80000000u | 17, 0x80000000u, 0,
                           0};

  for (const char* name : {"Groestlcoin", "GRS Testnet"}) {
    SCOPED_TRACE(name);

    GetAddress address = {};
    address.has_coin_name = true;
    std::strcpy(address.coin_name, name);
    std::memcpy(address.address_n, path, sizeof(path));
    address.address_n_count = 5;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_GetAddress, GetAddress_fields,
                   &address);
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid coin name", fsm_test_lastFailureMessage());
    EXPECT_TRUE(fsm_test_derivedNodeIsZero());

    GetPublicKey pub = {};
    pub.has_coin_name = true;
    std::strcpy(pub.coin_name, name);
    std::memcpy(pub.address_n, path, 3 * sizeof(path[0]));
    pub.address_n_count = 3;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                   &pub);
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid coin name", fsm_test_lastFailureMessage());

    SignTx sign = {};
    sign.has_coin_name = true;
    std::strcpy(sign.coin_name, name);
    sign.inputs_count = 1;
    sign.outputs_count = 1;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_SignTx, SignTx_fields, &sign);
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid coin name", fsm_test_lastFailureMessage());
    EXPECT_FALSE(signing_is_active());

    SignMessage sm = {};
    sm.has_coin_name = true;
    std::strcpy(sm.coin_name, name);
    std::memcpy(sm.address_n, path, sizeof(path));
    sm.address_n_count = 5;
    sm.message.size = 5;
    std::memcpy(sm.message.bytes, "hello", 5);
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_SignMessage, SignMessage_fields,
                   &sm);
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid coin name", fsm_test_lastFailureMessage());

    VerifyMessage vm = {};
    vm.has_coin_name = true;
    std::strcpy(vm.coin_name, name);
    vm.has_address = true;
    std::strcpy(vm.address, "FtM4zAn9aVYgHgxmamWBgWPyZsb6RhvkA9");
    vm.has_message = true;
    vm.message.size = 5;
    std::memcpy(vm.message.bytes, "hello", 5);
    vm.has_signature = true;
    vm.signature.size = 65;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_VerifyMessage, VerifyMessage_fields,
                   &vm);
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid coin name", fsm_test_lastFailureMessage());
  }

  // Asking for the Groestl curve by name under Bitcoin is refused as well.
  GetPublicKey curve = {};
  curve.has_coin_name = true;
  std::strcpy(curve.coin_name, "Bitcoin");
  std::memcpy(curve.address_n, path, 3 * sizeof(path[0]));
  curve.address_n_count = 3;
  curve.has_ecdsa_curve_name = true;
  std::strcpy(curve.ecdsa_curve_name, "secp256k1-groestl");
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                 &curve);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_STREQ("Unknown ecdsa curve", fsm_test_lastFailureMessage());
  EXPECT_TRUE(fsm_test_derivedNodeIsZero());
}

LoadDevice allLoad() {
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  return load;
}

// The "all" wallet, signing idle, minimum auto-lock delay.
void loadAllWallet() {
  signing_abort();
  LoadDevice load = allLoad();
  storage_loadDevice(&load);
  storage_commit();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
}

// Boot from a future-format sector, using the real loader rather than a test
// setter for either lock flag. Every refusal below traverses the USB decoder.
class IncompatibleStorage : public ::testing::TestWithParam<uint32_t> {
 protected:
  std::vector<uint8_t> bytes = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  std::vector<uint8_t> original;
  uint8_t* previous = nullptr;

  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    previous = emulator_flash_base;
    emulator_flash_base = bytes.data();
    storage_wipe();  // Clear state left by another test, in this scratch image.
    auto* sector =
        reinterpret_cast<uint8_t*>(flash_write_helper(FLASH_STORAGE1));
    std::memset(sector, 0xa7, FLASH_STORAGE_LEN);
    std::memcpy(sector, "stor", 4);
    for (size_t i = 0; i < 4; ++i) sector[44 + i] = GetParam() >> (8 * i);
    original = bytes;
    storage_init();
    ASSERT_EQ(GetParam() < STORAGE_VERSION_BTC_ONLY_BASE,
              storage_isFirmwareTooOld());
    ASSERT_EQ(GetParam() >= STORAGE_VERSION_BTC_ONLY_BASE,
              storage_isBitcoinOnlyLocked());
    ASSERT_EQ(BITCOIN_ONLY && GetParam() >= STORAGE_VERSION_BTC_ONLY_BASE,
              storage_isBitcoinOnlyTooNew());
    ASSERT_FALSE(storage_isInitialized());
    ExpectUntouched();
  }

  void TearDown() override {
    setup_abort();
    storage_wipe();
    storage_reset();
    session_clear(true);
    emulator_flash_base = previous;
  }

  void ExpectUntouched() {
    EXPECT_EQ(0, std::memcmp(original.data(), bytes.data(), bytes.size()));
    EXPECT_FALSE(storage_isInitialized());
    EXPECT_FALSE(setup_isArmed());
    EXPECT_FALSE(storage_hasPin());
    EXPECT_FALSE(storage_hasWipeCode());
    EXPECT_EQ(nullptr, storage_getLabel());
    EXPECT_FALSE(storage_getPassphraseProtected());
    EXPECT_FALSE(storage_isPolicyEnabled("Experimental"));
  }

  // Expected guidance follows from the image and build, not from the flags
  // under test. Only a foreign bitcoin-only wallet may be recoverable by
  // nothing but a wipe; a too-new bitcoin-only wallet needs an upgrade.
  bool NormalBandTooNew() const {
    return GetParam() < STORAGE_VERSION_BTC_ONLY_BASE;
  }
  bool BitcoinOnlyTooNew() const {
    return BITCOIN_ONLY && GetParam() >= STORAGE_VERSION_BTC_ONLY_BASE;
  }

  void ExpectRecoverByUpgrade() {
    EXPECT_STREQ(
        "Storage needs newer firmware. Upgrade firmware to recover this "
        "wallet.",
        fsm_test_lastFailureMessage());
    EXPECT_EQ(nullptr, std::strstr(fsm_test_lastFailureMessage(), "Wipe"));
  }

  void ExpectWriteRefusalMessage() {
    if (NormalBandTooNew()) {
      EXPECT_STREQ(
          "Storage needs newer firmware. Upgrade firmware or use Wipe first.",
          fsm_test_lastFailureMessage());
    } else if (BitcoinOnlyTooNew()) {
      ExpectRecoverByUpgrade();
    } else {
      EXPECT_STREQ("Bitcoin-only wallet present. Use Wipe first.",
                   fsm_test_lastFailureMessage());
    }
  }

  // Continuations have no storage guard of their own: with every ceremony
  // start refused, nothing is armed and they fail as out-of-sequence.
  void ExpectRejected(MessageType type, const pb_field_t* fields,
                      const void* msg, const char* unarmed = nullptr) {
    // A deliberately unused Yes proves refusal happened before user work.
    // The trailing No also makes the old vulnerable handler terminate safely.
    ASSERT_TRUE(kkconfirm_preload(1, 0));
    fsm_test_clearLastFailure();
    receiveMessage(type, fields, msg);
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    if (unarmed) {
      EXPECT_STREQ(unarmed, fsm_test_lastFailureMessage());
    } else {
      ExpectWriteRefusalMessage();
    }
    EXPECT_EQ(2, kkconfirm_drain());
    ExpectUntouched();
    // Isolate the next entry path even in a negative-control build where this
    // request changed the RAM shadow or armed a ceremony before failing.
    setup_abort();
    storage_init();
  }

  void ConfirmWipe() {
    ASSERT_TRUE(kkconfirm_preload(1, 0));
    fsm_test_clearLastFailure();
    WipeDevice wipe = {};
    receiveMessage(MessageType_MessageType_WipeDevice, WipeDevice_fields,
                   &wipe);
    ASSERT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
    ASSERT_EQ(0, kkconfirm_drain());
    ASSERT_FALSE(storage_isFirmwareTooOld());
    ASSERT_FALSE(storage_isBitcoinOnlyLocked());
    ASSERT_FALSE(storage_isBitcoinOnlyTooNew());
    ASSERT_FALSE(storage_isInitialized());
    EXPECT_NE(0, std::memcmp(original.data(), bytes.data(), bytes.size()));
  }
};

TEST_P(IncompatibleStorage, CreationRefusesBeforeStagingOrConfirmation) {
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  // Load/Reset preserve the established Failure_Other for bitcoin-only locks.
  if (storage_isBitcoinOnlyLocked()) {
    for (MessageType type : {MessageType_MessageType_LoadDevice,
                             MessageType_MessageType_ResetDevice}) {
      ASSERT_TRUE(kkconfirm_preload(1, 0));
      fsm_test_clearLastFailure();
      if (type == MessageType_MessageType_LoadDevice) {
        receiveMessage(type, LoadDevice_fields, &load);
      } else {
        ResetDevice reset = {};
        receiveMessage(type, ResetDevice_fields, &reset);
      }
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      if (BitcoinOnlyTooNew()) {
        ExpectRecoverByUpgrade();
      } else {
        EXPECT_STREQ(
            "Device holds a bitcoin-only wallet. Wipe the device to use "
            "multi-chain firmware.",
            fsm_test_lastFailureMessage());
      }
      EXPECT_EQ(2, kkconfirm_drain());
      ExpectUntouched();
    }
  } else {
    ExpectRejected(MessageType_MessageType_LoadDevice, LoadDevice_fields,
                   &load);
    ResetDevice reset = {};
    ExpectRejected(MessageType_MessageType_ResetDevice, ResetDevice_fields,
                   &reset);
  }
  RecoveryDevice recovery = {};
  recovery.has_word_count = true;
  recovery.word_count = 12;
  ExpectRejected(MessageType_MessageType_RecoveryDevice, RecoveryDevice_fields,
                 &recovery);

  EntropyAck entropy = {};
  entropy.has_entropy = true;
  entropy.entropy.size = 32;
  ExpectRejected(MessageType_MessageType_EntropyAck, EntropyAck_fields,
                 &entropy, "Not in Reset mode");
  CharacterAck character = {};
  character.has_done = character.done = true;
  ExpectRejected(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                 &character, "Not in Recovery mode");
}

TEST_P(IncompatibleStorage, SettingsRefuseBeforeMutationOrConfirmation) {
  ChangePin pin = {};
  pin.has_remove = pin.remove = true;
  ExpectRejected(MessageType_MessageType_ChangePin, ChangePin_fields, &pin);
  ChangeWipeCode wipe_code = {};
  wipe_code.has_remove = wipe_code.remove = true;
  ExpectRejected(MessageType_MessageType_ChangeWipeCode, ChangeWipeCode_fields,
                 &wipe_code);

  ApplySettings settings = {};
  settings.has_label = true;
  std::strcpy(settings.label, "must not be staged");
  ExpectRejected(MessageType_MessageType_ApplySettings, ApplySettings_fields,
                 &settings);
  ApplyPolicies policies = {};
  policies.policy_count = 1;
  policies.policy[0].has_policy_name = policies.policy[0].has_enabled = true;
  policies.policy[0].enabled = true;
  std::strcpy(policies.policy[0].policy_name, "Experimental");
  ExpectRejected(MessageType_MessageType_ApplyPolicies, ApplyPolicies_fields,
                 &policies);
}

TEST_P(IncompatibleStorage, AuthenticatorCommandsCannotBypassWriteRefusal) {
  for (const char* command : {"\x15"
                              "initializeAuth:site:user:AAAAAAAA",
                              "\x16"
                              "generateOTPFrom:site:user:0:30",
                              "\x17"
                              "getAccount:0",
                              "\x18"
                              "removeAccount:site:user",
                              "\x19"
                              "wipeAuthdata:"}) {
    SCOPED_TRACE(command);
    Ping ping = {};
    ping.has_message = true;
    std::strcpy(ping.message, command);
    ExpectRejected(MessageType_MessageType_Ping, Ping_fields, &ping);
  }
}

TEST_P(IncompatibleStorage, ReadOnlyRequestsAndCancelledWipePreserveLock) {
  Ping ping = {};
  ping.has_message = true;
  std::strcpy(ping.message, "ordinary ping");
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  Initialize initialize = {};
  receiveMessage(MessageType_MessageType_Initialize, Initialize_fields,
                 &initialize);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  ExpectUntouched();

  RecoveryDevice recovery = {};
  recovery.has_dry_run = recovery.dry_run = true;
  receiveMessage(MessageType_MessageType_RecoveryDevice, RecoveryDevice_fields,
                 &recovery);
  EXPECT_EQ(FailureType_Failure_NotInitialized, fsm_test_lastFailureCode());
  ExpectUntouched();
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  WipeDevice wipe = {};
  receiveMessage(MessageType_MessageType_WipeDevice, WipeDevice_fields, &wipe);
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain());
  storage_init();
  EXPECT_EQ(GetParam() < STORAGE_VERSION_BTC_ONLY_BASE,
            storage_isFirmwareTooOld());
  EXPECT_EQ(GetParam() >= STORAGE_VERSION_BTC_ONLY_BASE,
            storage_isBitcoinOnlyLocked());
  EXPECT_EQ(BITCOIN_ONLY && GetParam() >= STORAGE_VERSION_BTC_ONLY_BASE,
            storage_isBitcoinOnlyTooNew());
  ExpectUntouched();
}

// A reinitialized emulator (libkkemu, test fixtures) can load a different
// flash image without a wipe. The previous image's locks must not follow it.
TEST_P(IncompatibleStorage, ReinitializingOnFreshFlashClearsIncompatibleLocks) {
  std::fill(bytes.begin(), bytes.end(), 0xff);
  storage_init();
  EXPECT_FALSE(storage_isFirmwareTooOld());
  EXPECT_FALSE(storage_isBitcoinOnlyLocked());
  EXPECT_FALSE(storage_isBitcoinOnlyTooNew());

  ASSERT_TRUE(kkconfirm_preload(1, 0));
  fsm_test_clearLastFailure();
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  receiveMessage(MessageType_MessageType_LoadDevice, LoadDevice_fields, &load);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  ASSERT_EQ(0, kkconfirm_drain());
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
}

TEST_P(IncompatibleStorage, ConfirmedWipeAllowsPersistentLoadAndSettings) {
  ConfirmWipe();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  receiveMessage(MessageType_MessageType_LoadDevice, LoadDevice_fields, &load);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  ASSERT_EQ(0, kkconfirm_drain());
  ASSERT_TRUE(storage_isInitialized());

  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ApplySettings settings = {};
  settings.has_label = true;
  std::strcpy(settings.label, "persist after wipe");
  receiveMessage(MessageType_MessageType_ApplySettings, ApplySettings_fields,
                 &settings);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  ASSERT_EQ(0, kkconfirm_drain());
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_STREQ("persist after wipe", storage_getLabel());
  EXPECT_FALSE(storage_isFirmwareTooOld());
  EXPECT_FALSE(storage_isBitcoinOnlyLocked());
  EXPECT_FALSE(storage_isBitcoinOnlyTooNew());
}

TEST_P(IncompatibleStorage, ConfirmedWipeAllowsResetAndRecoveryStarts) {
  ConfirmWipe();
  ResetDevice reset = {};
  receiveMessage(MessageType_MessageType_ResetDevice, ResetDevice_fields,
                 &reset);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  EXPECT_TRUE(setup_isArmedAs(SETUP_RESET));
  Cancel cancel = {};
  receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
  ASSERT_FALSE(setup_isArmed());

  ASSERT_TRUE(kkconfirm_preload(1, 0));
  fsm_test_clearLastFailure();
  RecoveryDevice recovery = {};
  recovery.has_word_count = true;
  recovery.word_count = 12;
  receiveMessage(MessageType_MessageType_RecoveryDevice, RecoveryDevice_fields,
                 &recovery);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
  EXPECT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  EXPECT_EQ(0, kkconfirm_drain());
  receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
  EXPECT_FALSE(setup_isArmed());
  EXPECT_FALSE(storage_isInitialized());
}

INSTANTIATE_TEST_CASE_P(
    FutureFormats, IncompatibleStorage,
    ::testing::Values(uint32_t(STORAGE_VERSION + 1),
                      uint32_t(STORAGE_VERSION_BTC_ONLY_BASE - 1),
#if !BITCOIN_ONLY
                      uint32_t(STORAGE_VERSION_BTC_ONLY),
#endif
                      uint32_t(STORAGE_VERSION_BTC_ONLY + 1), UINT32_MAX));

class AutoLockProgress : public ::testing::Test {
 protected:
  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    setup_abort();
    layoutHomeForced();
    storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
    keepkey_user_activity();  // the press that approved the SignTx
    SignTx start = {};
    start.inputs_count = start.outputs_count = 1;
    HDNode root = {};
    const uint8_t seed[32] = {1};
    ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
    signing_init(&start, coinByName("Bitcoin"), &root);
    ASSERT_TRUE(signing_is_active());
    leave_home();
  }
  void TearDown() override {
    fsm_abort_workflows();
    setup_abort();
  }
};

// Observe each published request and reply at the USB polling boundary on
// the firmware thread. No background reader may race the matrix shuffle/wipe.
struct PinResponder {
  std::string pin;
  std::vector<std::string> subsequent_pins;
  bool pending = false;
  int answers = 0;
  int polls = 0;
  bool watchdog = false;
  bool approve_confirmation;
  int confirmations = 0;
  explicit PinResponder(const char* value, bool approve = false)
      : pin(value), approve_confirmation(approve) {
    kk_test_set_message_hook([this](MessageType id, const void*) {
      if (id == MessageType_MessageType_PinMatrixRequest) pending = true;
      if (id == MessageType_MessageType_ButtonRequest && approve_confirmation) {
        ++confirmations;
        static const uint8_t yes[] = {0x08, 0x01};
        EXPECT_TRUE(
            kkconfirm_sendTiny(MessageType_MessageType_ButtonAck, nullptr, 0));
        EXPECT_TRUE(kkconfirm_sendTiny(
            MessageType_MessageType_DebugLinkDecision, yes, 2));
      }
    });
    kk_test_set_poll_hook([this] {
      if (++polls > 10000) {
        watchdog = true;
        Cancel cancel = {};
        receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
        return;
      }
      if (!pending) return;
      pending = false;
      if (answers > 0 && size_t(answers) <= subsequent_pins.size())
        pin = subsequent_pins[answers - 1];
      const std::string matrix = get_pin_matrix();
      PinMatrixAck ack = {};
      for (size_t i = 0; i < pin.size(); ++i) {
        const auto pos = matrix.find(pin[i]);
        EXPECT_NE(std::string::npos, pos);
        if (pos == std::string::npos) {
          watchdog = true;
          Cancel cancel = {};
          receiveMessage(MessageType_MessageType_Cancel, Cancel_fields,
                         &cancel);
          return;
        }
        ack.pin[i] = '1' + pos;
      }
      ++answers;
      receiveMessage(MessageType_MessageType_PinMatrixAck, PinMatrixAck_fields,
                     &ack);
    });
  }
  void finish(int expected, int expected_confirmations = -1) {
    kk_test_set_poll_hook({});
    kk_test_set_message_hook({});
    EXPECT_EQ(expected, answers);
    EXPECT_EQ(expected_confirmations >= 0 ? expected_confirmations
              : approve_confirmation      ? 1
                                          : 0,
              confirmations);
    EXPECT_FALSE(watchdog);
  }
  ~PinResponder() {
    kk_test_set_poll_hook({});
    kk_test_set_message_hook({});
  }
};

TEST(Fsm, DuressPinEnrollmentAndWipe) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_setMnemonic("all all all all all all all all all all all all");
  storage_setPin("1234");
  storage_commit();
  auto expect_private = [] {
    fsm_msgGetFeatures(nullptr);
    size_t size = 0;
    const auto* features =
        reinterpret_cast<const Features*>(fsm_test_responseArena(&size));
    ASSERT_GE(size, sizeof(*features));
    EXPECT_FALSE(features->has_wipe_code_protection);
  };
  expect_private();
  ChangeWipeCode change = {};
  for (const char* candidate : {"1234", "4321"}) {
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    PinResponder host("1234", true);
    host.subsequent_pins = {candidate, candidate};
    receiveMessage(MessageType_MessageType_ChangeWipeCode,
                   ChangeWipeCode_fields, &change);
    host.finish(3);
    EXPECT_EQ(std::string(candidate) != "1234", storage_hasWipeCode());
  }
  storage_init();
  expect_private();
  ASSERT_TRUE(storage_hasWipeCode());
  Ping ping = {};
  ping.has_pin_protection = ping.pin_protection = true;
  for (const char* pin : {"7777", "1234", "4321"}) {
    session_clear(true);
    PinResponder host(pin);
    receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
    host.finish(1);
    EXPECT_EQ(std::string(pin) != "4321", storage_isInitialized());
  }
  storage_init();
  EXPECT_FALSE(storage_hasPin());
  EXPECT_FALSE(storage_isInitialized());
  EXPECT_FALSE(storage_hasWipeCode());
}

TEST(Fsm, DuressPinClearRequiresApprovalAndPinInBothStates) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_setMnemonic("all all all all all all all all all all all all");
  storage_setPin("1234");
  storage_setWipeCode("4321");
  storage_commit();
  ChangeWipeCode clear = {};
  clear.has_remove = clear.remove = true;
  for (int attempt = 0; attempt < 3; ++attempt) {
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    PinResponder host(attempt == 0 ? "1111" : "1234", true);
    receiveMessage(MessageType_MessageType_ChangeWipeCode,
                   ChangeWipeCode_fields, &clear);
    host.finish(1);
    storage_init();
    EXPECT_EQ(attempt == 0, storage_hasWipeCode());
    EXPECT_TRUE(storage_isInitialized());
  }
}

// An empty device can hold a PIN, but a duress PIN there guards nothing.
TEST(Fsm, DuressPinNeedsAWallet) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_setPin("1234");
  storage_commit();
  ASSERT_FALSE(storage_isInitialized());
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  PinResponder host("1234", true);
  host.subsequent_pins = {"4321", "4321"};
  ChangeWipeCode change = {};
  receiveMessage(MessageType_MessageType_ChangeWipeCode, ChangeWipeCode_fields,
                 &change);
  host.finish(0, 0);
  EXPECT_EQ(FailureType_Failure_NotInitialized, fsm_test_lastFailureCode());
  EXPECT_FALSE(storage_hasWipeCode());
}

// Earlier 7.17 builds let an empty device hold a duress PIN. Setup must not
// carry it into the new wallet, where it could equal the PIN just chosen.
TEST(Fsm, SetupDropsADuressPinFromBeforeSetup) {
  kk_test_board_init();
  fsm_init();
  for (const char* pin : {"4321", ""}) {
    SCOPED_TRACE(pin);
    ScopedFlash flash;
    storage_setPin("1234");
    storage_setWipeCode("4321");
    storage_commit();
    ASSERT_FALSE(storage_isInitialized());
    ASSERT_TRUE(storage_hasWipeCode());

    setup_abort();
    ASSERT_TRUE(setup_stage(false, "english", "new", 0, 0, false));
    {
      PinResponder host(pin);
      host.subsequent_pins = {pin};
      ASSERT_TRUE(setup_stagePin(*pin != '\0'));
      host.finish(*pin ? 2 : 0);
    }
    setup_arm(SETUP_RECOVERY);
    ASSERT_TRUE(setup_commit(SETUP_RECOVERY,
                             "all all all all all all all all all all all all",
                             /*imported=*/false));
    storage_init();
    EXPECT_TRUE(storage_isInitialized());
    EXPECT_EQ(*pin != '\0', storage_hasPin());
    EXPECT_FALSE(storage_hasWipeCode());
    if (!*pin) continue;

    // The new PIN unlocks the new wallet; it does not erase it.
    session_clear(true);
    PinResponder host(pin);
    Ping ping = {};
    ping.has_pin_protection = ping.pin_protection = true;
    receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
    host.finish(1);
    EXPECT_TRUE(storage_isInitialized());
  }
}

TEST(Fsm, DuressPinInterruptedEraseRecoversBeforeWalletSelection) {
  kk_test_board_init();
  fsm_init();
  // Snapshots of flash at the write boundary and during each sector erase.
  constexpr char intent[] = "KK-DURESS-WIPE1";
  for (unsigned phase = 0; phase < 5; ++phase) {
    SCOPED_TRACE(phase);
    ScopedFlash flash;
    storage_setMnemonic("all all all all all all all all all all all all");
    storage_setPin("1234");
    storage_commit();
    const Allocation active = storage_getLocation();
    const Allocation marker = next_storage(active);
    const Allocation journal = next_storage(marker);
    auto bytes = [](Allocation sector) {
      return reinterpret_cast<uint8_t*>(flash_write_helper(sector));
    };
    std::memcpy(bytes(journal) + STORAGE_SECTOR_LEN - sizeof(intent), intent,
                phase == 0 ? sizeof(intent) / 2 : sizeof(intent));
    if (phase == 2) std::memset(bytes(active), 0xff, STORAGE_SECTOR_LEN / 2);
    if (phase >= 3) {
      std::memset(bytes(active), 0xff, STORAGE_SECTOR_LEN);
      std::memset(bytes(marker), 0xff, STORAGE_SECTOR_LEN / 2);
    }
    if (phase == 4) {
      std::memset(bytes(marker), 0xff, STORAGE_SECTOR_LEN);
      std::memset(bytes(journal) + STORAGE_SECTOR_LEN - 4, 0xff, 4);
    }
    for (int boot = 0; boot < 2; ++boot) {
      storage_init();
      EXPECT_EQ(phase == 0, storage_hasPin());
      EXPECT_EQ(phase == 0, storage_isInitialized());
    }
  }
}

class PinFailureLimit : public ::testing::Test {
 protected:
  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    timer_set_poll_driven(true);
  }
  void TearDown() override { timer_set_poll_driven(false); }
  void seed() {
    storage_setMnemonic("all all all all all all all all all all all all");
    storage_setPin("1234");
    storage_commit();
  }
  void configure(unsigned limit, const char* pin = "1234") {
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    // Reauthenticating on the last try asks for the button once more.
    const int confirms = storage_pinAttemptsRemaining() == 1 ? 2 : 1;
    PinResponder host(pin, true);
    SetPinFailureLimit request = {};
    request.attempts = limit;
    receiveMessage(MessageType_MessageType_SetPinFailureLimit,
                   SetPinFailureLimit_fields, &request);
    host.finish(1, confirms);
  }
  // `press` answers the button confirm that guards the last attempt.
  void enter(const char* pin, bool press = true) {
    session_clear(true);
    const bool last = storage_pinAttemptsRemaining() == 1;
    PinResponder host(pin, press);
    Ping ping = {};
    ping.has_pin_protection = ping.pin_protection = true;
    receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
    host.finish(last && !press ? 0 : 1, last && press ? 1 : 0);
  }
};

TEST_F(PinFailureLimit, LockedFeaturesIdenticalAcrossLimitsAndWrongEntries) {
  ScopedFlash flash;
  seed();
  // The stored count must be independent of the limit. When the protocol
  // exposes it, compare every other field across limits and wrong entries.
  auto features = [](uint32_t failures) {
    fsm_msgGetFeatures(nullptr);
    size_t size = 0;
    Features response;
    memcpy(&response, fsm_test_responseArena(&size), sizeof(response));
    EXPECT_EQ(failures, storage_getPinFails());
#ifdef Features_pin_failures_tag
    EXPECT_TRUE(response.has_pin_failures);
    EXPECT_EQ(failures, response.pin_failures);
    response.has_pin_failures = false;
    response.pin_failures = 0;
#endif
    std::vector<uint8_t> bytes(Features_size);
    pb_ostream_t stream = pb_ostream_from_buffer(bytes.data(), bytes.size());
    EXPECT_TRUE(pb_encode(&stream, Features_fields, &response));
    bytes.resize(stream.bytes_written);
    return bytes;
  };
  storage_init();
  const auto baseline = features(0);
  for (unsigned limit : {0u, 2u, PIN_FAILURE_LIMIT_MAX}) {
    configure(limit);
    storage_init();
    EXPECT_EQ(baseline, features(0));
    enter("5555");
    EXPECT_EQ(FailureType_Failure_PinInvalid, fsm_test_lastFailureCode());
    EXPECT_EQ(baseline, features(1));
  }
}

TEST_F(PinFailureLimit, CancelledPinAndInvalidLimitLeavePolicyIntact) {
  ScopedFlash flash;
  seed();
  configure(1);
  storage_init();
  SetPinFailureLimit bad = {};
  bad.attempts = PIN_FAILURE_LIMIT_MAX + 1;
  receiveMessage(MessageType_MessageType_SetPinFailureLimit,
                 SetPinFailureLimit_fields, &bad);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));
  Ping ping = {};
  ping.has_pin_protection = ping.pin_protection = true;
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  EXPECT_EQ(FailureType_Failure_PinCancelled, fsm_test_lastFailureCode());
  EXPECT_TRUE(storage_isInitialized());
  storage_init();
  enter("5555");
  EXPECT_FALSE(storage_isInitialized());
}

TEST_F(PinFailureLimit, CorrectPinAtBoundaryResetsVerifiedFailures) {
  ScopedFlash flash;
  seed();
  configure(2);
  EXPECT_EQ(2u, storage_pinAttemptsRemaining());
  EXPECT_FALSE(storage_hasWipeCode());
  enter("5555");
  storage_init();
  EXPECT_EQ(1u, storage_pinAttemptsRemaining());
  enter("1234");
  EXPECT_EQ(2u, storage_pinAttemptsRemaining());
  EXPECT_TRUE(storage_isInitialized());
  storage_init();
  // Power loss after precharging the existing backoff counter but before
  // checking a submitted PIN cannot consume a verified failure.
  storage_increasePinFails();
  storage_init();
  enter("5555");
  EXPECT_TRUE(storage_isInitialized());
  storage_init();
  enter("5555");
  EXPECT_FALSE(storage_isInitialized());
  storage_init();
  EXPECT_EQ(0u, storage_pinAttemptsRemaining());
  EXPECT_FALSE(storage_hasPin());
  EXPECT_FALSE(storage_isInitialized());
}

// A PIN attempt is a host message. Without the button, the attempt that would
// erase the wallet is never taken, however often the host asks.
TEST_F(PinFailureLimit, LastAttemptNeedsTheButton) {
  ScopedFlash flash;
  seed();
  configure(2);
  enter("5555", false);  // not the last attempt: no button involved
  EXPECT_EQ(FailureType_Failure_PinInvalid, fsm_test_lastFailureCode());
  EXPECT_EQ(1u, storage_pinAttemptsRemaining());
  for (int i = 0; i < 3; ++i) {
    ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 1));
    enter("5555", false);
    EXPECT_EQ(FailureType_Failure_PinCancelled, fsm_test_lastFailureCode());
    EXPECT_EQ(1u, storage_pinAttemptsRemaining());
    EXPECT_TRUE(storage_isInitialized());
  }
  enter("5555");
  EXPECT_FALSE(storage_isInitialized());
}

TEST_F(PinFailureLimit,
       RemovalDisclosesBothEraseSettingsAndNeedsApprovalAndPin) {
  for (bool duress : {false, true}) {
    for (unsigned limit : {0u, 3u}) {
      SCOPED_TRACE(duress);
      SCOPED_TRACE(limit);
      ScopedFlash flash;
      seed();
      if (duress) storage_setWipeCode("4321");
      storage_setPinFailureLimit(limit);
      storage_commit();

      ChangePin remove = {};
      remove.has_remove = remove.remove = true;
      auto dispatch = [&] {
        fsm_test_clearLastFailure();
        kkconfirm_capture_start();
        receiveMessage(MessageType_MessageType_ChangePin, ChangePin_fields,
                       &remove);
        EXPECT_EQ(
            std::vector<std::string>{"Remove PIN and disable the duress "
                                     "PIN (wipe code) and failed PIN limit?"},
            kkconfirm_capture_finish());
        EXPECT_EQ(std::vector<std::string>{"Remove PIN"},
                  kkconfirm_captured_titles());
      };
      // Declining the warning or cancelling at the PIN matrix changes nothing.
      for (bool approve : {false, true}) {
        ASSERT_TRUE(kkconfirm_preload_no_sentinel(approve, !approve));
        if (approve) {
          ASSERT_TRUE(
              kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));
        }
        dispatch();
        EXPECT_EQ(approve ? FailureType_Failure_PinCancelled
                          : FailureType_Failure_ActionCancelled,
                  fsm_test_lastFailureCode());
        storage_init();
        EXPECT_TRUE(storage_hasPin());
        EXPECT_EQ(duress, storage_hasWipeCode());
        EXPECT_EQ(limit, storage_pinAttemptsRemaining());
      }

      ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
      PinResponder host("1234", true);
      dispatch();
      host.finish(1, 1);
      EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()));
      EXPECT_EQ(0u, storage_pinAttemptsRemaining());
      storage_init();
      EXPECT_TRUE(storage_isInitialized());
      EXPECT_FALSE(storage_hasPin());
      EXPECT_FALSE(storage_hasWipeCode());
      EXPECT_EQ(0u, storage_pinAttemptsRemaining());
    }
  }
}

TEST_F(PinFailureLimit, ClearLeavesDuressPinAndNoLimit) {
  ScopedFlash flash;
  seed();
  storage_setWipeCode("4321");
  storage_commit();
  configure(1);
  configure(0);
  storage_init();
  enter("5555");
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_TRUE(storage_hasWipeCode());
  enter("4321");
  EXPECT_FALSE(storage_isInitialized());
}

TEST_F(PinFailureLimit, UnauthorizedChangeCannotArmPolicy) {
  ScopedFlash flash;
  seed();
  configure(1, "5555");
  storage_init();
  enter("5555");
  EXPECT_TRUE(storage_isInitialized());
  configure(1);
  enter("5555");
  EXPECT_FALSE(storage_isInitialized());
}

// Rewrites the PIN failure limit and count in the active record (flag bits
// 21..25 and 26..30) and re-seals its CRC, as flash tampering would.
static void tamperPinFailureBits(uint32_t limit, uint32_t count) {
  char* record = (char*)flash_write_helper(storage_getLocation());
  uint32_t flags;
  memcpy(&flags, record + 48, sizeof(flags));
  flags = (flags & ~(0x3ffu << 21)) | (limit << 21) | (count << 26);
  memcpy(record + 48, &flags, sizeof(flags));
  const uint32_t crc = calc_crc32(record + 4, (2572 - 4) / 4);
  memcpy(record + 2576, &crc, sizeof(crc));
}

// F9-9: a stored state at or past the limit, or a limit firmware never
// writes, is the limit reached. It used to load as "off".
TEST_F(PinFailureLimit, ImpossibleStoredStateWipesAtBoot) {
  const uint32_t cases[][2] = {{3, 3},
                               {3, 7},
                               {PIN_FAILURE_LIMIT_MAX, PIN_FAILURE_LIMIT_MAX},
                               {PIN_FAILURE_LIMIT_MAX + 1, 0},
                               {31, 31},
                               {0, 4}};
  for (const auto& c : cases) {
    SCOPED_TRACE(testing::Message() << c[0] << "/" << c[1]);
    ScopedFlash flash;
    seed();
    configure(3);
    tamperPinFailureBits(c[0], c[1]);
    storage_init();
    EXPECT_FALSE(storage_isInitialized());
    EXPECT_FALSE(storage_hasPin());
    EXPECT_EQ(0u, storage_pinAttemptsRemaining());
    storage_init();
    EXPECT_FALSE(storage_isInitialized());
  }
}

// States firmware does write never reach the new path.
TEST_F(PinFailureLimit, ReachableStoredStatesLoadUnchanged) {
  ScopedFlash flash;
  seed();
  storage_init();  // fresh PIN, limit off
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_EQ(0u, storage_pinAttemptsRemaining());
  configure(3);
  tamperPinFailureBits(3, 2);  // valid count below the limit
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_EQ(1u, storage_pinAttemptsRemaining());
  tamperPinFailureBits(PIN_FAILURE_LIMIT_MAX, PIN_FAILURE_LIMIT_MAX - 1);
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_EQ(1u, storage_pinAttemptsRemaining());
  tamperPinFailureBits(3, 0);
  storage_init();
  enter("5555");
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_EQ(2u, storage_pinAttemptsRemaining());
  enter("1234");  // a correct PIN resets the streak
  storage_init();
  EXPECT_TRUE(storage_isInitialized());
  EXPECT_EQ(3u, storage_pinAttemptsRemaining());
}

// Locks a PIN-protected session by idling, then unlocks it with a protected
// Ping answered with `pin`.
void lockThenEnterPin(const char* pin) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  storage_setPin("1234");
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  toggle_screensaver();
  ASSERT_EQ(SCREENSAVER, home_get_state());
  ASSERT_FALSE(session_isPinCached());

  Ping ping = {};
  ping.has_pin_protection = true;
  ping.pin_protection = true;
  PinResponder host(pin);
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  host.finish(1);
}
}  // namespace

// Host-side PIN entry presses no button, so without this the device would
// re-lock on the next main-loop tick after every unlock.
TEST(Fsm, CorrectPinAfterAutoLockRenewsTheDeadline) {
  ScopedFlash flash;
  lockThenEnterPin("1234");
  ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());
  ASSERT_TRUE(session_isPinCached());

  toggle_screensaver();
  EXPECT_NE(SCREENSAVER, home_get_state());
  EXPECT_TRUE(session_isPinCached());
  layoutHomeForced();
}

// A new PIN is typed on the host and presses no button either. A device that
// sat idle past the lock delay must still finish the reset it has just armed:
// without a deferral the EntropyAck that continues it locked the device and
// was answered "Not in Reset mode", every time, until a button was pressed.
TEST(Fsm, ResetWithANewPinSurvivesAnIdleDevice) {
  ScopedFlash flash;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  storage_reset();
  ASSERT_FALSE(storage_isInitialized());
  layoutHomeForced();
  advance_clock(storage_getAutoLockDelayMs());
  toggle_screensaver();
  ASSERT_EQ(SCREENSAVER, home_get_state());

  // The same PIN is acknowledged only after each of the two requests.
  PinResponder host("1234");
  ResetDevice reset = {};
  reset.has_pin_protection = reset.pin_protection = true;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_ResetDevice, ResetDevice_fields,
                 &reset);
  host.finish(2);
  ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));

  // The first backup screen is declined, so the ceremony ends there: what
  // matters is that it ran, and was not locked out before it started.
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  EntropyAck ack = {};
  ack.has_entropy = true;
  ack.entropy.size = 32;
  receiveMessage(MessageType_MessageType_EntropyAck, EntropyAck_fields, &ack);
  kkconfirm_drain();
  EXPECT_NE(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
  EXPECT_NE(SCREENSAVER, home_get_state());
  fsm_abort_workflows();
  layoutHomeForced();
}

// Time spent nested in a long wait never reaches the main loop: a U2F frame
// stretched to its timeout, a prompt the host leaves open. Each main-loop pass
// must charge the real time since the last one, not a single tick, or a host
// can keep a PIN-unlocked session alive indefinitely without the user.
TEST(Fsm, AutoLockCountsTimeSpentOutsideTheMainLoop) {
  kk_test_board_init();
  ScopedFlash flash;
  fsm_init();
  storage_setPin("1234");
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  keepkey_user_activity();

  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT / 2);  // nested stall
  toggle_screensaver();                                // one main-loop pass
  ASSERT_EQ(AT_HOME, home_get_state());
  ASSERT_TRUE(session_isPinCached());

  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT / 2);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  EXPECT_FALSE(session_isPinCached());
  layoutHomeForced();
}

TEST(Fsm, UserActivityRenewsTheAutoLockDeadline) {
  kk_test_board_init();
  fsm_init();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  keepkey_user_activity();

  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  keepkey_user_activity();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  ASSERT_EQ(AT_HOME, home_get_state());

  advance_clock(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  layoutHomeForced();
}

TEST(Fsm, DebugLinkConfirmationRenewsTheAutoLockDeadline) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  kkconfirm_drain();
  ScopedFlash flash;
  fsm_init();
  loadAllWallet();
  storage_setPin("1234");
  layoutHomeForced();
  reset_idle_time();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);

  // Exercise the wire confirmation, not the activity hook directly.
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  Ping ping = {};
  ping.has_button_protection = ping.button_protection = true;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  kkconfirm_drain();
  ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());

  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  EXPECT_EQ(AT_HOME, home_get_state());
  EXPECT_TRUE(session_isPinCached());
  advance_clock(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  EXPECT_FALSE(session_isPinCached());
  layoutHomeForced();
}

TEST(Fsm, HostOnlyMessagesDoNotRenewTheAutoLockDeadline) {
  kk_test_board_init();
  ScopedFlash flash;
  fsm_init();
  for (auto id :
       {MessageType_MessageType_Ping, MessageType_MessageType_GetFeatures,
        MessageType_MessageType_Initialize}) {
    SCOPED_TRACE((int)id);
    loadAllWallet();
    storage_setPin("1234");
    layoutHomeForced();
    reset_idle_time();
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
    Ping ping = {};
    GetFeatures features = {};
    Initialize initialize = {};
    fsm_test_clearLastFailure();
    if (id == MessageType_MessageType_Ping)
      receiveMessage(id, Ping_fields, &ping);
    else if (id == MessageType_MessageType_GetFeatures)
      receiveMessage(id, GetFeatures_fields, &features);
    else
      receiveMessage(id, Initialize_fields, &initialize);
    ASSERT_EQ((FailureType)0, fsm_test_lastFailureCode());
    ASSERT_TRUE(session_isPinCached());
    advance_clock(1);
    toggle_screensaver();
    EXPECT_EQ(SCREENSAVER, home_get_state());
    EXPECT_FALSE(session_isPinCached());
    layoutHomeForced();
  }
}

namespace {
struct ScopedIdleClockInterrupt {
  ScopedIdleClockInterrupt() {
    EXPECT_EQ(idle_clock_critical_depth, 0u);
    EXPECT_FALSE(inject_button_during_clock_read);
    EXPECT_FALSE(pending_button_interrupt);
    delivered_button_interrupts = 0;
  }

  ~ScopedIdleClockInterrupt() {
    inject_button_during_clock_read = false;
    pending_button_interrupt = false;
    EXPECT_EQ(idle_clock_critical_depth, 0u);
    idle_clock_critical_depth = 0;
    delivered_button_interrupts = 0;
    fsm_abort_workflows();
    layoutHomeForced();
  }
};

void checkButtonInterruptDuringIdleSample(bool wrap_clock) {
  kk_test_board_init();
  ScopedFlash flash;
  ScopedIdleClockInterrupt interrupt;
  fsm_init();
  storage_setPin("1234");
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  if (wrap_clock) {
    advance_clock(0u - fake_clock_ms - STORAGE_MIN_SCREENSAVER_TIMEOUT / 2);
  }
  keepkey_user_activity();

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());
  ASSERT_TRUE(session_isPinCached());

  // The next sample is due to lock. Inject a physical edge during its clock
  // read, after it has already loaded the previous sample. Without masking,
  // the nested activity reset is overwritten by the old elapsed interval.
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  if (wrap_clock) ASSERT_LT(fake_clock_ms, STORAGE_MIN_SCREENSAVER_TIMEOUT);
  inject_button_during_clock_read = true;
  toggle_screensaver();
  EXPECT_EQ(1u, delivered_button_interrupts);
  EXPECT_FALSE(inject_button_during_clock_read);
  EXPECT_FALSE(pending_button_interrupt);
  EXPECT_EQ(0u, idle_clock_critical_depth);
  EXPECT_EQ(AWAY_FROM_HOME, home_get_state());
  EXPECT_TRUE(session_isPinCached());
  EXPECT_TRUE(signing_is_active());

  // The edge renews only user activity; a stalled signing workflow cannot
  // extend the new deadline or retain PIN authorization after it expires.
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  EXPECT_EQ(AWAY_FROM_HOME, home_get_state());
  EXPECT_TRUE(session_isPinCached());
  EXPECT_TRUE(signing_is_active());
  advance_clock(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  EXPECT_FALSE(session_isPinCached());
  EXPECT_FALSE(signing_is_active());
}
}  // namespace

TEST(Fsm, ButtonInterruptDuringIdleSampleRenewsDeadline) {
  checkButtonInterruptDuringIdleSample(false);
}

TEST(Fsm, ButtonInterruptDuringIdleSampleSurvivesClockWrap) {
  checkButtonInterruptDuringIdleSample(true);
}

// The ms counter wraps after ~49.7 days of uptime; a deadline that straddles
// the wrap must still expire on time.
TEST(Fsm, AutoLockDeadlineSurvivesClockWrap) {
  kk_test_board_init();
  fsm_init();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  advance_clock(0u - fake_clock_ms - STORAGE_MIN_SCREENSAVER_TIMEOUT / 2);
  keepkey_user_activity();

  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  ASSERT_LT(fake_clock_ms, STORAGE_MIN_SCREENSAVER_TIMEOUT) << "no wrap";
  toggle_screensaver();
  ASSERT_EQ(AT_HOME, home_get_state());

  advance_clock(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  layoutHomeForced();
}

TEST(Fsm, WrongPinAfterAutoLockDoesNotRenewTheDeadline) {
  ScopedFlash flash;
  lockThenEnterPin("5678");
  ASSERT_EQ(FailureType_Failure_PinInvalid, fsm_test_lastFailureCode());
  ASSERT_FALSE(session_isPinCached());

  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  layoutHomeForced();
}

// An ECDSA message signature has no taproot form; labelling one with a bc1p
// address yields a signature that can never verify.
TEST(Fsm, SignMessageRefusesTaprootBeforeAnyScreen) {
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ScopedFlash flash;
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();

  SignMessage msg = {};
  const uint32_t path[] = {0x80000056, 0x80000000, 0x80000000, 0, 0};
  std::memcpy(msg.address_n, path, sizeof(path));
  msg.address_n_count = 5;
  msg.message.size = 5;
  std::memcpy(msg.message.bytes, "hello", 5);
  msg.has_script_type = true;
  msg.script_type = InputScriptType_SPENDTAPROOT;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_SignMessage, SignMessage_fields, &msg);

  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_EQ(2, kkconfirm_drain())  // one screen's ButtonAck + decision
      << "no confirmation may be shown";
}

TEST_F(AutoLockProgress, FeaturePollingCannotKeepStalledSigningUnlocked) {
  GetFeatures poll = {};
  for (int i = 0; i < 3; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT / 4);
    receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                   &poll);
    ASSERT_EQ(AWAY_FROM_HOME, home_get_state());
    ASSERT_TRUE(signing_is_active());
    toggle_screensaver();
  }
  // The poll that arrives at the deadline is answered by a locked device.
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT / 4);
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &poll);
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST(Fsm, DispatchScrubsDerivedKeyScratchAfterHandler) {
  fsm_init();
  fsm_test_seedDerivedNode();
  ASSERT_FALSE(fsm_test_derivedNodeIsZero());

  GetFeatures request = {};
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &request);

  EXPECT_TRUE(fsm_test_derivedNodeIsZero());
}

TEST(Fsm, InactiveBitcoinAckGetsATerminalResponse) {
  fsm_init();
  fsm_abort_workflows();
  fsm_test_clearLastFailure();

  TxAck stale = {};
  stale.has_tx = true;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &stale);

  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode())
      << "silently dropping an inactive ACK leaves the host blocked";
  EXPECT_FALSE(signing_is_active());
}

TEST_F(AutoLockProgress, IncompleteFrameCannotKeepStalledSigningUnlocked) {
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  // Valid Ping header, but its 60-byte payload has not arrived in full.
  uint8_t frame[64] = {'?', '#', '#', 0, 1, 0, 0, 0, 60};
  usb_test_receive(frame, sizeof(frame));
  ASSERT_TRUE(signing_is_active());
  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
  // Finish the pending transport message so it cannot affect later tests.
  uint8_t tail[64] = {'?'};
  usb_test_receive(tail, sizeof(tail));
}

// A stream still making validated progress is not locked mid-flow, but a
// stall of one full delay is.
TEST_F(AutoLockProgress, ValidBitcoinStreamProgressDefersTheLockMidFlow) {
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.inputs_count = 1;
  ack.tx.inputs[0].prev_hash.size = 32;
  ack.tx.inputs[0].has_script_type = true;
  ack.tx.inputs[0].script_type = InputScriptType_SPENDADDRESS;
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  ASSERT_TRUE(signing_is_active());
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  ASSERT_TRUE(signing_is_active());

  // Real next stage: supply metadata for the requested previous transaction.
  ack = {};
  ack.has_tx = true;
  ack.tx.has_inputs_cnt = ack.tx.has_outputs_cnt = true;
  ack.tx.inputs_cnt = ack.tx.outputs_cnt = 1;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  ASSERT_TRUE(signing_is_active());
  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, FeaturePollingAtHomeDoesNotRenewTheIdleDeadline) {
  signing_abort();
  layoutHomeForced();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  GetFeatures poll = {};
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &poll);
  advance_clock(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, PingCannotRenewAStalledSigningDeadline) {
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  Ping ping = {};
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, ProtectedPingCannotSuspendAnOlderSigningSession) {
  Ping ping = {};
  ping.has_pin_protection = true;
  ping.pin_protection = true;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);

  EXPECT_FALSE(signing_is_active());
}

// 7.14.3 end-to-end form of the test above: a button-protected Ping that the
// user cancels must still have ended the older signing stream first.
TEST_F(AutoLockProgress, ButtonProtectedPingCancelEndsAnOlderSigningSession) {
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  Ping ping = {};
  ping.has_button_protection = true;
  ping.button_protection = true;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);

  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST_F(AutoLockProgress, TopLevelConfirmationEndsAnOlderSigningSession) {
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  ChangePin request = {};
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_ChangePin, ChangePin_fields, &request);

  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain());
}

TEST_F(AutoLockProgress, TopLevelBoundaryEndsSigningButIsNotALock) {
  // AdvancedMode is the observable here: without a PIN, session_clear()
  // re-caches the empty PIN, so a PIN-cache check would pass even under a lock.
  storage_reset();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  EXPECT_TRUE(
      keepkey_before_message_dispatch(MessageType_MessageType_ChangePin));
  EXPECT_FALSE(signing_is_active());

  EXPECT_TRUE(storage_isPolicyEnabled("AdvancedMode"))
      << "an ordinary request must not disarm AdvancedMode before signing";
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  storage_reset();
}

// 7.14.3 end-to-end form of the test above: a real ChangePin and a
// PIN-protected Ping through the decoder still leave AdvancedMode armed.
TEST_F(AutoLockProgress, DecodedRequestsEndSigningButAreNotALock) {
  ScopedFlash flash;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  ChangePin request = {};
  receiveMessage(MessageType_MessageType_ChangePin, ChangePin_fields, &request);
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(0, kkconfirm_drain());

  Ping ping = {};
  ping.has_pin_protection = true;
  ping.pin_protection = true;
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);

  EXPECT_TRUE(storage_isPolicyEnabled("AdvancedMode"))
      << "an ordinary request must not disarm AdvancedMode before signing";
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST_F(AutoLockProgress, NewSigningRequestCannotCoexistWithRecovery) {
  signing_abort();
  setup_abort();
  ASSERT_TRUE(setup_stage(false, "english", "recovery", 0, 0, false));
  setup_arm(SETUP_RECOVERY);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));

  EXPECT_TRUE(keepkey_before_message_dispatch(MessageType_MessageType_SignTx));

  EXPECT_FALSE(setup_isArmed());
  EXPECT_FALSE(signing_is_active());
  layoutHomeForced();
}

// 7.14.3 end-to-end form of the test above, through the USB decoder.
TEST_F(AutoLockProgress, DecodedSigningRequestEndsAnArmedRecovery) {
  signing_abort();
  setup_abort();
  ASSERT_TRUE(setup_stage(false, "english", "recovery", 0, 0, false));
  setup_arm(SETUP_RECOVERY);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));

  SignTx invalid = {};
  receiveMessage(MessageType_MessageType_SignTx, SignTx_fields, &invalid);

  EXPECT_FALSE(setup_isArmed());
  EXPECT_FALSE(signing_is_active());
  layoutHomeForced();
}

TEST_F(AutoLockProgress, Bip85RequestEndsAnArmedCeremonyInBothVariants) {
  signing_abort();
  setup_abort();
  for (SetupKind kind : {SETUP_RECOVERY, SETUP_RESET}) {
    ASSERT_TRUE(setup_stage(false, "english", "bip85", 0, 0, false));
    setup_arm(kind);
    ASSERT_TRUE(setup_isArmedAs(kind));

    EXPECT_TRUE(keepkey_before_message_dispatch(
        MessageType_MessageType_GetBip85Mnemonic));
    EXPECT_FALSE(setup_isArmed());
    EXPECT_FALSE(signing_is_active());
  }
  layoutHomeForced();
}

TEST_F(AutoLockProgress, HostDrivenLayoutChangesDoNotRenewTheDeadline) {
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  layoutHome();
  leave_home();
  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

#if !BITCOIN_ONLY
TEST(Fsm, HiveSignMessageRefusesForkTransactionBeforeConsent) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_setMnemonic("all all all all all all all all all all all all");
  ASSERT_TRUE(storage_isInitialized());

  // A valid posting transaction, as in hive_parseOperations/vote.bin.
  const uint8_t vote[] = {
      0x39, 0x30, 0x32, 0x09,         0x01, 0x00, 0x00, 0xf1,
      0x53, 0x65, 1,    HIVE_OP_VOTE, 5,    'a',  'l',  'i',
      'c',  'e',  3,    'b',          'o',  'b',  6,    'a',
      '-',  'p',  'o',  's',          't',  0x3c, 0xf6, 0};
  HiveParsedTx parsed{};
  ASSERT_EQ(nullptr, hive_parseOperations(vote, sizeof(vote), &parsed));
  ASSERT_FALSE(parsed.needs_active);
  HiveSignMessage msg{};
  const uint32_t path[] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK,
                           HIVE_ROLE_POSTING, 0x80000000u, 0x80000000u};
  msg.address_n_count = 5;
  std::memcpy(msg.address_n, path, sizeof(path));
  msg.has_message = true;
  msg.message.size = HIVE_CHAIN_ID_LEN + sizeof(vote);
  // A printable fork ID makes the serialized transaction the only binary part.
  std::memset(msg.message.bytes, 'F', HIVE_CHAIN_ID_LEN);
  std::memcpy(msg.message.bytes + HIVE_CHAIN_ID_LEN, vote, sizeof(vote));

  // Establish the reply socket, then arm a rejection if a prompt slips through.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  fsm_test_clearLastFailure();
  kkconfirm_capture_start();
  receiveMessage(MessageType_MessageType_HiveSignMessage,
                 HiveSignMessage_fields, &msg);
  EXPECT_TRUE(kkconfirm_capture_finish().empty());
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_STREQ("Hive messages must be printable text",
               fsm_test_lastFailureMessage());
  EXPECT_EQ(std::vector<uint16_t>{MessageType_MessageType_Failure},
            kkconfirm_readResponseIds());
}

// Solana's handlers sign with the key at the path the host names. Outside
// m/44'/501' that is another coin's key: a raw Ed25519 signature over 32
// printable bytes on the TON path authorizes a TON transfer, and the screen
// for a printable message says "It cannot authorize a transaction."
TEST(Fsm, SolanaHandlersRefuseAnotherCoinsPath) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_setMnemonic("all all all all all all all all all all all all");
  ASSERT_TRUE(storage_isInitialized());
  const char* refusal = "Invalid Solana path (expected m/44'/501'/...)";
  const uint32_t ton[3] = {0x80000000 | 44, 0x80000000 | 607, 0x80000000};
  ASSERT_TRUE(kkconfirm_preload(0, 0));

  SolanaSignMessage message = {};
  message.address_n_count = 3;
  std::memcpy(message.address_n, ton, sizeof(ton));
  message.has_message = true;
  message.message.size = 32;
  std::memset(message.message.bytes, 'A', 32);
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_SolanaSignMessage,
                 SolanaSignMessage_fields, &message);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_STREQ(refusal, fsm_test_lastFailureMessage());

  // AdvancedMode does not open it either: the raw-bytes branch would sign
  // the same thing.
  storage_setPolicy("AdvancedMode", true);
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_SolanaSignMessage,
                 SolanaSignMessage_fields, &message);
  EXPECT_STREQ(refusal, fsm_test_lastFailureMessage());

  SolanaGetAddress get = {};
  get.address_n_count = 3;
  std::memcpy(get.address_n, ton, sizeof(ton));
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_SolanaGetAddress,
                 SolanaGetAddress_fields, &get);
  EXPECT_STREQ(refusal, fsm_test_lastFailureMessage());

  EXPECT_EQ(0, kkconfirm_drain());
  storage_setPolicy("AdvancedMode", false);
  layoutHomeForced();
}
#endif
TEST_F(AutoLockProgress, InvalidBitcoinAckEndsTheStream) {
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  TxAck invalid = {};
  invalid.has_tx = true;
  // Decodable protobuf, but the required 32-byte previous hash is missing.
  invalid.tx.inputs_count = 1;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &invalid);
  EXPECT_FALSE(signing_is_active());
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, EmptyRecoveryCharacterAbortsWithoutRenewingDeadline) {
  signing_abort();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  recovery_cipher_init(12, false, false, "english", "empty character", false,
                       STORAGE_MIN_SCREENSAVER_TIMEOUT, 0, false);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  ASSERT_EQ(0, kkconfirm_drain());
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  fsm_test_clearLastFailure();
  CharacterAck character = {};
  character.has_character = true;
  receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                 &character);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_FALSE(setup_isArmed());
  EXPECT_FALSE(storage_isInitialized());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, RecoveryEditsDeferButPollingAndEmptyDeleteDoNot) {
  signing_abort();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  recovery_cipher_init(12, false, false, "english", "idle test", false,
                       STORAGE_MIN_SCREENSAVER_TIMEOUT, 0, false);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  ASSERT_EQ(0, kkconfirm_drain());
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  CharacterAck character = {};
  character.has_character = true;
  character.character[0] = 'a';  // Every a-z character belongs to the cipher.
  receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                 &character);
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  character = {};
  character.has_delete = character.del = true;
  receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                 &character);
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  toggle_screensaver();
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  // The mnemonic is now empty: another delete makes no progress.
  receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                 &character);
  GetFeatures poll = {};
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &poll);
  advance_clock(1);
  toggle_screensaver();
  EXPECT_FALSE(setup_isArmed());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

namespace {
// Starts a non-segwit input and answers the previous-transaction metadata
// request with a large but well-formed prev tx, so every further TxAck is a
// genuine, validated stage the host can pace as it likes without a button.
void startLongPrevTxStream(TxAck* prev_input) {
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.inputs_count = 1;
  ack.tx.inputs[0].prev_hash.size = 32;
  ack.tx.inputs[0].has_script_type = true;
  ack.tx.inputs[0].script_type = InputScriptType_SPENDADDRESS;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  ASSERT_TRUE(signing_is_active());
  ack = {};
  ack.has_tx = true;
  ack.tx.has_inputs_cnt = ack.tx.has_outputs_cnt = true;
  ack.tx.inputs_cnt = 1000;
  ack.tx.outputs_cnt = 1;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  ASSERT_TRUE(signing_is_active());
  *prev_input = {};
  prev_input->has_tx = true;
  prev_input->tx.inputs_count = 1;
  prev_input->tx.inputs[0].prev_hash.size = 32;
}

void loadPinProtectedWallet(void) {
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_setPin("1234");
  storage_commit();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
}

// Asks for an xpub with a Cancel already queued for any PIN prompt. Returns
// the failure code: 0 means the key was served from the cached PIN.
FailureType requestPublicKey(void) {
  kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0);
  GetPublicKey get = {};
  const uint32_t path[] = {0x8000002c, 0x80000000, 0x80000000};
  std::memcpy(get.address_n, path, sizeof(path));
  get.address_n_count = 3;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_GetPublicKey, GetPublicKey_fields,
                 &get);
  const FailureType code = fsm_test_lastFailureCode();
  // Drop the Cancel if the request never prompted for it.
  kkconfirm_preload(0, 0);
  kkconfirm_drain();
  return code;
}
}  // namespace

// F1: validated stream progress is host-driven. Pacing it past the deadline
// with no button press, then ending it with Initialize, must leave a locked
// session: the very next PIN-gated read prompts for the PIN, even before the
// main loop gets a pass.
TEST_F(AutoLockProgress, HostPacedSigningStreamCannotKeepThePinCached) {
  ScopedFlash flash;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  signing_abort();
  loadPinProtectedWallet();
  keepkey_user_activity();
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  leave_home();

  TxAck prev_input;
  startLongPrevTxStream(&prev_input);
  for (int i = 0; i < 4; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
    receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &prev_input);
    toggle_screensaver();
    ASSERT_TRUE(signing_is_active()) << "locked mid-flow at ack " << i;
    ASSERT_TRUE(session_isPinCached());
  }

  Initialize init = {};
  receiveMessage(MessageType_MessageType_Initialize, Initialize_fields, &init);
  EXPECT_FALSE(signing_is_active());
  EXPECT_FALSE(session_isPinCached())
      << "the stream ended past the deadline; the session must lock now";
  EXPECT_NE((FailureType)0, requestPublicKey())
      << "an expired deadline served an xpub from the cached PIN";
  EXPECT_FALSE(session_isPinCached());
}

// The same stream, but the user pressed the button partway through: the
// deadline runs from that press, so ending the stream inside it is no lock.
TEST_F(AutoLockProgress, ButtonPressDuringAStreamRenewsTheDeadline) {
  ScopedFlash flash;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  signing_abort();
  loadPinProtectedWallet();
  keepkey_user_activity();
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  leave_home();

  TxAck prev_input;
  startLongPrevTxStream(&prev_input);
  for (int i = 0; i < 3; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
    receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &prev_input);
    toggle_screensaver();
    ASSERT_TRUE(signing_is_active());
  }
  keepkey_user_activity();
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &prev_input);

  Initialize init = {};
  receiveMessage(MessageType_MessageType_Initialize, Initialize_fields, &init);
  EXPECT_FALSE(signing_is_active());
  EXPECT_TRUE(session_isPinCached());
  toggle_screensaver();
  EXPECT_NE(SCREENSAVER, home_get_state());
  EXPECT_TRUE(session_isPinCached());

  advance_clock(2000);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
  EXPECT_FALSE(session_isPinCached());
}

// A host-paced stream past the deadline, then a Ping that needs the PIN. The
// gate lets Ping through without ending the stream, so the Ping handler must
// lock before its PIN check, or one PIN-gated answer is served on the cached
// PIN.
static void expectPingPastTheStreamDeadlineNeedsThePin(const Ping& ping) {
  ScopedFlash flash;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  signing_abort();
  loadPinProtectedWallet();
  keepkey_user_activity();
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  leave_home();

  TxAck prev_input;
  startLongPrevTxStream(&prev_input);
  for (int i = 0; i < 2; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
    receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &prev_input);
    toggle_screensaver();
    ASSERT_TRUE(signing_is_active()) << "locked mid-flow at ack " << i;
    ASSERT_TRUE(session_isPinCached());
  }

  kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0);
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  const FailureType code = fsm_test_lastFailureCode();
  kkconfirm_preload(0, 0);
  kkconfirm_drain();

  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(FailureType_Failure_PinCancelled, code)
      << "the Ping was answered from the PIN cached before the deadline";
  EXPECT_FALSE(session_isPinCached());
}

TEST_F(AutoLockProgress, AuthenticatorPingPastAStreamDeadlineNeedsThePin) {
  Ping ping = {};
  ping.has_message = true;
  std::strcpy(ping.message, "\x17getAccount:0");
  expectPingPastTheStreamDeadlineNeedsThePin(ping);
}

TEST_F(AutoLockProgress, PinProtectedPingPastAStreamDeadlineNeedsThePin) {
  Ping ping = {};
  ping.has_pin_protection = ping.pin_protection = true;
  expectPingPastTheStreamDeadlineNeedsThePin(ping);
}

#if !BITCOIN_ONLY
// Progress belongs to the workflow that made it. Bitcoin progress just before
// the deadline must not defer the lock for a Cosmos sign started after the
// Bitcoin stream was aborted; Cosmos never notes progress of its own.
TEST_F(AutoLockProgress, AbortedStreamProgressDoesNotDeferTheNextWorkflow) {
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.inputs_count = 1;
  ack.tx.inputs[0].prev_hash.size = 32;
  ack.tx.inputs[0].has_script_type = true;
  ack.tx.inputs[0].script_type = InputScriptType_SPENDADDRESS;
  advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1000);
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  ASSERT_TRUE(signing_is_active());

  fsm_abort_workflows();

  HDNode node = {};
  node.curve = &secp256k1_info;
  TendermintSignTx cosmos = {};
  cosmos.has_msg_count = true;
  cosmos.msg_count = 1;
  cosmos.has_chain_id = true;
  std::strcpy(cosmos.chain_id, "cosmoshub-4");
  cosmos.has_chain_name = true;
  std::strcpy(cosmos.chain_name, "Cosmos");
  cosmos.has_denom = true;
  std::strcpy(cosmos.denom, "uatom");
  cosmos.has_message_type_prefix = true;
  std::strcpy(cosmos.message_type_prefix, "cosmos-sdk");
  ASSERT_TRUE(tendermint_signTxInit(&node, &cosmos, sizeof(cosmos), "uatom",
                                    TENDERMINT_SIGNING_GENERIC));

  advance_clock(1000);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state())
      << "the aborted Bitcoin stream's progress deferred the Cosmos sign";
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));
}
#endif

// Recovery words are typed on the host. They keep the ceremony from locking
// mid-entry, but once it ends the deadline still runs from the last press.
TEST_F(AutoLockProgress, RecoveryCharacterStreamDoesNotRenewTheDeadline) {
  signing_abort();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  recovery_cipher_init(12, false, false, "english", "idle test", false,
                       STORAGE_MIN_SCREENSAVER_TIMEOUT, 0, false);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  ASSERT_EQ(0, kkconfirm_drain());
  keepkey_user_activity();  // the press that confirmed the recovery
  for (int i = 0; i < 4; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
    // Type a letter, then delete it: every message is a real edit.
    CharacterAck character = {};
    if (i % 2 == 0) {
      character.has_character = true;
      character.character[0] = 'a';
    } else {
      character.has_delete = character.del = true;
    }
    receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                   &character);
    toggle_screensaver();
    ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY)) << "locked mid-entry " << i;
  }

  Cancel cancel = {};
  receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
  EXPECT_FALSE(setup_isArmed());
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state())
      << "host-typed characters renewed the deadline";
}

// A dry-run recovery keeps the PIN cached, and its host-typed characters
// defer the lock indefinitely. Nothing PIN-gated may be served beside it, even
// past the deadline: the dispatch gate refuses it before its handler runs.
TEST_F(AutoLockProgress, DryRunRecoveryPastTheDeadlineServesNoPinGatedRead) {
  ScopedFlash flash;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  signing_abort();
  loadPinProtectedWallet();
  ASSERT_TRUE(session_isPinCached());
  // A dry run asks for the PIN, then for confirmation.
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  PinResponder host("1234", /*approve=*/true);
  recovery_cipher_init(12, false, false, "english", "dry run", false,
                       STORAGE_MIN_SCREENSAVER_TIMEOUT, 0, /*dry_run=*/true);
  host.finish(1);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  keepkey_user_activity();  // the press that confirmed the dry run
  for (int i = 0; i < 4; ++i) {
    advance_clock(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2000);
    CharacterAck character = {};
    if (i % 2 == 0) {
      character.has_character = true;
      character.character[0] = 'a';
    } else {
      character.has_delete = character.del = true;
    }
    receiveMessage(MessageType_MessageType_CharacterAck, CharacterAck_fields,
                   &character);
    toggle_screensaver();
    ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY)) << "locked mid-entry " << i;
    ASSERT_TRUE(session_isPinCached());
  }

  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, requestPublicKey())
      << "an xpub was served beside a dry run past the deadline";
  EXPECT_STREQ(
      "Device is in the middle of setup. Send Initialize or Cancel "
      "first.",
      fsm_test_lastFailureMessage());

  Ping auth = {};
  auth.has_message = true;
  std::strcpy(auth.message, "\x17getAccount:0");
  kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0);
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &auth);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode())
      << "an authenticator Ping was served beside a dry run";
  kkconfirm_preload(0, 0);
  kkconfirm_drain();
  EXPECT_TRUE(setup_isArmedAs(SETUP_RECOVERY));

  Cancel cancel = {};
  receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
  EXPECT_FALSE(setup_isArmed());
}

// F2: a nested wait that never returns to the main loop (a confirm left up,
// a U2F exchange kept alive by pings) can outlast the 2^32 ms counter. Its
// poll loop must keep sampling the clock, or the main loop's one subtraction
// sees the wrapped remainder: here, 5 s.
TEST(Fsm, NestedWaitLongerThanTheClockWrapStillLocks) {
  kk_test_board_init();
  ScopedFlash flash;
  fsm_init();
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  storage_setPin("1234");
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  layoutHomeForced();
  keepkey_user_activity();

  uint8_t buf[MSG_TINY_BFR_SZ];
  for (int i = 0; i < 4; ++i) {  // the nested wait's own poll iterations
    advance_clock(1u << 30);
    check_for_tiny_msg(buf);
  }
  advance_clock(5000);
  toggle_screensaver();  // back in the main loop: 2^32 + 5000 ms later
  EXPECT_EQ(SCREENSAVER, home_get_state());
  EXPECT_FALSE(session_isPinCached());
  layoutHomeForced();
}

#if !BITCOIN_ONLY
TEST_F(AutoLockProgress, EthereumChunksRenewButFeaturePollingDoesNot) {
  signing_abort();
  storage_reset();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  struct RestorePolicy {
    ~RestorePolicy() { storage_setPolicy("AdvancedMode", false); }
  } restore;
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EthereumSignTx start = {};
  start.has_chain_id = true;
  start.chain_id = 1;
  start.has_gas_price = start.has_gas_limit = true;
  start.gas_price.size = start.gas_limit.size = 1;
  start.gas_price.bytes[0] = start.gas_limit.bytes[0] = 1;
  start.has_to = true;
  start.to.size = 20;
  start.to.bytes[0] = 1;
  start.has_data_initial_chunk = start.has_data_length = true;
  start.data_initial_chunk.size = 4;  // AdvancedMode: the selector
  start.data_initial_chunk.bytes[0] = 1;
  start.data_length = 4096;
  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  ethereum_signing_init(&start, &node, false);
  ASSERT_TRUE(ethereum_signing_isInProgress());
  ASSERT_EQ(0, kkconfirm_drain());
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  for (int i = 0; i < 2; ++i) {
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
    EthereumTxAck chunk = {};
    chunk.has_data_chunk = true;
    chunk.data_chunk.size = 128;  // Requires multiple USB frames.
    receiveMessage(MessageType_MessageType_EthereumTxAck, EthereumTxAck_fields,
                   &chunk);
    toggle_screensaver();
    ASSERT_TRUE(ethereum_signing_isInProgress());
  }
  GetFeatures poll = {};
  for (int i = 0; i < 4; ++i) {
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT / 4);
    receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                   &poll);
    toggle_screensaver();
  }
  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, TypedDataProgressDefersButPollingEventuallyLocks) {
  signing_abort();
  ScopedFlash flash;
  storage_setMnemonic("all all all all all all all all all all all all");
  ASSERT_TRUE(storage_isInitialized());
  EthereumSignTypedData start{};
  std::strcpy(start.primary_type, "Mail");
  receiveMessage(MessageType_MessageType_EthereumSignTypedData,
                 EthereumSignTypedData_fields, &start);
  ASSERT_EQ(eip712_stream_waiting(), EIP712_WANT_STRUCT);
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  EthereumTypedDataStructAck empty{};
  for (int i = 0; i < 2; i++) {
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
    receiveMessage(MessageType_MessageType_EthereumTypedDataStructAck,
                   EthereumTypedDataStructAck_fields, &empty);
    toggle_screensaver();
    ASSERT_EQ(eip712_stream_waiting(), EIP712_WANT_STRUCT);
  }
  GetFeatures poll{};
  for (int i = 0; i < 4; i++) {
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT / 4);
    receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                   &poll);
    toggle_screensaver();
  }
  EXPECT_EQ(home_get_state(), SCREENSAVER);
  EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
  EXPECT_FALSE(keepkey_before_message_dispatch(
      MessageType_MessageType_EthereumTypedDataStructAck));
}

TEST(Fsm, TypedDataContinuationAndSessionBoundariesAreExplicit) {
  kk_test_board_init();
  fsm_init();
  keepkey_user_activity();  // a fresh deadline; dispatch checks it
  for (auto boundary :
       {MessageType_MessageType_Initialize, MessageType_MessageType_Cancel,
        MessageType_MessageType_ClearSession,
        MessageType_MessageType_EthereumGetAddress}) {
    EthereumSignTypedData start{};
    std::strcpy(start.primary_type, "Mail");
    ASSERT_TRUE(eip712_stream_begin(&start, false));
    EXPECT_TRUE(keepkey_before_message_dispatch(
        MessageType_MessageType_EthereumTypedDataStructAck));
    leave_home();
    EXPECT_TRUE(keepkey_before_message_dispatch(boundary));
    EXPECT_EQ(AT_HOME, home_get_state());
    EXPECT_EQ(eip712_stream_waiting(), EIP712_IDLE);
  }
  auto* workflow = erc7730_workflow_state();
  workflow->phase = ERC7730_WORKFLOW_REPLAY;
  EXPECT_TRUE(keepkey_before_message_dispatch(
      MessageType_MessageType_EthereumClearSignDefinitionChunk));
  workflow->phase = ERC7730_WORKFLOW_CALLDATA;
  EXPECT_TRUE(
      keepkey_before_message_dispatch(MessageType_MessageType_EthereumTxAck));
  leave_home();
  ASSERT_TRUE(
      keepkey_before_message_dispatch(MessageType_MessageType_ChangePin));
  EXPECT_EQ(AT_HOME, home_get_state());
  EXPECT_FALSE(keepkey_before_message_dispatch(
      MessageType_MessageType_EthereumClearSignDefinitionChunk));
}

// Both loads clear the metadata binding, so a waiting typed-data stream must
// refuse them before their handlers run, exactly as an EVM tx signer does.
TEST(Fsm, TypedDataStreamRefusesMetadataAndSignerLoads) {
  kk_test_board_init();
  fsm_init();
  for (auto load : {MessageType_MessageType_EthereumTxMetadata,
                    MessageType_MessageType_LoadClearsignSigner}) {
#if MONERO_SIGNING
    for (auto owner :
         {SIGNING_SESSION_MONERO_TX, SIGNING_SESSION_MONERO_KEY_IMAGE}) {
      ASSERT_NE(nullptr, signing_session_claim(owner));
      ASSERT_TRUE(fsm_workflowInProgress());
      EXPECT_FALSE(keepkey_before_message_dispatch(load));
      EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
                fsm_test_lastFailureCode());
      EXPECT_EQ(SIGNING_SESSION_FREE, signing_session_owner());
    }
#endif
    EthereumSignTypedData start{};
    std::strcpy(start.primary_type, "Mail");
    ASSERT_TRUE(eip712_stream_begin(&start, false));
    ASSERT_EQ(eip712_stream_waiting(), EIP712_WANT_STRUCT);
    fsm_test_clearLastFailure();
    EXPECT_FALSE(keepkey_before_message_dispatch(load));
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    eip712_stream_abort();
  }
}

// An ordinary Ping between typed-data acks is answered without ending the
// stream, so it must not draw home over the review while the stream is live.
TEST(Fsm, PingDuringTypedDataStreamKeepsTheSigningScreen) {
  kk_test_board_init();
  fsm_init();
  keepkey_user_activity();
  EthereumSignTypedData start{};
  std::strcpy(start.primary_type, "Mail");
  ASSERT_TRUE(eip712_stream_begin(&start, false));
  leave_home();
  Ping ping = {};
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  EXPECT_EQ(eip712_stream_waiting(), EIP712_WANT_STRUCT);
  EXPECT_EQ(AWAY_FROM_HOME, home_get_state());

  // With no stream waiting, the same Ping does go home.
  eip712_stream_abort();
  leave_home();
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  EXPECT_EQ(AT_HOME, home_get_state());
}

// The final screen names the action being authorised. A primary type longer
// than a row (Hyperliquid's are up to 40 characters) is paged, never cut.
TEST(Fsm, TypedDataFinalScreenShowsTheWholePrimaryType) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  loadAllWallet();
  const char* primary = "HyperliquidTransaction:ApproveBuilderFee";
  EthereumTypedDataStructAck domain{};
  EthereumTypedDataStructAck message{};
  message.members_count = 1;
  std::strcpy(message.members[0].name, "nonce");
  message.members[0].type.data_type =
      EthereumTypedDataStructAck_EthereumDataType_UINT;
  message.members[0].type.has_size = true;
  message.members[0].type.size = 8;
  ASSERT_TRUE(kkconfirm_preload(10, 0));
  kkconfirm_capture_start();
  EthereumSignTypedData start{};
  std::strcpy(start.primary_type, primary);
  receiveMessage(MessageType_MessageType_EthereumSignTypedData,
                 EthereumSignTypedData_fields, &start);
  for (int step = 0; step < 20 && eip712_stream_waiting() != EIP712_IDLE;
       step++) {
    if (eip712_stream_waiting() == EIP712_WANT_STRUCT) {
      const bool is_domain =
          std::strcmp(eip712_stream_next()->struct_name, "EIP712Domain") == 0;
      receiveMessage(MessageType_MessageType_EthereumTypedDataStructAck,
                     EthereumTypedDataStructAck_fields,
                     is_domain ? &domain : &message);
    } else {
      EthereumTypedDataValueAck value{};
      value.value.size = 8;
      value.value.bytes[7] = 1;
      receiveMessage(MessageType_MessageType_EthereumTypedDataValueAck,
                     EthereumTypedDataValueAck_fields, &value);
    }
  }
  const std::vector<std::string> bodies = kkconfirm_capture_finish();
  const std::vector<std::string> titles = kkconfirm_captured_titles();
  kkconfirm_drain();
  ASSERT_GE(bodies.size(), 2u);
  // The leaf, then the final screen's pages; pages are verbatim slices.
  std::string final_screen;
  for (size_t i = 1; i < bodies.size(); i++) {
    EXPECT_EQ(0u, titles[i].rfind("Sign Typed Data", 0)) << titles[i];
    final_screen += bodies[i];
  }
  EXPECT_NE(std::string::npos,
            final_screen.find(std::string("Sign ") + primary +
                              " (EMPTY domain)\nfrom 0x"))
      << final_screen;
}

// A domain with no member has no screen of its own, so the final screen says
// it is empty, in the pages it already takes.
TEST(Fsm, TypedDataFinalScreenFlagsAnEmptyDomain) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  loadAllWallet();
  EthereumTypedDataStructAck empty{};
  EthereumTypedDataStructAck named{};
  named.members_count = 1;
  std::strcpy(named.members[0].name, "name");
  named.members[0].type.data_type =
      EthereumTypedDataStructAck_EthereumDataType_STRING;
  EthereumTypedDataStructAck message{};
  message.members_count = 1;
  std::strcpy(message.members[0].name, "nonce");
  message.members[0].type.data_type =
      EthereumTypedDataStructAck_EthereumDataType_UINT;
  message.members[0].type.has_size = true;
  message.members[0].type.size = 8;
  struct Case {
    const char* primary;
    const EthereumTypedDataStructAck* domain;
    size_t leaves;
    const char* final_screen;
  };
  const Case cases[] = {
      {"Mail", &named, 2, "Sign Mail\nfrom"},
      {"Mail", &empty, 1, "Sign Mail (EMPTY domain)\nfrom"},
      {"EIP712Domain", &named, 1, "Sign EIP712Domain (domain only)\nfrom"},
      {"EIP712Domain", &empty, 0,
       "Sign EMPTY EIP712Domain (domain only)\nfrom"},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.final_screen);
    ASSERT_TRUE(kkconfirm_preload(10, 0));
    kkconfirm_capture_start();
    EthereumSignTypedData start{};
    std::strcpy(start.primary_type, c.primary);
    receiveMessage(MessageType_MessageType_EthereumSignTypedData,
                   EthereumSignTypedData_fields, &start);
    for (int step = 0; step < 20 && eip712_stream_waiting() != EIP712_IDLE;
         step++) {
      const Eip712Next* next = eip712_stream_next();
      if (eip712_stream_waiting() == EIP712_WANT_STRUCT) {
        const bool is_domain =
            std::strcmp(next->struct_name, "EIP712Domain") == 0;
        receiveMessage(MessageType_MessageType_EthereumTypedDataStructAck,
                       EthereumTypedDataStructAck_fields,
                       is_domain ? c.domain : &message);
      } else {
        EthereumTypedDataValueAck value{};
        if (next->member_path[0] == 0) {
          value.value.size = 3;
          std::memcpy(value.value.bytes, "App", 3);
        } else {
          value.value.size = 8;
          value.value.bytes[7] = 1;
        }
        receiveMessage(MessageType_MessageType_EthereumTypedDataValueAck,
                       EthereumTypedDataValueAck_fields, &value);
      }
    }
    const std::vector<std::string> bodies = kkconfirm_capture_finish();
    kkconfirm_drain();
    // The leaves, then the final screen: two pages with or without the flag
    // (the address moves whole to the second page).
    ASSERT_EQ(bodies.size(), c.leaves + 2);
    EXPECT_EQ(0u, bodies[c.leaves].rfind(c.final_screen, 0))
        << bodies[c.leaves];
  }
}

// Ping between typed-data acks must not draw home over a live stream.
TEST(Fsm, PingKeepsAWaitingTypedDataStreamOnScreen) {
  kk_test_board_init();
  fsm_init();
  keepkey_user_activity();  // a fresh deadline; dispatch checks it
  EthereumSignTypedData start{};
  std::strcpy(start.primary_type, "Mail");
  ASSERT_TRUE(eip712_stream_begin(&start, false));
  leave_home();
  ASSERT_EQ(AWAY_FROM_HOME, home_get_state());
  Ping ping = {};
  ASSERT_TRUE(keepkey_before_message_dispatch(MessageType_MessageType_Ping));
  fsm_msgPing(&ping);
  EXPECT_EQ(AWAY_FROM_HOME, home_get_state());
  EXPECT_EQ(eip712_stream_waiting(), EIP712_WANT_STRUCT);
  eip712_stream_abort();
  layoutHomeForced();
}

// Every ERC-7730 phase is driven by the host between screens, so a Ping in
// any of them must not draw home over the live workflow.
TEST(Fsm, PingKeepsALiveErc7730WorkflowOnScreen) {
  kk_test_board_init();
  fsm_init();
  for (auto phase : {ERC7730_WORKFLOW_REPLAY, ERC7730_WORKFLOW_SELECT,
                     ERC7730_WORKFLOW_FETCH, ERC7730_WORKFLOW_CALLDATA}) {
    auto* workflow = erc7730_workflow_state();
    workflow->phase = phase;
    leave_home();
    ASSERT_EQ(AWAY_FROM_HOME, home_get_state());
    Ping ping = {};
    ASSERT_TRUE(keepkey_before_message_dispatch(MessageType_MessageType_Ping));
    fsm_msgPing(&ping);
    EXPECT_EQ(AWAY_FROM_HOME, home_get_state()) << phase;
    workflow->phase = ERC7730_WORKFLOW_IDLE;
    layoutHomeForced();
  }
}

// A definition chunk refused for AdvancedMode ends the certified workflow
// (and the typed-data stream it belongs to) instead of leaving it armed.
TEST(Fsm, Erc7730ChunkRefusedWithoutAdvancedModeEndsTheWorkflow) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;  // storage_init(): the policy table this test sets
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  for (auto phase : {ERC7730_WORKFLOW_REPLAY, ERC7730_WORKFLOW_SELECT,
                     ERC7730_WORKFLOW_FETCH}) {
    EthereumSignTypedData start{};
    std::strcpy(start.primary_type, "Mail");
    ASSERT_TRUE(eip712_stream_begin(&start, false));
    auto* workflow = erc7730_workflow_state();
    workflow->phase = phase;
    workflow->typed_data = true;
    EthereumClearSignDefinitionChunk chunk{};
    fsm_test_clearLastFailure();
    fsm_msgEthereumClearSignDefinitionChunk(&chunk);
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    EXPECT_EQ(ERC7730_WORKFLOW_IDLE, workflow->phase) << phase;
    EXPECT_EQ(EIP712_IDLE, eip712_stream_waiting()) << phase;
    EXPECT_FALSE(keepkey_before_message_dispatch(
        MessageType_MessageType_EthereumClearSignDefinitionChunk));
  }
}

#endif

// Drive the real protobuf dispatch at the old deadline. Each initial request
// defers the lock for one interval; polling during it must not.
TEST_F(AutoLockProgress, ResetEntropyRequestDefersButPollingDoesNot) {
  ScopedFlash flash;
  signing_abort();
  storage_reset();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  leave_home();
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  ResetDevice start = {};
  start.has_strength = true;
  start.strength = 128;
  receiveMessage(MessageType_MessageType_ResetDevice, ResetDevice_fields,
                 &start);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  increment_idle_time(1);
  toggle_screensaver();
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  GetFeatures poll = {};
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &poll);
  toggle_screensaver();
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_FALSE(setup_isArmed());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

#if !BITCOIN_ONLY
/* A token definition only names a token in its own tier: a delegate-signed
 * definition in a runtime request, or a runtime one in a certified request,
 * is refused before any screen. */
/* An initialised "all x12" device and a parseable one-transfer Solana message
 * whose payer is not that seed's key: past every request check, signing stops
 * at the signer check (Failure_Other) before any screen. */
static SolanaSignTx solana_fsm_request(void) {
  kk_test_board_init();
  fsm_init();
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();

  SolanaSignTx msg = {};
  msg.address_n_count = 4;
  const uint32_t path[4] = {0x8000002C, 0x800001F5, 0x80000000, 0x80000000};
  memcpy(msg.address_n, path, sizeof(path));
  msg.has_raw_tx = true;
  uint8_t* raw = msg.raw_tx.bytes;
  size_t pos = 0;
  raw[pos++] = 1; /* legacy header */
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 3; /* payer, recipient, system program (zero key) */
  memset(raw + pos, 0x11, 64);
  pos += 64 + 32;
  memset(raw + pos, 0xBB, 32); /* blockhash */
  pos += 32;
  raw[pos++] = 1; /* one system transfer */
  raw[pos++] = 2;
  raw[pos++] = 2;
  raw[pos++] = 0;
  raw[pos++] = 1;
  raw[pos++] = 12;
  raw[pos++] = 2;
  pos += 11;
  msg.raw_tx.size = pos;
  return msg;
}

TEST(Fsm, SolanaReviewDispatchIsExclusiveAndOneUse) {
  kk_test_board_init();
  fsm_init();
  fsm_abort_workflows();
  keepkey_user_activity();
  const auto finish = MessageType_MessageType_SolanaReviewFinish;
  EXPECT_NE(nullptr, message_fields(NORMAL_MSG, finish, IN_MSG));
  EXPECT_NE(nullptr,
            message_fields(NORMAL_MSG,
                           MessageType_MessageType_SolanaReviewStart, IN_MSG));
  EXPECT_NE(
      nullptr,
      message_fields(NORMAL_MSG, MessageType_MessageType_SolanaRefreshRequest,
                     OUT_MSG));
  EXPECT_FALSE(keepkey_before_message_dispatch(finish));
  const uint8_t digest[32] = {1}, challenge[32] = {2};
  for (auto boundary :
       {MessageType_MessageType_Initialize, MessageType_MessageType_Cancel,
        MessageType_MessageType_ClearSession,
        MessageType_MessageType_GetFeatures, MessageType_MessageType_Ping,
        MessageType_MessageType_EthereumSignTx,
        MessageType_MessageType_SolanaSignTx,
        MessageType_MessageType_SolanaReviewStart}) {
    ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
    EXPECT_TRUE(fsm_workflowInProgress());
    EXPECT_TRUE(keepkey_before_message_dispatch(finish));
    EXPECT_TRUE(keepkey_before_message_dispatch(boundary));
    EXPECT_FALSE(solana_review_active());
    EXPECT_FALSE(keepkey_before_message_dispatch(finish));
  }
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  session_clear(true);
  EXPECT_FALSE(solana_review_active());
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  msg_reject_short_tiny_packet();
  EXPECT_FALSE(solana_review_active());
}

static void exercise_solana_final_consent(bool expire_at_consent) {
  ScopedFlash flash;
  SolanaReviewStart start = {};
  start.transaction = solana_fsm_request();
  fsm_abort_workflows();
  keepkey_user_activity();
  start.genesis_hash.size = 32;
  start.genesis_hash.bytes[0] = 1;

  // Substitute the test wallet's payer in the legacy three-account transfer.
  uint8_t seed[64];
  HDNode payer = {};
  mnemonic_to_seed("all all all all all all all all all all all all", "", seed,
                   nullptr);
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), ED25519_NAME, &payer));
  for (size_t i = 0; i < start.transaction.address_n_count; ++i)
    ASSERT_TRUE(hdnode_private_ckd(&payer, start.transaction.address_n[i]));
  hdnode_fill_public_key(&payer);
  auto& original = start.transaction.raw_tx;
  memcpy(original.bytes + 4, payer.public_key + 1, 32);
  memzero(seed, sizeof(seed));
  memzero(&payer, sizeof(payer));
  original.bytes[original.size - 8] = 1;  // one lamport

  SolanaReviewFinish finish = {};
  SolanaSignedTx signed_tx = {};
  const auto finish_id = MessageType_MessageType_SolanaReviewFinish;
  unsigned final_polls = 0;
  auto exchange = [&](MessageType id, const pb_field_t* fields, const void* msg,
                      int screens, MessageType expected) {
    if (id == finish_id && screens && expire_at_consent) {
      ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
      // Exercise two idle polls first. Expire on the poll carrying the
      // affirmative decision, before confirm can accept it.
      kk_test_set_poll_hook([&] {
        EXPECT_STREQ("Sign reviewed Solana transaction?", confirm_debug_body());
        EXPECT_TRUE(solana_review_active());
        if (++final_polls <= 2) return;
        if (final_polls == 3) {
          EXPECT_TRUE(kkconfirm_answerButtonRequest(true));
          EXPECT_TRUE(kkconfirm_answerButtonRequest(false));  // drain sentinel
          EXPECT_TRUE(kkconfirm_waitForTiny(MessageType_MessageType_ButtonAck));
          advance_clock(SOLANA_REVIEW_TIMEOUT_MS - 1);
        } else if (final_polls == 4) {
          EXPECT_TRUE(
              kkconfirm_waitForTiny(MessageType_MessageType_DebugLinkDecision));
          advance_clock(1);
        }
      });
    } else {
      ASSERT_TRUE(kkconfirm_preload(screens, 0));
    }
    std::vector<MessageType> replies;
    kk_test_set_message_hook([&](MessageType type, const void* reply) {
      EXPECT_TRUE(fsm_test_derivedNodeIsZero());
      if (type == MessageType_MessageType_ButtonRequest) return;
      replies.push_back(type);
      if (type == MessageType_MessageType_SolanaRefreshRequest) {
        const auto& challenge =
            static_cast<const SolanaRefreshRequest*>(reply)->challenge;
        finish.challenge.size = challenge.size;
        memcpy(finish.challenge.bytes, challenge.bytes, 32);
      }
      if (type == MessageType_MessageType_SolanaSignedTx)
        signed_tx = *static_cast<const SolanaSignedTx*>(reply);
    });
    fsm_test_clearLastFailure();
    kkconfirm_capture_start();
    receiveMessage(id, fields, msg);
    kk_test_set_poll_hook({});
    kk_test_set_message_hook({});
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ(std::vector<MessageType>{expected}, replies)
        << fsm_test_lastFailureMessage();
    EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  };

  exchange(MessageType_MessageType_SolanaReviewStart, SolanaReviewStart_fields,
           &start, 2, MessageType_MessageType_SolanaRefreshRequest);
  const auto review = kkconfirm_capture_finish();
  ASSERT_EQ(2u, review.size());
  EXPECT_EQ(0u, review[0].find("Transfer from\n"));
  EXPECT_EQ(0u, review[1].find("Send 0.000000001 SOL to "));
  ASSERT_EQ(32u, finish.challenge.size);
  ASSERT_TRUE(solana_review_active());

  finish.transaction = start.transaction;
  finish.genesis_hash.size = 32;
  memcpy(finish.genesis_hash.bytes, start.genesis_hash.bytes, 32);
  auto& refreshed = finish.transaction.raw_tx;
  memset(refreshed.bytes + 4 + 3 * 32, 0xcc, 32);
  exchange(finish_id, SolanaReviewFinish_fields, &finish, 1,
           expire_at_consent ? MessageType_MessageType_Failure
                             : MessageType_MessageType_SolanaSignedTx);
  EXPECT_EQ(std::vector<std::string>{"Sign reviewed Solana transaction?"},
            kkconfirm_capture_finish());
  EXPECT_FALSE(solana_review_active());
  if (expire_at_consent) {
    EXPECT_EQ(4u, final_polls);
    EXPECT_FALSE(signed_tx.has_signature);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    // Distinguish rejection inside the prompt from the later digest recheck.
    EXPECT_STREQ("Signing cancelled", fsm_test_lastFailureMessage());
  } else {
    ASSERT_TRUE(signed_tx.has_signature);
    ASSERT_EQ(64u, signed_tx.signature.size);
    const auto* signer = original.bytes + 4;
    const auto* sig = signed_tx.signature.bytes;
    EXPECT_EQ(0,
              ed25519_sign_open(refreshed.bytes, refreshed.size, signer, sig));
    EXPECT_NE(0, ed25519_sign_open(original.bytes, original.size, signer, sig));
  }

  exchange(finish_id, SolanaReviewFinish_fields, &finish, 0,
           MessageType_MessageType_Failure);
  EXPECT_TRUE(kkconfirm_capture_finish().empty());
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
}

TEST(Fsm, SolanaReviewSignsOnlyRefreshedBytesOnceAfterFinalConsent) {
  exercise_solana_final_consent(false);
}

TEST(Fsm, SolanaReviewExpiresWhileWaitingForFinalConsent) {
  exercise_solana_final_consent(true);
}

TEST(Fsm, SolanaReviewUsbResetCancelsEachPhaseAndAllowsFreshStart) {
  kk_test_board_init();
  fsm_init();
  fsm_abort_workflows();
  const uint8_t digest[32] = {1}, challenge[32] = {2}, refreshed[32] = {3};
  const uint32_t now = home_clock_ms();
  solana_review_take_redraw();
  for (bool finishing : {false, true}) {
    if (finishing) {
      ASSERT_TRUE(solana_review_arm(digest, challenge, digest, now));
      ASSERT_TRUE(solana_review_take(challenge, 32, now));
    }
    solana_review_begin_handler();
    EXPECT_FALSE(solana_review_interrupted());
    msg_set_tiny(true);
    msg_transport_reset();
    EXPECT_TRUE(msg_handler_rejected());
    EXPECT_TRUE(keepkey_confirmation_expired());
    EXPECT_FALSE(solana_review_active());
    EXPECT_FALSE(solana_review_arm(digest, challenge, digest, now));
    EXPECT_FALSE(solana_review_matches(digest, refreshed, now));
    EXPECT_TRUE(keepkey_confirmation_expired());
    msg_set_tiny(false);
    solana_review_end_handler();
    EXPECT_FALSE(keepkey_confirmation_expired());
    EXPECT_FALSE(msg_handler_rejected());
  }
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, now));
  msg_transport_reset();
  EXPECT_FALSE(solana_review_active());
  EXPECT_TRUE(solana_review_take_redraw());
  EXPECT_FALSE(solana_review_take_redraw());
  EXPECT_FALSE(solana_review_take(challenge, 32, now));
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, now));
  ASSERT_TRUE(solana_review_take(challenge, 32, now));
  EXPECT_TRUE(solana_review_matches(digest, refreshed, now));
  solana_review_abort();
}

TEST(Fsm, SolanaReviewExpiryRunsInMainLoopAndDuringFinalHold) {
  kk_test_board_init();
  fsm_init();
  fsm_abort_workflows();
  keepkey_user_activity();
  const uint8_t digest[32] = {1}, challenge[32] = {2};
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  // An interrupted refresh queued a home redraw. Start a replacement
  // before the next idle tick, as when requests arrive back to back.
  solana_review_interrupt();
  ASSERT_FALSE(solana_review_active());
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  advance_clock(SOLANA_REVIEW_TIMEOUT_MS);
  toggle_screensaver();
  EXPECT_FALSE(solana_review_active());
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  ASSERT_TRUE(solana_review_take(challenge, 32, home_clock_ms()));
  advance_clock(SOLANA_REVIEW_TIMEOUT_MS - 1);
  EXPECT_FALSE(keepkey_confirmation_expired());
  advance_clock(1);
  EXPECT_TRUE(keepkey_confirmation_expired());
  EXPECT_FALSE(solana_review_active());
  keepkey_user_activity();
}

TEST(Fsm, SolanaReviewInvalidRequestRevokesContinuationBeforeConsent) {
  kk_test_board_init();
  fsm_init();
  fsm_abort_workflows();
  const uint8_t digest[32] = {1}, challenge[32] = {2};
  SolanaReviewFinish finish = {};
  finish.challenge.size = 32;
  memcpy(finish.challenge.bytes, challenge, 32);
  finish.genesis_hash.size = 31;
  ASSERT_TRUE(solana_review_arm(digest, challenge, digest, home_clock_ms()));
  fsm_test_clearLastFailure();
  fsm_msgSolanaReviewFinish(&finish);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
  EXPECT_FALSE(solana_review_active());
  EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  finish.genesis_hash.size = 32;
  fsm_msgSolanaReviewFinish(&finish);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
}

/* A request carrying certificate material is certified: incomplete material is
 * refused, never signed through the ordinary review. */
TEST(Fsm, SolanaIncompleteCertificateIsRefusedNotDowngraded) {
  ScopedFlash flash;
  const SolanaSignTx msg = solana_fsm_request();
  for (bool certificate : {true, false}) {
    SCOPED_TRACE(certificate ? "certificate only" : "no certificate (control)");
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(0, 1));
    SolanaSignTx tx = msg;
    tx.has_clearsign_certificate = certificate;
    tx.clearsign_certificate.size = certificate ? 1 : 0;
    fsm_msgSolanaSignTx(&tx);
    EXPECT_EQ(certificate ? FailureType_Failure_SyntaxError
                          : FailureType_Failure_Other,
              fsm_test_lastFailureCode());
    EXPECT_EQ(2, kkconfirm_drain()) << "a screen ran before the refusal";
  }
}

TEST(Fsm, SolanaTokenDefinitionFromAnotherTierIsRefused) {
  ScopedFlash flash;
  SolanaSignTx msg = solana_fsm_request();
  msg.token_info_count = 1;
  msg.token_info[0].has_signer_key_id = true;

  struct {
    const char* name;
    bool certificate;
    uint32_t token_signer;
    bool refused;
  } const legs[] = {
      {"runtime request, delegate token", false, METADATA_KEYID_DELEGATE, true},
      {"certified request, runtime token", true, 0, true},
      {"runtime request, runtime token (control)", false, 0, false},
  };
  for (const auto& leg : legs) {
    SCOPED_TRACE(leg.name);
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(0, 1));
    SolanaSignTx tx = msg;
    tx.has_clearsign_certificate = leg.certificate;
    tx.clearsign_certificate.size = leg.certificate ? 139 : 0;
    tx.token_info[0].signer_key_id = leg.token_signer;
    fsm_msgSolanaSignTx(&tx);
    if (leg.refused) {
      EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
      EXPECT_EQ(2, kkconfirm_drain()) << "a screen ran before the refusal";
    } else {
      /* Same bytes, past the tier check: the transaction parses and stops at
       * the signer check (the payer is not this seed's key), so the refusals
       * above are the tier rule's, not a malformed message. */
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_EQ(2, kkconfirm_drain());
    }
  }
}
#endif

#if !BITCOIN_ONLY
// A signer's start defers the idle lock; a GetFeatures poll does not.
static void expectStartDefersButPollingDoesNot(MessageType type,
                                               const pb_field_t* fields,
                                               const void* start,
                                               bool (*inited)()) {
  ScopedFlash flash;
  loadAllWallet();
  leave_home();
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  receiveMessage(type, fields, start);
  ASSERT_TRUE(inited());
  increment_idle_time(1);
  toggle_screensaver();
  ASSERT_TRUE(inited());
  GetFeatures poll = {};
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                 &poll);
  toggle_screensaver();
  ASSERT_TRUE(inited());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_FALSE(inited());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, CosmosStartDefersButPollingDoesNot) {
  CosmosSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 2;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  std::strcpy(start.chain_id, "chain-1");
  start.has_fee_amount = start.has_gas = true;
  expectStartDefersButPollingDoesNot(
      MessageType_MessageType_CosmosSignTx, CosmosSignTx_fields, &start,
      [] { return tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS); });
}

// Generic Tendermint is compiled but has no message-map entries. Do not
// enable a dormant protocol merely to exercise its internal renewal hook.
TEST_F(AutoLockProgress, UnregisteredTendermintCannotRenewTheDeadline) {
  EXPECT_EQ(nullptr,
            message_fields(NORMAL_MSG, MessageType_MessageType_TendermintSignTx,
                           IN_MSG));
  EXPECT_EQ(nullptr,
            message_fields(NORMAL_MSG, MessageType_MessageType_TendermintMsgAck,
                           IN_MSG));
  EXPECT_EQ(
      nullptr,
      message_fields(NORMAL_MSG, MessageType_MessageType_TendermintMsgRequest,
                     OUT_MSG));
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  TendermintSignTx start = {};
  receiveMessage(MessageType_MessageType_TendermintSignTx,
                 TendermintSignTx_fields, &start);
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, OsmosisStartDefersButPollingDoesNot) {
  OsmosisSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 2;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  std::strcpy(start.chain_id, "chain-1");
  start.has_fee_amount = start.has_gas = true;
  expectStartDefersButPollingDoesNot(MessageType_MessageType_OsmosisSignTx,
                                     OsmosisSignTx_fields, &start,
                                     osmosis_signingIsInited);
}

TEST_F(AutoLockProgress, ThorchainStartDefersButPollingDoesNot) {
  ThorchainSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 2;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  std::strcpy(start.chain_id, "chain-1");
  start.has_fee_amount = start.has_gas = true;
  expectStartDefersButPollingDoesNot(MessageType_MessageType_ThorchainSignTx,
                                     ThorchainSignTx_fields, &start,
                                     thorchain_signingIsInited);
}

TEST_F(AutoLockProgress, MayachainStartDefersButPollingDoesNot) {
  MayachainSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 2;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  std::strcpy(start.chain_id, "chain-1");
  start.has_fee_amount = start.has_gas = true;
  expectStartDefersButPollingDoesNot(MessageType_MessageType_MayachainSignTx,
                                     MayachainSignTx_fields, &start,
                                     mayachain_signingIsInited);
}

TEST_F(AutoLockProgress, CosmosContinuationDefersAndMalformedAckTerminates) {
  ScopedFlash flash;
  loadAllWallet();
  CosmosSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 3;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  start.has_fee_amount = start.has_gas = true;
  std::strcpy(start.chain_id, "chain-1");
  receiveMessage(MessageType_MessageType_CosmosSignTx, CosmosSignTx_fields,
                 &start);
  ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
  HDNode recipient = {};
  const uint8_t seed[32] = {7};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &recipient));
  hdnode_fill_public_key(&recipient);
  CosmosMsgAck ack = {};
  ack.has_send = ack.send.has_to_address = ack.send.has_amount = true;
  ack.send.amount = 1;
  ASSERT_TRUE(tendermint_getAddress(&recipient, "cosmos", ack.send.to_address));
  for (int i = 0; i < 2; ++i) {
    ASSERT_TRUE(kkconfirm_preload(1, 0));
    // No press renews the deadline, so each continuation must land inside the
    // window its predecessor's progress opened (one delay after it, the
    // stalled stream is locked at dispatch).
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1 - i);
    receiveMessage(MessageType_MessageType_CosmosMsgAck, CosmosMsgAck_fields,
                   &ack);
    ASSERT_EQ(0, kkconfirm_drain());
    ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
    increment_idle_time(1);
    toggle_screensaver();
    ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
  }
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  ack = {};
  receiveMessage(MessageType_MessageType_CosmosMsgAck, CosmosMsgAck_fields,
                 &ack);
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, OsmosisContinuationDefersAndMalformedAckTerminates) {
  ScopedFlash flash;
  loadAllWallet();
  OsmosisSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 3;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  start.has_fee_amount = start.has_gas = true;
  std::strcpy(start.chain_id, "chain-1");
  receiveMessage(MessageType_MessageType_OsmosisSignTx, OsmosisSignTx_fields,
                 &start);
  ASSERT_TRUE(osmosis_signingIsInited());
  HDNode recipient = {};
  const uint8_t seed[32] = {7};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &recipient));
  hdnode_fill_public_key(&recipient);
  OsmosisMsgAck ack = {};
  ack.has_send = ack.send.has_to_address = ack.send.has_amount = true;
  std::strcpy(ack.send.amount, "1");
  ASSERT_TRUE(tendermint_getAddress(&recipient, "osmo", ack.send.to_address));
  ack.send.has_denom = true;
  std::strcpy(ack.send.denom, "uosmo");
  for (int i = 0; i < 2; ++i) {
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    // No press renews the deadline, so each continuation must land inside the
    // window its predecessor's progress opened (one delay after it, the
    // stalled stream is locked at dispatch).
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1 - i);
    receiveMessage(MessageType_MessageType_OsmosisMsgAck, OsmosisMsgAck_fields,
                   &ack);
    ASSERT_EQ(0, kkconfirm_drain());
    ASSERT_TRUE(osmosis_signingIsInited());
    increment_idle_time(1);
    toggle_screensaver();
    ASSERT_TRUE(osmosis_signingIsInited());
  }
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  ack = {};
  receiveMessage(MessageType_MessageType_OsmosisMsgAck, OsmosisMsgAck_fields,
                 &ack);
  EXPECT_FALSE(osmosis_signingIsInited());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, ThorchainContinuationDefersAndMalformedAckTerminates) {
  ScopedFlash flash;
  signing_abort();
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  ThorchainSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 3;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  start.has_fee_amount = start.has_gas = true;
  std::strcpy(start.chain_id, "chain-1");
  receiveMessage(MessageType_MessageType_ThorchainSignTx,
                 ThorchainSignTx_fields, &start);
  ASSERT_TRUE(thorchain_signingIsInited());
  HDNode recipient = {};
  const uint8_t seed[32] = {7};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &recipient));
  hdnode_fill_public_key(&recipient);
  ThorchainMsgAck ack = {};
  ack.has_send = ack.send.has_to_address = ack.send.has_amount = true;
  ack.send.amount = 1;
  ASSERT_TRUE(tendermint_getAddress(&recipient, "thor", ack.send.to_address));
  ack.send.has_denom = true;
  std::strcpy(ack.send.denom, "rune");
  for (int i = 0; i < 2; ++i) {
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    // No press renews the deadline, so each continuation must land inside the
    // window its predecessor's progress opened (one delay after it, the
    // stalled stream is locked at dispatch).
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1 - i);
    receiveMessage(MessageType_MessageType_ThorchainMsgAck,
                   ThorchainMsgAck_fields, &ack);
    ASSERT_EQ(0, kkconfirm_drain());
    ASSERT_TRUE(thorchain_signingIsInited());
    increment_idle_time(1);
    toggle_screensaver();
    ASSERT_TRUE(thorchain_signingIsInited());
  }
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  ack = {};
  receiveMessage(MessageType_MessageType_ThorchainMsgAck,
                 ThorchainMsgAck_fields, &ack);
  EXPECT_FALSE(thorchain_signingIsInited());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

TEST_F(AutoLockProgress, MayachainContinuationDefersAndMalformedAckTerminates) {
  ScopedFlash flash;
  signing_abort();
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);
  MayachainSignTx start = {};
  start.has_msg_count = true;
  start.msg_count = 3;
  start.has_account_number = start.has_chain_id = start.has_sequence = true;
  start.has_fee_amount = start.has_gas = true;
  std::strcpy(start.chain_id, "chain-1");
  receiveMessage(MessageType_MessageType_MayachainSignTx,
                 MayachainSignTx_fields, &start);
  ASSERT_TRUE(mayachain_signingIsInited());
  HDNode recipient = {};
  const uint8_t seed[32] = {7};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &recipient));
  hdnode_fill_public_key(&recipient);
  MayachainMsgAck ack = {};
  ack.has_send = ack.send.has_to_address = ack.send.has_amount = true;
  ack.send.amount = 1;
  ASSERT_TRUE(tendermint_getAddress(&recipient, "maya", ack.send.to_address));
  ack.send.has_denom = true;
  std::strcpy(ack.send.denom, "cacao");
  for (int i = 0; i < 2; ++i) {
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    // No press renews the deadline, so each continuation must land inside the
    // window its predecessor's progress opened (one delay after it, the
    // stalled stream is locked at dispatch).
    increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1 - i);
    receiveMessage(MessageType_MessageType_MayachainMsgAck,
                   MayachainMsgAck_fields, &ack);
    ASSERT_EQ(0, kkconfirm_drain());
    ASSERT_TRUE(mayachain_signingIsInited());
    increment_idle_time(1);
    toggle_screensaver();
    ASSERT_TRUE(mayachain_signingIsInited());
  }
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 2);
  ack = {};
  receiveMessage(MessageType_MessageType_MayachainMsgAck,
                 MayachainMsgAck_fields, &ack);
  EXPECT_FALSE(mayachain_signingIsInited());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

#endif

// This integration-style case remaps emulator flash and drives the address
// failure UI. Keep it last in the fixture group so its process-global layout
// state cannot contaminate the setup of another AutoLockProgress case.
TEST_F(AutoLockProgress, MalformedMultisigAddressCannotRenewTheDeadline) {
  ScopedFlash flash;

  signing_abort();
  LoadDevice load = {};
  load.has_mnemonic = true;
  std::strcpy(load.mnemonic, "all all all all all all all all all all all all");
  storage_loadDevice(&load);
  storage_commit();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);

  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  ASSERT_TRUE(signing_is_active());
  leave_home();

  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  GetAddress malformed = {};
  malformed.has_multisig = true;
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_GetAddress, GetAddress_fields,
                 &malformed);
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode())
      << "the request must reach the multisig rejection, not an earlier gate";
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());
}

/* Clearing PIN authorization revokes signing, but must not discard a staged
 * setup ceremony: recovery stages before it prompts for the PIN, and every
 * routine PIN entry lands here through the wipe-code probe. */
TEST(Fsm, PinRevocationKeepsAStagedCeremony) {
  fsm_init();
  setup_abort();
  ASSERT_TRUE(setup_stage(false, "english", "dry run", 0, 0, false));

  SessionState session = {};
  Storage storage = {};
  storage.pub.has_pin = true;
  session_clear_impl(&session, &storage, /*clear_pin=*/true);

  setup_arm(SETUP_RECOVERY);
  EXPECT_TRUE(setup_isArmedAs(SETUP_RECOVERY))
      << "the PIN prompt must not disarm the ceremony it was asked for";

  setup_abort();
}

/* ... while the paths that really do end a session still discard it. */
TEST(Fsm, SessionClearDiscardsAStagedCeremony) {
  fsm_init();
  setup_abort();
  ASSERT_TRUE(setup_stage(false, "english", "reset", 0, 0, false));
  setup_arm(SETUP_RESET);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));

  fsm_abort_workflows();
  EXPECT_FALSE(setup_isArmedAs(SETUP_RESET));

  setup_abort();
}

TEST(Fsm, InvalidSecondBitcoinStartTerminatesOldSigning) {
  fsm_init();

  SignTx first = {};
  first.inputs_count = 1;
  first.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);

  signing_init(&first, coin, &root);
  ASSERT_TRUE(signing_is_active());

  SignTx invalid = {};
  fsm_msgSignTx(&invalid);
  EXPECT_FALSE(signing_is_active());

  TxAck stale = {};
  stale.has_tx = true;
  fsm_msgTxAck(&stale);
  EXPECT_FALSE(signing_is_active());
}

#if !BITCOIN_ONLY
TEST(Fsm, CrossWorkflowAcknowledgementsTerminateTheActiveSigner) {
  fsm_init();
  HDNode node = {};
  node.curve = &secp256k1_info;

  TendermintSignTx generic = {};
  generic.has_msg_count = true;
  generic.msg_count = 1;
  generic.has_chain_id = true;
  std::strcpy(generic.chain_id, "cosmoshub-4");
  generic.has_chain_name = true;
  std::strcpy(generic.chain_name, "Cosmos");
  generic.has_denom = true;
  std::strcpy(generic.denom, "uatom");
  generic.has_message_type_prefix = true;
  std::strcpy(generic.message_type_prefix, "cosmos-sdk");
  ASSERT_TRUE(tendermint_signTxInit(&node, &generic, sizeof(generic), "uatom",
                                    TENDERMINT_SIGNING_GENERIC));
  ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));

  CosmosMsgAck cosmos_ack = {};
  receiveMessage(MessageType_MessageType_CosmosMsgAck, CosmosMsgAck_fields,
                 &cosmos_ack);
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_GENERIC));

  TendermintSignTx cosmos = {};
  cosmos.has_msg_count = true;
  cosmos.msg_count = 1;
  cosmos.has_chain_id = true;
  std::strcpy(cosmos.chain_id, "cosmoshub-4");
  ASSERT_TRUE(tendermint_signTxInit(&node, &cosmos, sizeof(cosmos), "uatom",
                                    TENDERMINT_SIGNING_COSMOS));
  ASSERT_TRUE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));

  OsmosisMsgAck osmosis_ack = {};
  receiveMessage(MessageType_MessageType_OsmosisMsgAck, OsmosisMsgAck_fields,
                 &osmosis_ack);
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
}

// The Tendermint abort only clears state, so the gate itself has to take the
// aborted transaction's approval screen down. An armed ceremony keeps its own.
TEST(Fsm, StaleAckTakesTheAbortedSignersScreenDown) {
  kk_test_board_init();
  fsm_init();
  fsm_abort_workflows();
  layoutHomeForced();
  keepkey_user_activity();  // or a due auto-lock takes the screen instead
  HDNode node = {};
  node.curve = &secp256k1_info;

  CosmosSignTx cosmos = {};
  cosmos.has_msg_count = true;
  cosmos.msg_count = 1;
  cosmos.has_account_number = true;
  cosmos.has_chain_id = true;
  std::strcpy(cosmos.chain_id, "cosmoshub-4");
  cosmos.has_sequence = true;
  ASSERT_TRUE(tendermint_signTxInit(&node, &cosmos, sizeof(cosmos), "uatom",
                                    TENDERMINT_SIGNING_COSMOS));
  leave_home();  // its last approval screen is still up
  ASSERT_EQ(AWAY_FROM_HOME, home_get_state());

  TxAck stale = {};
  stale.has_tx = true;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &stale);
  EXPECT_FALSE(tendermint_signingIsInited(TENDERMINT_SIGNING_COSMOS));
  EXPECT_EQ(AT_HOME, home_get_state())
      << "the aborted transaction is still on screen";

  ASSERT_TRUE(setup_stage(false, "english", "reset", 0, 0, false));
  setup_arm(SETUP_RESET);
  leave_home();
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &stale);
  EXPECT_TRUE(setup_isArmedAs(SETUP_RESET));
  EXPECT_EQ(AWAY_FROM_HOME, home_get_state())
      << "a stale ACK drew home over an armed ceremony";

  setup_abort();
  layoutHomeForced();
}

TEST(Fsm, StaleEthereumAckCannotReplaceARecoveryCeremony) {
  kk_test_board_init();
  fsm_init();
  setup_abort();
  fsm_test_clearLastFailure();

  ASSERT_TRUE(setup_stage(false, "english", "recovery", 0, 0, false));
  setup_arm(SETUP_RECOVERY);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));

  EthereumTxAck stale = {};
  receiveMessage(MessageType_MessageType_EthereumTxAck, EthereumTxAck_fields,
                 &stale);

  EXPECT_TRUE(setup_isArmedAs(SETUP_RECOVERY));
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode())
      << "the stale ACK was dropped without a terminal host response";

  setup_abort();
  layoutHomeForced();
}

// A preloaded ERC-7730 definition belongs to the signing request that follows
// it. A partial preload shows the slot's lifetime without a signed fixture: if
// the slot survived, the next chunk continues it; if it was discarded, the
// device demands offset zero again.
TEST(Fsm, Erc7730PreloadEndsAtEverySessionBoundary) {
  kk_test_board_init();
  fsm_init();
  const uint8_t head[6] = {'K', '7', '7', '3', 1, 1};
  const uint8_t length[4] = {0, 0, 1, 0};
  uint8_t id[32] = {7};
  uint32_t next = 0;
  bool complete = false;
  auto preload_head = [&]() {
    erc7730_catalog_clear_preload();
    return erc7730_catalog_preload_chunk(id, 0, 300, head, sizeof(head), &next,
                                         &complete);
  };
  auto continued = [&]() {
    return erc7730_catalog_preload_chunk(id, sizeof(head), 300, length,
                                         sizeof(length), &next, &complete);
  };

  for (auto boundary :
       {MessageType_MessageType_Initialize, MessageType_MessageType_Cancel,
        MessageType_MessageType_ClearSession,
        MessageType_MessageType_EthereumGetAddress,
        MessageType_MessageType_GetPublicKey,
        MessageType_MessageType_EthereumSignMessage,
        MessageType_MessageType_SignTx}) {
    ASSERT_EQ(preload_head(), ERC7730_CATALOG_MORE);
    EXPECT_TRUE(keepkey_before_message_dispatch(boundary));
    EXPECT_EQ(continued(), ERC7730_CATALOG_BAD_SEQUENCE) << boundary;
  }

  for (auto type : {MessageType_MessageType_EthereumSignTx,
                    MessageType_MessageType_EthereumSignTypedData}) {
    const uint8_t claim[256] = {METADATA_VERSION_CERTIFIED};
    signed_metadata_process(claim, sizeof(claim), METADATA_KEYID_DELEGATE);
    ASSERT_TRUE(signed_metadata_certified_claimed());
    ASSERT_EQ(preload_head(), ERC7730_CATALOG_MORE);
    const uint8_t empty[] = {0x12, 0};  // empty nonce or primary_type
    receiveEncodedMessage(type, empty, sizeof(empty));
    EXPECT_FALSE(signed_metadata_certified_claimed());
    EXPECT_EQ(continued(), ERC7730_CATALOG_BAD_SEQUENCE) << type;
  }
  ASSERT_EQ(preload_head(), ERC7730_CATALOG_MORE);
  session_clear(/*clear_pin=*/true);  // autolock and PIN revocation
  EXPECT_EQ(continued(), ERC7730_CATALOG_BAD_SEQUENCE);

  EthereumSignTypedData start{0, {}, "Mail", false, true};
  ASSERT_EQ(preload_head(), ERC7730_CATALOG_MORE);
  ASSERT_TRUE(eip712_stream_begin(&start, true));
  EXPECT_TRUE(
      keepkey_before_message_dispatch(MessageType_MessageType_EthereumSignTx));
  EXPECT_EQ(continued(), ERC7730_CATALOG_BAD_SEQUENCE);
  // A new definition ends any older certified workflow, and with it the
  // preload that workflow was using, before its own chunks begin.
  erc7730_workflow_state()->phase = ERC7730_WORKFLOW_REPLAY;
  EXPECT_TRUE(keepkey_before_message_dispatch(
      MessageType_MessageType_EthereumClearSignDefinition));
  EXPECT_EQ(erc7730_workflow_state()->phase, ERC7730_WORKFLOW_IDLE);

  for (auto consumer : {MessageType_MessageType_EthereumClearSignDefinition,
                        MessageType_MessageType_EthereumSignTx,
                        MessageType_MessageType_EthereumSignTypedData}) {
    ASSERT_EQ(preload_head(), ERC7730_CATALOG_MORE);
    EXPECT_TRUE(keepkey_before_message_dispatch(consumer));
    EXPECT_EQ(continued(), ERC7730_CATALOG_MORE) << consumer;
  }
  erc7730_catalog_clear_preload();
}

// A definition refused for AdvancedMode discards the partial preload too, so
// a later chunk cannot continue it. D-007 (ledger D8): a definition's tier is
// known only once it is complete, so a well-formed partial chunk is accepted
// without AdvancedMode; an uncertified definition is refused at completion
// (Erc7730Certified tests).
TEST(Fsm, Erc7730DefinitionRefusedWithoutAdvancedModeClearsPreload) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  LoadDevice load = allLoad();
  storage_loadDevice(&load);
  ASSERT_TRUE(storage_isInitialized());
  const uint8_t head[6] = {'K', '7', '7', '3', 1, 1};
  const uint8_t length[4] = {0, 0, 1, 0};
  uint8_t id[32] = {7};
  uint32_t next = 0;
  bool complete = false;
  erc7730_catalog_clear_preload();
  ASSERT_EQ(erc7730_catalog_preload_chunk(id, 0, 300, head, sizeof(head), &next,
                                          &complete),
            ERC7730_CATALOG_MORE);

  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  EthereumClearSignDefinition definition{};
  definition.definition_id.size = sizeof(id);
  std::memcpy(definition.definition_id.bytes, id, sizeof(id));
  definition.offset = sizeof(head);
  definition.total_length = 300;
  // Empty: refused by the handler before the catalog sees it, so the clear
  // checked below is the handler's own.
  definition.data.size = 0;
  fsm_test_clearLastFailure();
  fsm_msgEthereumClearSignDefinition(&definition);
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_EQ(erc7730_catalog_preload_chunk(id, sizeof(head), 300, length,
                                          sizeof(length), &next, &complete),
            ERC7730_CATALOG_BAD_SEQUENCE);

  ASSERT_EQ(erc7730_catalog_preload_chunk(id, 0, 300, head, sizeof(head), &next,
                                          &complete),
            ERC7730_CATALOG_MORE);
  definition.data.size = sizeof(length);
  std::memcpy(definition.data.bytes, length, sizeof(length));
  fsm_test_clearLastFailure();
  fsm_msgEthereumClearSignDefinition(&definition);
  EXPECT_EQ((FailureType)0, fsm_test_lastFailureCode());
  erc7730_catalog_clear_preload();
}

// Pre-0.8 Solidity masks an address argument's high bytes, so a dirty spender
// word still grants the allowance. It must not slip past the approval policy
// into generic signing.
TEST(Fsm, DirtySpenderWordCannotBypassApprovalPolicy) {
  kk_test_board_init();
  fsm_init();
  for (bool unlimited : {true, false}) {
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(0, 1));

    EthereumSignTx msg = {};
    msg.has_chain_id = true;
    msg.chain_id = 1;
    msg.has_gas_price = msg.has_gas_limit = true;
    msg.gas_price.size = msg.gas_limit.size = 1;
    msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
    msg.has_to = true;
    msg.to.size = 20;
    msg.to.bytes[0] = 1;
    msg.has_data_length = msg.has_data_initial_chunk = true;
    msg.data_length = msg.data_initial_chunk.size = 68;
    memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
    msg.data_initial_chunk.bytes[4] = 0x01;  // dirty high byte
    memset(msg.data_initial_chunk.bytes + 16, 0x22, 20);
    memset(msg.data_initial_chunk.bytes + 36, unlimited ? 0xff : 0x00, 32);
    msg.data_initial_chunk.bytes[67] = 1;

    HDNode node = {};
    const uint8_t seed[32] = {1};
    ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
    ethereum_signing_init(&msg, &node, false);

    EXPECT_FALSE(ethereum_signing_isInProgress());
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    EXPECT_EQ(2, kkconfirm_drain()) << "a screen ran before the refusal";
  }
}

namespace {

const uint8_t kUsdc[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                           0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                           0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
// The spender is 0x2222...2222; checksummed, as the warning shows it.
const char kSpender[] = "0x2222222222222222222222222222222222222222";

EthereumSignTx usdcApproval(uint8_t amount_byte) {
  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  memcpy(msg.to.bytes, kUsdc, 20);
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 68;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memset(msg.data_initial_chunk.bytes + 16, 0x22, 20);
  memset(msg.data_initial_chunk.bytes + 36, amount_byte, 32);
  return msg;
}

struct Shown {
  std::vector<std::string> titles, bodies;
  bool signature = false;
};

// Any signature field, the DER form included, makes a reply a signature.
bool replySigns(const EthereumTxRequest& r) {
  return r.has_signature_r || r.has_signature_s || r.has_signature_v ||
         r.has_signature_der;
}

// Runs signing with `yes` accepted screens, then rejects the next.
Shown signApproval(EthereumSignTx* msg, int yes) {
  kk_test_board_init();
  fsm_init();
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  Shown shown;
  HDNode node = {};
  const uint8_t seed[32] = {1};
  if (!kkconfirm_preload(yes, 1) ||
      !hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node)) {
    ADD_FAILURE() << "Setup failed; nothing was signed";
    return shown;
  }
  kk_test_set_message_hook([&](MessageType id, const void* reply) {
    if (id == MessageType_MessageType_EthereumTxRequest &&
        replySigns(*static_cast<const EthereumTxRequest*>(reply)))
      shown.signature = true;
  });
  kkconfirm_capture_start();
  ethereum_signing_init(msg, &node, true);
  kk_test_set_message_hook({});
  shown.bodies = kkconfirm_capture_finish();
  shown.titles = kkconfirm_captured_titles();
  kkconfirm_drain();
  return shown;
}

}  // namespace

// Owner decision 2026-10-07: an unlimited approve is signed, never refused,
// after a warning that names the full spender and the token. The warning is
// the first screen, and a non-canonical zero value does not change that.
TEST(Fsm, UnlimitedApprovalSignsAfterTheWarning) {
  EthereumSignTx msg = usdcApproval(0xff);
  msg.has_value = true;
  msg.value.size = 32;  // Non-canonical spelling of zero.
  Shown shown = signApproval(&msg, 3);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
      << fsm_test_lastFailureMessage();
  EXPECT_TRUE(shown.signature);
  EXPECT_FALSE(ethereum_signing_isInProgress());
  ASSERT_EQ(3u, shown.titles.size()) << ::testing::PrintToString(shown.titles);
  EXPECT_EQ("UNLIMITED approval", shown.titles[0]);
  EXPECT_EQ(std::string("Allow ") + kSpender + " to spend ALL your USDC",
            shown.bodies[0]);
  EXPECT_EQ("Approve", shown.titles[1]);
  EXPECT_EQ(std::string("Unlock full USDC balance for withdrawal by ") +
                kSpender + "?",
            shown.bodies[1]);
  EXPECT_EQ("Transaction", shown.titles[2]);
}

namespace {

// A call to a contract the token table does not list (0x4242...), zero value.
EthereumSignTx unlistedCall(const char* selector, size_t length) {
  EthereumSignTx msg = usdcApproval(0x00);
  memset(msg.to.bytes, 0x42, 20);
  msg.data_length = msg.data_initial_chunk.size = length;
  memset(msg.data_initial_chunk.bytes, 0, sizeof(msg.data_initial_chunk.bytes));
  memcpy(msg.data_initial_chunk.bytes, selector, 4);
  memset(msg.data_initial_chunk.bytes + 16, 0x22, 20);
  if (length == 100) memset(msg.data_initial_chunk.bytes + 48, 0x33, 20);
  msg.data_initial_chunk.bytes[length - 1] = 7;
  return msg;
}

std::string lastBody(const Shown& shown, const char* title) {
  for (size_t i = shown.titles.size(); i-- > 0;)
    if (shown.titles[i] == title) return shown.bodies[i];
  return "";
}

// The body of the final screen, which must be titled `title`.
std::string finalBody(const Shown& shown, const char* title) {
  EXPECT_EQ(shown.titles.size(), shown.bodies.size());
  if (shown.titles.empty() || shown.bodies.size() != shown.titles.size()) {
    ADD_FAILURE() << "No final screen";
    return "";
  }
  EXPECT_EQ(title, shown.titles.back())
      << ::testing::PrintToString(shown.titles);
  return shown.titles.back() == title ? shown.bodies.back() : "";
}

}  // namespace

// The last screen says what the transaction sends, not "the message".
TEST(Fsm, FinalScreenNamesWhatIsSent) {
  ScopedFlash flash;  // storage_init(): the policy table this test sets
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const char* approval = "Send the approval change from your wallet";
  const struct {
    const char* selector;
    size_t length;
    const char* phrase;
  } cases[] = {
      {"\x09\x5e\xa7\xb3", 68, approval},
      {"\xa2\x2c\xb4\x65", 68, approval},
      {"\x39\x50\x93\x51", 68, approval},
      {"\xa9\x05\x9c\xbb", 68, "Send the tokens from your wallet"},
      {"\x23\xb8\x72\xdd", 100, "Send the request from your wallet"},
      {"\x42\x84\x2e\x0e", 100, "Send the request from your wallet"},
  };
  for (const auto& c : cases) {
    EthereumSignTx msg = unlistedCall(c.selector, c.length);
    if (memcmp(c.selector, "\xa2\x2c\xb4\x65", 4) == 0) {
      msg.data_initial_chunk.bytes[67] = 1;
    }
    Shown shown = signApproval(&msg, 20);
    EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
        << fsm_test_lastFailureMessage();
    EXPECT_TRUE(shown.signature);
    const std::string last = finalBody(shown, "Transaction");
    EXPECT_EQ(0u, last.find(c.phrase))
        << ::testing::PrintToString(shown.bodies);
    EXPECT_EQ(std::string::npos, last.find("message"));
  }
  auto revoke = unlistedCall("\xa2\x2c\xb4\x65", 68);
  revoke.data_initial_chunk.bytes[67] = 0;
  for (auto msg :
       {revoke, usdcApproval(0), unlistedCall("\xa4\x57\xc2\xd7", 68)})
    EXPECT_EQ(0u,
              finalBody(signApproval(&msg, 20), "Transaction").find(approval));
  // Unreviewed contract data, accepted through the NOT VERIFIED warning.
  EthereumSignTx other = unlistedCall("\xde\xad\xbe\xef", 68);
  Shown shown = signApproval(&other, 20);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
      << fsm_test_lastFailureMessage();
  EXPECT_TRUE(shown.signature);
  // Here the data hash follows the Transaction screen, and nothing else.
  ASSERT_EQ((std::vector<std::string>{"Send", "NOT VERIFIED", "Unverified Call",
                                      "Unverified Call", "Transaction",
                                      "Ethereum Data Hash"}),
            shown.titles);
  EXPECT_EQ(0u, shown.bodies.at(4).find("Send the request from your wallet"))
      << ::testing::PrintToString(shown.bodies);
  for (const char* selector : {"\x69\x28\xe7\x4b", "\xb0\xc1\x99\x12",
                               "\x2b\x99\xe5\x06", "\xee\x07\x2b\xaf"}) {
    auto msg = unlistedCall(selector, 132);
    msg.data_initial_chunk.bytes[131] = 1;
    EXPECT_FALSE(lastBody(signApproval(&msg, 20), "DELEGATECALL").empty());
  }
  for (bool call : {false, true}) {
    for (int n : {13, 132}) {
      auto msg = unlistedCall("\x6a\x76\x12\x02", n);
      msg.has_to = call;
      shown = signApproval(&msg, 20);
      EXPECT_EQ(call && n == 132, !lastBody(shown, "DELEGATECALL").empty());
      EXPECT_EQ(!call,
                lastBody(shown, "Unverified Call").find("Init code") == 0);
    }
  }
}

TEST(Fsm, ADerOnlyReplyIsASignature) {
  EthereumTxRequest r = {};
  EXPECT_FALSE(replySigns(r));
  r.has_signature_der = true;
  EXPECT_TRUE(replySigns(r));
}

// A refusal of the request's shape is not the user declining it.
TEST(Fsm, ShortFirstChunkIsRefusedAsMalformedNotDeclined) {
  ScopedFlash flash;  // storage_init(): the policy table this test sets
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  // Below the selector, and one byte short of min(data_total, 132) = 68.
  Shown shown;
  for (pb_size_t size : {3, 67}) {
    EthereumSignTx msg = unlistedCall("\xde\xad\xbe\xef", 68);
    msg.data_initial_chunk.size = size;
    shown = signApproval(&msg, 20);
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode())
        << size;
    EXPECT_EQ(std::string("Data arrived in a shape the device will not sign"),
              fsm_test_lastFailureMessage());
    EXPECT_FALSE(ethereum_signing_isInProgress());
    EXPECT_FALSE(shown.signature);
    EXPECT_EQ(0u, std::count(shown.titles.begin(), shown.titles.end(),
                             "NOT VERIFIED"))
        << size;
  }
  // Control: the same call with its whole first chunk reaches the warning, and
  // declining it is a decline. The Send screen comes first and is accepted.
  EthereumSignTx whole = unlistedCall("\xde\xad\xbe\xef", 68);
  shown = signApproval(&whole, 1);
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(
      1u, std::count(shown.titles.begin(), shown.titles.end(), "NOT VERIFIED"))
      << ::testing::PrintToString(shown.titles);
}

// A standard token call that also moves native value is not reviewed as one.
TEST(Fsm, TokenCallWithNativeValueStillHitsNotVerified) {
  ScopedFlash flash;  // storage_init(): the policy table this test sets
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  for (const auto& c : {std::make_pair("\x23\xb8\x72\xdd", (size_t)100),
                        std::make_pair("\x39\x50\x93\x51", (size_t)68),
                        std::make_pair("\x42\x84\x2e\x0e", (size_t)100)}) {
    EthereumSignTx msg = unlistedCall(c.first, c.second);
    msg.has_value = true;
    msg.value.size = 1;
    msg.value.bytes[0] = 1;
    // The Send screen is accepted; the warning that follows is declined.
    // No token review (Token transfer, Raise allowance, NFT transfer) comes
    // between them.
    Shown shown = signApproval(&msg, 1);
    EXPECT_EQ((std::vector<std::string>{"Send", "NOT VERIFIED"}), shown.titles);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_FALSE(shown.signature);
  }
}

// A NO on a token-call review ends signing there: nothing after it is shown.
TEST(Fsm, TokenCallReviewsHonourADecline) {
  storage_setPolicy("AdvancedMode", false);
  ASSERT_FALSE(storage_isPolicyEnabled("AdvancedMode"));
  const struct {
    const char* selector;
    size_t length;
    uint8_t last;
    const char* title;
  } cases[] = {
      {"\xa2\x2c\xb4\x65", 68, 1, "Approve ALL"},
      {"\xa2\x2c\xb4\x65", 68, 0, "Revoke approval"},
      {"\x39\x50\x93\x51", 68, 7, "Raise allowance"},
      {"\xa4\x57\xc2\xd7", 68, 7, "Lower allowance"},
      {"\x23\xb8\x72\xdd", 100, 7, "Token transfer"},
      {"\x42\x84\x2e\x0e", 100, 7, "NFT transfer"},
  };
  for (const auto& c : cases) {
    EthereumSignTx msg = unlistedCall(c.selector, c.length);
    msg.data_initial_chunk.bytes[c.length - 1] = c.last;
    Shown shown = signApproval(&msg, 0);
    ASSERT_EQ(1u, shown.titles.size())
        << c.title << ::testing::PrintToString(shown.titles);
    EXPECT_EQ(0u, shown.titles[0].rfind(c.title, 0)) << shown.titles[0];
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode())
        << c.title;
    EXPECT_FALSE(ethereum_signing_isInProgress()) << c.title;
  }
}

namespace {

struct Streamed {
  std::vector<std::string> titles;
  bool signature = false;
};

// AdvancedMode, a Safe execTransaction to 0x4242... whose first chunk holds
// `first` bytes and whose `operation` word (bytes 100..131) has `op_byte` set
// to 1 (0: the word is zero, a CALL). `yes` screens are accepted, the next
// declined; the rest of the calldata is sent in one EthereumTxAck.
Streamed streamSafeExec(uint32_t first, uint32_t op_byte, int yes) {
  kk_test_board_init();
  fsm_init();
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ScopedFlash flash;  // a policy needs storage
  Streamed out;
  if (!storage_setPolicy("AdvancedMode", true)) {
    ADD_FAILURE() << "AdvancedMode could not be set";
    return out;
  }
  std::vector<uint8_t> data(4 + 10 * 32, 0);
  memcpy(data.data(), "\x6a\x76\x12\x02", 4);
  if (op_byte) data[op_byte] = 1;
  EthereumSignTx msg = usdcApproval(0x00);
  memset(msg.to.bytes, 0x42, 20);
  msg.data_length = data.size();
  msg.data_initial_chunk.size = first;
  memcpy(msg.data_initial_chunk.bytes, data.data(), first);
  HDNode node = {};
  const uint8_t seed[32] = {1};
  if (!kkconfirm_preload(yes, 1) ||
      !hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node)) {
    ADD_FAILURE() << "Setup failed; nothing was signed";
    return out;
  }
  kk_test_set_message_hook([&](MessageType id, const void* reply) {
    if (id == MessageType_MessageType_EthereumTxRequest &&
        replySigns(*static_cast<const EthereumTxRequest*>(reply)))
      out.signature = true;
  });
  kkconfirm_capture_start();
  ethereum_signing_init(&msg, &node, true);
  if (ethereum_signing_isInProgress()) {
    EthereumTxAck ack = {};
    ack.has_data_chunk = true;
    ack.data_chunk.size = data.size() - first;
    memcpy(ack.data_chunk.bytes, data.data() + first, ack.data_chunk.size);
    ethereum_signing_txack(&ack);
  }
  kkconfirm_capture_finish();
  out.titles = kkconfirm_captured_titles();
  kk_test_set_message_hook({});
  kkconfirm_drain();
  return out;
}

}  // namespace

// AdvancedMode streams undecodable calldata after its selector, so a Safe
// exec's `operation` word may arrive after init. Its DELEGATECALL warning
// comes before the hash and fee screens, wherever the word's nonzero byte
// lies: past the first chunk, or inside a first chunk that stops short of the
// whole word. Declining the warning signs nothing and shows nothing after it.
TEST(Fsm, StreamedSafeDelegatecallIsWarnedOfBeforeTheFee) {
  const struct {
    uint32_t first, op_byte;
  } cases[] = {{4, 131}, {100, 131}, {120, 131}, {120, 110}, {131, 100}};
  for (const auto& c : cases) {
    SCOPED_TRACE(::testing::Message()
                 << "first " << c.first << " op byte " << c.op_byte);
    Streamed signed_ = streamSafeExec(c.first, c.op_byte, 4);
    EXPECT_TRUE(signed_.signature);
    EXPECT_EQ((std::vector<std::string>{"Send", "DELEGATECALL",
                                        "Ethereum Data Hash", "Transaction"}),
              signed_.titles);

    // The recipient is accepted, the warning declined.
    Streamed declined = streamSafeExec(c.first, c.op_byte, 1);
    EXPECT_FALSE(declined.signature);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_EQ((std::vector<std::string>{"Send", "DELEGATECALL"}),
              declined.titles);
    EXPECT_FALSE(ethereum_signing_isInProgress());
  }
  // A CALL is not warned of; its fee is still the last screen.
  Streamed call = streamSafeExec(4, 0, 3);
  EXPECT_TRUE(call.signature);
  EXPECT_EQ(
      (std::vector<std::string>{"Send", "Ethereum Data Hash", "Transaction"}),
      call.titles);
}

// A 78-digit amount is never split across screens, and an unlimited approve
// still shows its own warning first.
TEST(Fsm, LargeAmountsStayWholeOnOneScreen) {
  ScopedFlash flash;  // storage_init(): the policy table this test sets
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const std::string max256 =
      "11579208923731619542357098500868790785326998466564056403945758400791312"
      "9639935";
  const std::string max255 =
      "57896044618658097711785492504343953926634992332820282019728792003956564"
      "819967";
  for (const auto& c : {std::make_pair("\xa9\x05\x9c\xbb", max256),
                        std::make_pair("\x09\x5e\xa7\xb3", max255),
                        std::make_pair("\x23\xb8\x72\xdd", max256)}) {
    const size_t length =
        memcmp(c.first, "\x23\xb8\x72\xdd", 4) == 0 ? 100 : 68;
    EthereumSignTx msg = unlistedCall(c.first, length);
    memset(msg.data_initial_chunk.bytes + length - 32, 0xff, 32);
    if (c.second == max255) msg.data_initial_chunk.bytes[length - 32] = 0x7f;
    Shown shown = signApproval(&msg, 20);
    EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
        << fsm_test_lastFailureMessage();
    EXPECT_TRUE(shown.signature);
    size_t holders = 0;
    for (const auto& body : shown.bodies)
      if (body.find(c.second) != std::string::npos) holders++;
    EXPECT_EQ(1u, holders) << ::testing::PrintToString(shown.bodies);
  }
  EthereumSignTx unlimited = unlistedCall("\x09\x5e\xa7\xb3", 68);
  memset(unlimited.data_initial_chunk.bytes + 36, 0xff, 32);
  Shown shown = signApproval(&unlimited, 1);  // page 1 of 2 accepted
  ASSERT_EQ((std::vector<std::string>{"UNLIMITED approval 1/2",
                                      "UNLIMITED approval 2/2"}),
            shown.titles);
  ASSERT_EQ(2u, shown.bodies.size());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_FALSE(shown.signature);
  EXPECT_EQ(std::string("Allow 0x2222222222222222222222222222222222222222 to "
                        "spend ALL your "
                        "0x4242424242424242424242424242424242424242"),
            shown.bodies[0] + shown.bodies[1]);
}

TEST(Fsm, DecliningTheUnlimitedWarningSignsNothing) {
  EthereumSignTx msg = usdcApproval(0xff);
  Shown shown = signApproval(&msg, 0);
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(ethereum_signing_isInProgress());
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("UNLIMITED approval", shown.titles[0]);
}

// increaseAllowance(spender, 2^256-1) grants the same allowance as an
// unlimited approve, so it gets the same warning, first. A finite one does not.
TEST(Fsm, UnlimitedIncreaseAllowanceShowsTheWarningFirst) {
  EthereumSignTx msg = usdcApproval(0xff);
  memcpy(msg.data_initial_chunk.bytes, "\x39\x50\x93\x51", 4);
  Shown shown = signApproval(&msg, 0);
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_FALSE(ethereum_signing_isInProgress());
  ASSERT_EQ(1u, shown.titles.size());
  EXPECT_EQ("UNLIMITED approval", shown.titles[0]);
  EXPECT_EQ(std::string("Allow ") + kSpender + " to spend ALL your USDC",
            shown.bodies[0]);

  msg = usdcApproval(0x00);
  memcpy(msg.data_initial_chunk.bytes, "\x39\x50\x93\x51", 4);
  msg.data_initial_chunk.bytes[67] = 1;
  shown = signApproval(&msg, 0);
  EXPECT_EQ(0, std::count(shown.titles.begin(), shown.titles.end(),
                          "UNLIMITED approval"));
}

// Control: a finite approve has no warning and reads as before.
TEST(Fsm, FiniteApprovalHasNoUnlimitedWarning) {
  EthereumSignTx msg = usdcApproval(0x00);
  msg.data_initial_chunk.bytes[67] = 1;
  Shown shown = signApproval(&msg, 3);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
      << fsm_test_lastFailureMessage();
  EXPECT_TRUE(shown.signature);
  EXPECT_EQ(
      (std::vector<std::string>{"Approve 1/2", "Approve 2/2", "Transaction"}),
      shown.titles);
  const std::string review = shown.bodies[0] + shown.bodies[1];
  EXPECT_EQ(0u, review.find("Approve withdrawal of up to 0.000001 USDC by"))
      << review;
  EXPECT_NE(std::string::npos, review.find(kSpender)) << review;
}

// A THORChain deposit of an unlisted token shows the raw amount. The largest
// one, 2^256 - 1 (78 digits), renders in full and the transaction signs.
TEST(Fsm, ThorchainDepositOfAnUnknownTokenSignsTheLargestAmount) {
  static const char kMemo[] =
      "=:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:0";
  const size_t memo_len = sizeof(kMemo) - 1;
  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  for (size_t i = 0; i < 20; i++) {
    const char byte[3] = {THOR_ROUTER[2 * i], THOR_ROUTER[2 * i + 1], 0};
    msg.to.bytes[i] = (uint8_t)strtoul(byte, nullptr, 16);
  }
  uint8_t* d = msg.data_initial_chunk.bytes;
  memcpy(d, THOR_SELECTOR_DEPOSIT, 4);
  memset(d + 4 + 12, 0x11, 20);       // vault
  memset(d + 4 + 32 + 12, 0x42, 20);  // an unlisted token
  memset(d + 4 + 2 * 32, 0xff, 32);   // amount 2^256 - 1
  d[4 + 3 * 32 + 31] = 0x80;          // memo offset
  d[4 + 4 * 32 + 31] = (uint8_t)memo_len;
  memcpy(d + 4 + 5 * 32, kMemo, memo_len);
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size =
      4 + 5 * 32 + ((memo_len + 31) / 32) * 32;
  ASSERT_EQ(UnknownToken, tokenByChainAddress(1, d + 4 + 32 + 12));

  Shown shown = signApproval(&msg, 20);
  EXPECT_EQ(0, static_cast<int>(fsm_test_lastFailureCode()))
      << fsm_test_lastFailureMessage();
  EXPECT_TRUE(shown.signature);
  EXPECT_FALSE(ethereum_signing_isInProgress());
  ASSERT_FALSE(shown.titles.empty());
  EXPECT_EQ("Transaction", shown.titles.back())
      << ::testing::PrintToString(shown.titles);
  std::string pages;  // A long body is paged; nothing is cut.
  for (const std::string& page : shown.bodies) pages += page;
  EXPECT_NE(std::string::npos,
            pages.find("amount 115792089237316195423570985008687907853269984665"
                       "640564039457584007913129639935 unformatted"))
      << pages;
}
/* SRS R-1.4 at the signing path: a certified claim that cannot be honoured
 * (here, an envelope whose certificate is garbage) is refused before any
 * screen -- not downgraded to the raw review. The no-claim control signs the
 * same calldata through the ordinary review, so the refusal is the claim's. */
TEST(Fsm, FailedCertifiedClaimIsRefusedBeforeAnyScreen) {
  kk_test_board_init();
  fsm_init();

  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  msg.to.bytes[0] = 1;
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 36;
  memcpy(msg.data_initial_chunk.bytes, "\xde\xad\xbe\xef",
         4);  // no native decoder
  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));

  for (bool claimed : {true, false}) {
    SCOPED_TRACE(claimed ? "certified claim" : "no claim (control)");
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(0, 1));
    if (claimed) {
      uint8_t envelope[1 + 139 + 80] = {METADATA_VERSION_CERTIFIED};
      EXPECT_EQ(METADATA_MALFORMED,
                signed_metadata_process(envelope, sizeof(envelope),
                                        METADATA_KEYID_DELEGATE));
      ASSERT_TRUE(signed_metadata_certified_claimed());
    }
    EthereumSignTx tx = msg;
    ethereum_signing_init(&tx, &node, false);

    EXPECT_FALSE(ethereum_signing_isInProgress());
    if (claimed) {
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_EQ(2, kkconfirm_drain()) << "a screen ran before the refusal";
      EXPECT_FALSE(signed_metadata_certified_claimed());
    } else {
      EXPECT_EQ(FailureType_Failure_ActionCancelled,
                fsm_test_lastFailureCode());
      EXPECT_NE(2, kkconfirm_drain()) << "the review never ran";
    }
  }
}

// An unknown token is named by its full contract address. The body is
// longer than one page, so confirm() pages it; nothing is cut.
TEST(Fsm, UnlimitedApprovalOfAnUnknownTokenNamesItsContract) {
  EthereumSignTx msg = usdcApproval(0xff);
  memset(msg.to.bytes, 0x33, 20);
  Shown shown = signApproval(&msg, 6);
  ASSERT_LE(3u, shown.titles.size()) << ::testing::PrintToString(shown.titles);
  EXPECT_EQ("UNLIMITED approval 1/2", shown.titles[0]);
  EXPECT_EQ("UNLIMITED approval 2/2", shown.titles[1]);
  EXPECT_EQ(0u, shown.bodies[0].find(std::string("Allow ") + kSpender));
  EXPECT_EQ(std::string("Allow ") + kSpender +
                " to spend ALL your 0x3333333333333333333333333333333333333333",
            shown.bodies[0] + shown.bodies[1]);
  // The unknown-token review then shows UNLIMITED and the whole number, which
  // an ERC-721 reads as the token ID.
  const std::string number =
      "1157920892373161954235709850086879078532699846656405640"
      "39457584007913129639935";
  std::string review;
  size_t holders = 0;
  for (size_t i = 2; i < shown.titles.size(); i++) {
    if (shown.titles[i].rfind("Approve", 0) != 0) continue;
    review += shown.bodies[i];
    if (shown.bodies[i].find(number) != std::string::npos) holders++;
  }
  EXPECT_NE(std::string::npos,
            review.find("UNLIMITED amount or token ID: " + number + "?"))
      << review;
  EXPECT_EQ(1u, holders) << "a page break landed inside the number";
}

// Native value or trailing calldata make it no standard approve, but the
// warning still comes first, before any generic or blind-signing screen.
TEST(Fsm, NonStandardUnlimitedApprovalShowsTheWarningFirst) {
  for (bool trailing : {false, true}) {
    EthereumSignTx msg = usdcApproval(0xff);
    if (trailing) {
      msg.data_length = msg.data_initial_chunk.size = 69;
    } else {
      msg.has_value = true;
      msg.value.size = 1;
      msg.value.bytes[0] = 1;  // A payable token may accept value.
    }
    Shown shown = signApproval(&msg, 0);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    ASSERT_EQ(1u, shown.titles.size()) << trailing;
    EXPECT_EQ("UNLIMITED approval", shown.titles[0]) << trailing;
  }
}
// These calls skip the ordinary send prompt. The warning itself must
// consume the decline, and no signature may precede the failure.
static void declineUnlimitedApproval(EthereumSignTx* msg, HDNode* node) {
  bool signature = false;
  kk_test_set_message_hook([&](MessageType id, const void* reply) {
    if (id == MessageType_MessageType_EthereumTxRequest &&
        replySigns(*static_cast<const EthereumTxRequest*>(reply)))
      signature = true;
  });
  kkconfirm_capture_start();
  ethereum_signing_init(msg, node, false);
  kk_test_set_message_hook({});
  kkconfirm_capture_finish();
  EXPECT_EQ((std::vector<std::string>{"UNLIMITED approval 1/2"}),
            kkconfirm_captured_titles());
  EXPECT_FALSE(signature);
}

TEST(Fsm, PaddedZeroUnlimitedApprovalIsReviewedNotSigned) {
  kk_test_board_init();
  fsm_init();
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(0, 1));

  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  msg.to.bytes[0] = 1;
  msg.has_value = true;
  msg.value.size = 32;  // Non-canonical spelling of zero.
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 68;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);

  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  declineUnlimitedApproval(&msg, &node);

  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_EQ(0u, msg.value.size)
      << "the global ERC-20 classifier never saw canonical zero";
  // Unlimited is reviewed, not refused (owner policy 2026-10-03): the first
  // review screen consumed the preloaded decline, and nothing was signed.
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain()) << "the approval was never reviewed";
}
TEST(Fsm, NativeValueUnlimitedApprovalIsReviewedNotSigned) {
  kk_test_board_init();
  fsm_init();
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(0, 1));

  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  msg.to.bytes[0] = 1;
  msg.has_value = true;
  msg.value.size = 1;
  msg.value.bytes[0] = 1;  // A payable token may accept value with approve.
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 68;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);

  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  declineUnlimitedApproval(&msg, &node);

  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_EQ(1u, msg.value.size);
  // Unlimited is reviewed, not refused (owner policy 2026-10-03): the first
  // review screen consumed the preloaded decline, and nothing was signed.
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain()) << "the approval was never reviewed";
}
TEST(Fsm, TrailingCalldataUnlimitedApprovalIsReviewedNotSigned) {
  kk_test_board_init();
  fsm_init();
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(0, 1));

  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_gas_price = msg.has_gas_limit = true;
  msg.gas_price.size = msg.gas_limit.size = 1;
  msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
  msg.has_to = true;
  msg.to.size = 20;
  msg.to.bytes[0] = 1;
  msg.has_value = true;
  msg.value.size = 1;
  msg.value.bytes[0] = 1;  // A payable token may accept value with approve.
  msg.has_data_length = msg.has_data_initial_chunk = true;
  msg.data_length = msg.data_initial_chunk.size = 69;
  memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);

  HDNode node = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
  declineUnlimitedApproval(&msg, &node);

  EXPECT_FALSE(ethereum_signing_isInProgress());
  EXPECT_EQ(1u, msg.value.size);
  // Unlimited is reviewed, not refused (owner policy 2026-10-03): the first
  // review screen consumed the preloaded decline, and nothing was signed.
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain()) << "the approval was never reviewed";
}
TEST(Fsm, SplitCalldataCannotBypassUnlimitedApprovalRefusal) {
  for (size_t initial : {1u, 2u, 3u, 4u, 16u, 67u}) {
    kk_test_board_init();
    fsm_init();
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(0, 1));

    EthereumSignTx msg = {};
    msg.has_chain_id = true;
    msg.chain_id = 1;
    msg.has_gas_price = msg.has_gas_limit = true;
    msg.gas_price.size = msg.gas_limit.size = 1;
    msg.gas_price.bytes[0] = msg.gas_limit.bytes[0] = 1;
    msg.has_to = true;
    msg.to.size = 20;
    msg.to.bytes[0] = 1;
    msg.has_value = true;
    msg.value.size = 1;
    msg.value.bytes[0] = 1;  // A payable token may accept value with approve.
    msg.has_data_length = msg.has_data_initial_chunk = true;
    msg.data_length = 68;
    msg.data_initial_chunk.size = initial;
    memcpy(msg.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
    memset(msg.data_initial_chunk.bytes + 36, 0xff, 32);

    HDNode node = {};
    const uint8_t seed[32] = {1};
    ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &node));
    ethereum_signing_init(&msg, &node, false);

    EXPECT_FALSE(ethereum_signing_isInProgress());
    EXPECT_EQ(1u, msg.value.size);
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    EXPECT_EQ(2, kkconfirm_drain())
        << "a generic-signing confirmation ran before the global refusal";
  }
}

/* Address-book ClearSign through the real USB dispatch: EthereumTxMetadata
 * carrying the vault's KKABPRF1 proof, then EthereumSignTx, as KeepKey Desktop
 * sends them. Vectors are signed by the "all" wallet's attestor key. */
#include "contact_book_vectors.h"
namespace {
std::vector<uint8_t> contactHex(const char* value) {
  std::vector<uint8_t> out;
  for (size_t i = 0; value[i] && value[i + 1]; i += 2) {
    unsigned byte = 0;
    sscanf(value + i, "%2x", &byte);
    out.push_back(static_cast<uint8_t>(byte));
  }
  return out;
}

const char kAliceChecksum[] = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";

void sendContactProof(const std::vector<uint8_t>& bytes) {
  EthereumTxMetadata meta = {};
  meta.has_signed_payload = true;
  meta.signed_payload.size = bytes.size();
  std::memcpy(meta.signed_payload.bytes, bytes.data(), bytes.size());
  meta.has_metadata_version = true;  // hdwallet always writes it (as 0)
  receiveMessage(MessageType_MessageType_EthereumTxMetadata,
                 EthereumTxMetadata_fields, &meta);
}

void sendContactProof(const char* proof) {
  sendContactProof(contactHex(proof));
}

EthereumSignTx contactTx(const uint8_t to[20]) {
  EthereumSignTx tx = {};
  tx.address_n_count = 5;
  const uint32_t path[5] = {0x8000002c, 0x8000003c, 0x80000000, 0, 0};
  std::memcpy(tx.address_n, path, sizeof(path));
  tx.has_chain_id = true;
  tx.chain_id = 1;
  tx.has_nonce = tx.has_gas_price = tx.has_gas_limit = true;
  tx.nonce.size = tx.gas_price.size = tx.gas_limit.size = 1;
  tx.gas_price.bytes[0] = tx.gas_limit.bytes[0] = 1;
  tx.has_to = true;
  tx.to.size = 20;
  std::memcpy(tx.to.bytes, to, 20);
  tx.has_value = true;
  tx.value.size = 8;
  const uint8_t one_eth[8] = {0x0d, 0xe0, 0xb6, 0xb3, 0xa7, 0x64, 0, 0};
  std::memcpy(tx.value.bytes, one_eth, 8);
  return tx;
}

/* Runs `tx` through dispatch, accepting `yes` screens and rejecting the next;
 * returns the bodies shown. */
std::vector<std::string> contactReview(const EthereumSignTx& tx, int yes) {
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  EXPECT_TRUE(kkconfirm_preload(yes, 1));
  kkconfirm_capture_start();
  receiveMessage(MessageType_MessageType_EthereumSignTx, EthereumSignTx_fields,
                 &tx);
  auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  return screens;
}

class ContactBookSigning : public ::testing::Test {
 protected:
  ScopedFlash flash;
  std::vector<uint8_t> alice = contactHex(kAliceChecksum + 2);
  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    signing_abort();
    storage_reset();
    storage_setMnemonic("all all all all all all all all all all all all");
    ASSERT_TRUE(storage_isInitialized());
    ASSERT_FALSE(storage_isPolicyEnabled("AdvancedMode"));
  }
  void TearDown() override { contact_book_clear(); }
};
}  // namespace

extern "C" bool test_near_path(const NearChain*, const uint32_t*, size_t,
                               InputScriptType, char*);
extern "C" bool test_near_own(const NearChain*, const char*, const uint32_t*,
                              size_t);
extern "C" int test_near_scale(const char*, const char*);
extern "C" void kk_test_fail_next_write(void);
extern "C" bool test_near_parse(const char*);
extern "C" bool test_near_verify(const NearSwapOrder*);

namespace {
struct OrderFixture {
  const char *name, *terms, *signature;
  std::vector<uint32_t> payout, refund;
};
const OrderFixture orders[] = {
#include "generated/near_swap.inc"
};

InputScriptType orderScript(const std::vector<uint32_t>& path) {
  if (!path.empty()) switch (path[0] & 0x7fffffff) {
      case 49:
        return InputScriptType_SPENDP2SHWITNESS;
      case 84:
        return InputScriptType_SPENDWITNESS;
      case 86:
        return InputScriptType_SPENDTAPROOT;
    }
  return InputScriptType_SPENDADDRESS;
}
NearSwapOrder orderMessage(const OrderFixture& o) {
  NearSwapOrder m = {};
  const auto signature = contactHex(o.signature);
  const auto size = strlen(o.terms);
  if (signature.size() != sizeof(m.manager_signature.bytes) ||
      strlen(o.signature) != 2 * signature.size() ||
      size > sizeof(m.quote_projection.bytes) ||
      o.payout.size() >
          sizeof(m.payout_address_n) / sizeof(*m.payout_address_n) ||
      o.refund.size() >
          sizeof(m.refund_address_n) / sizeof(*m.refund_address_n)) {
    ADD_FAILURE() << "Invalid 1Click fixture size: " << o.name;
    return m;
  }
  m.version = 1;
  m.manager_signature.size = signature.size();
  memcpy(m.manager_signature.bytes, signature.data(), signature.size());
  m.quote_projection.size = size;
  memcpy(m.quote_projection.bytes, o.terms, size);
  m.payout_address_n_count = o.payout.size();
  m.refund_address_n_count = o.refund.size();
  std::copy(o.payout.begin(), o.payout.end(), m.payout_address_n);
  std::copy(o.refund.begin(), o.refund.end(), m.refund_address_n);
  m.has_payout_script_type = m.has_refund_script_type = true;
  m.payout_script_type = orderScript(o.payout);
  m.refund_script_type = orderScript(o.refund);
  return m;
}
std::vector<std::string> loadOrder(const NearSwapOrder& m, int yes = 10) {
  fsm_test_clearLastFailure();
  EXPECT_TRUE(kkconfirm_preload(yes, 1));
  kkconfirm_capture_start();
  receiveMessage(MessageType_MessageType_NearSwapOrder, NearSwapOrder_fields,
                 &m);
  auto screens = kkconfirm_capture_finish();
  kkconfirm_drain();
  return screens;
}
std::string orderTerms(const char* name) {
  for (const auto& o : orders)
    if (!strcmp(name, o.name)) return o.terms;
  ADD_FAILURE() << name;
  return "";
}
}  // namespace

TEST(NearSwap, Scales) {
  EXPECT_EQ(8, test_near_scale("20000000000", "200.0"));
  EXPECT_EQ(8, test_near_scale("2183342", "0.02183342"));
  EXPECT_EQ(24, test_near_scale("1", "0.000000000000000000000001"));
  EXPECT_EQ(36, test_near_scale("1", "0.000000000000000000000000000000000001"));
  EXPECT_EQ(-1,
            test_near_scale("1", "0.0000000000000000000000000000000000001"));
  EXPECT_EQ(-1, test_near_scale("0", "0.0"));
  EXPECT_EQ(-1, test_near_scale("123", "12.4"));
}
TEST(NearSwap, AuthenticatedCorpus) {
  ASSERT_EQ(48u, sizeof(orders) / sizeof(orders[0]));
  for (const auto& o : orders) {
    SCOPED_TRACE(o.name);
    auto m = orderMessage(o);
    ASSERT_TRUE(test_near_verify(&m));
    if (strcmp(o.name, "eth-zec") && strcmp(o.name, "ton-eth") &&
        strcmp(o.name, "usdcsol-eth"))
      continue;
    for (size_t i = 0; i < strlen(o.terms); i++) {
      m.quote_projection.size = i;
      ASSERT_FALSE(test_near_verify(&m)) << i;
      m.quote_projection.size = strlen(o.terms);
      // Check every position in CI. The exhaustive run tries all 255
      // replacements per position (over 600,000 Ed25519 verifications).
      unsigned limit = getenv("KK_NEAR_EXHAUSTIVE") ? 256 : 2;
      for (unsigned mask = 1; mask < limit; mask++) {
        m.quote_projection.bytes[i] ^= mask;
        ASSERT_FALSE(test_near_verify(&m)) << i << " mask " << mask;
        m.quote_projection.bytes[i] ^= mask;
      }
    }
  }
}
TEST(NearSwap, StrictTerms) {
  const std::string terms = orderTerms("arb-btc");
  auto change = [&](std::string key, std::string value) {
    auto s = terms;
    const auto at = s.find(key);
    EXPECT_NE(std::string::npos, at) << key;
    if (at == std::string::npos) return true;
    return test_near_parse(s.replace(at, key.size(), value).c_str());
  };
  ASSERT_TRUE(test_near_parse(terms.c_str()));
  // One field's value at a time, the others as signed.
  auto set = [&](const char* field, const std::string& value) {
    const std::string key = "\"" + std::string(field) + "\":\"";
    const auto at = terms.find(key);
    EXPECT_NE(std::string::npos, at) << field;
    if (at == std::string::npos) return true;
    const auto start = at + key.size();
    return change(key + terms.substr(start, terms.find('"', start) - start),
                  key + value);
  };
  ASSERT_NE(std::string::npos,
            terms.find("\"minAmountIn\":\"10000000000000000\""));
  // The requested, quoted and minimum inputs are one amount.
  EXPECT_FALSE(set("amount", "10000000000000001"));
  EXPECT_FALSE(set("amount", "9999999999999999"));
  EXPECT_FALSE(set("minAmountIn", "9999999999999999"));
  EXPECT_FALSE(set("minAmountIn", "10000000000000001"));
  // Issued before the order goes inactive, inactive no later than its
  // deadline (2026-12-20T17:01:49.604Z in this fixture).
  EXPECT_TRUE(set("timestamp", "2026-12-20T17:01:49.603Z"));
  EXPECT_FALSE(set("timestamp", "2026-12-20T17:01:49.604Z"));
  EXPECT_FALSE(set("timestamp", "2026-12-20T17:01:49.605Z"));
  EXPECT_TRUE(set("timeWhenInactive", "2026-12-17T16:46:49.759Z"));
  EXPECT_FALSE(set("timeWhenInactive", "2026-12-17T16:46:49.758Z"));
  EXPECT_FALSE(set("timeWhenInactive", "2026-12-20T17:01:49.605Z"));
  EXPECT_TRUE(
      change("\"recipient\":", "\"quoteWaitingTimeMs\":123,\"recipient\":"));
  EXPECT_TRUE(
      change("\"refundFee\":", "\"referral\":\"test-1\",\"refundFee\":"));
  for (auto k : {"depositMemo", "virtualChainRecipient", "customRecipientMsg",
                 "recipient", "unknown"})
    EXPECT_FALSE(change("\"recipient\":",
                        "\"" + std::string(k) + "\":\"x\",\"recipient\":"));
  EXPECT_FALSE(change("arb.omft", "fake.omft"));
  EXPECT_FALSE(change("nep141:arb.omft.near",
                      "nep245:v2_1.omni.hot.tg:1100_11111111111111111111"));
  EXPECT_FALSE(change("nep141:arb.omft.near",
                      "nep245:v2_1.omni.hot.tg:9999_11111111111111111111"));
  EXPECT_TRUE(change("nep141:arb.omft.near",
                     "nep245:v2_1.omni.hot.tg:10_11111111111111111111"));
  EXPECT_TRUE(change("nep141:arb.omft.near", "nep141:base.omdep.near"));
  EXPECT_TRUE(change("nep141:arb.omft.near", "1cs_v1:eth:native:coin"));
  EXPECT_FALSE(change(
      "nep141:arb.omft.near",
      "nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near"));
  EXPECT_TRUE(change("1cs_v1:btc:native:coin", "nep141:sui.omft.near"));
  EXPECT_FALSE(change("1cs_v1:btc:native:coin", "nep141:eth.omft.near"));
  EXPECT_FALSE(change("1cs_v1:btc:native:coin", std::string(129, 'x')));
  EXPECT_TRUE(change("1cs_v1:btc:native:coin", std::string(128, 'x')));
  EXPECT_FALSE(change("1cs_v1:btc:native:coin", "invalid id"));
  EXPECT_FALSE(change("Tolerance\":100", "Tolerance\":01"));
  EXPECT_TRUE(change("Tolerance\":100", "Tolerance\":10000"));
  EXPECT_TRUE(change("Tolerance\":100", "Tolerance\":0"));
  EXPECT_FALSE(change("arb.omft", "btc.omft"));
  EXPECT_FALSE(change("arb.omft", "arb.omft.extra"));
  EXPECT_FALSE(change("0.01", "0.1"));
  EXPECT_FALSE(change("false", "true"));
  EXPECT_FALSE(change("EXACT_INPUT", "EXACT_OUTPUT"));
  EXPECT_FALSE(change("Tolerance\":100", "Tolerance\":10001"));
  EXPECT_FALSE(change("minAmountOut\":\"", "minAmountOut\":\"99999"));
}

TEST(NearSwap, AmountBounds) {
  auto parse = [](const std::string& units) {
    std::string terms = orderTerms("arb-btc");  // ETH, 18 decimal places
    for (const char* field :
         {"amount", "amountIn", "minAmountIn", "amountInFormatted"}) {
      const std::string key = "\"" + std::string(field) + "\":\"";
      const auto start = terms.find(key) + key.size();
      auto value = units;
      if (!strcmp(field, "amountInFormatted"))
        value.insert(value.size() - 18, ".");
      terms.replace(start, terms.find('"', start) - start, value);
    }
    return test_near_parse(terms.c_str());
  };
  std::string max =
      "115792089237316195423570985008687907853269984665640564039457584007913129"
      "639935";
  EXPECT_TRUE(parse(max));
  ++max.back();
  EXPECT_FALSE(parse(max));
}

namespace {
NearSwapOrder namedOrder(const std::string& name) {
  for (const auto& o : orders)
    if (name == o.name) return orderMessage(o);
  ADD_FAILURE() << name;
  return {};
}

NearOrder verifiedOrder(const std::string& name) {
  auto m = namedOrder(name);
  NearOrder order = {};
  EXPECT_TRUE(near_swap_verify(&m, &order));
  return order;
}

bool parsesOrigin(const char* pair, const std::string& id) {
  auto q = namedOrder(pair).quote_projection;
  std::string terms(reinterpret_cast<const char*>(q.bytes), q.size);
  const std::string key = "\"originAsset\":\"";
  const auto start = terms.find(key) + key.size();
  terms.replace(start, terms.find('"', start) - start, id);
  return test_near_parse(terms.c_str());
}

void expectEmptySlot() {
  EXPECT_FALSE(contact_book_is_order());
  EXPECT_FALSE(contact_book_consuming());
  EXPECT_EQ(nullptr, contact_book_label());
}
}  // namespace

TEST(NearSwap, TokenIdentifiers) {
  const std::string contract = "0x1111111111111111111111111111111111111111";
  for (const std::string prefix : {"1cs_v1:eth:erc20:", "1cs_v1:bnb:bep20:"}) {
    EXPECT_TRUE(parsesOrigin("eth-zec", prefix + contract));
    for (const std::string& invalid :
         {std::string(), std::string("0x"), "0x" + std::string(40, '0'),
          contract + "0"})
      EXPECT_FALSE(parsesOrigin("eth-zec", prefix + invalid))
          << prefix << invalid;
  }
  const std::string spl = "1cs_v1:sol:spl:";
  EXPECT_TRUE(parsesOrigin(
      "usdcsol-eth", spl + "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
  for (const char* invalid :
       {"", "1", "0", "111111111111111111111111111111111"})
    EXPECT_FALSE(parsesOrigin("usdcsol-eth", spl + invalid)) << invalid;
}

TEST(NearSwap, NativeIdentifiers) {
  const std::string prefix = "nep245:v2_1.omni.hot.tg:";
  for (size_t n : {0, 1, 19, 20, 21}) {
    SCOPED_TRACE(n);
    const std::string suffix(n, '1');
    EXPECT_EQ(n == 20, parsesOrigin("eth-zec", prefix + "1_" + suffix));
    EXPECT_EQ(n == 0, parsesOrigin("ton-eth", prefix + "1117_" + suffix));
  }
}

// A reused output is cleared first: the amount is not added to the previous
// one and no byte of the previous token remains.
TEST(NearSwap, VerifyClearsAReusedOutput) {
  for (const char* first : {"usdcsol-eth", "btc-eth"}) {
    for (const char* name : {"btc-eth", "usdcsol-eth"}) {
      SCOPED_TRACE(std::string(first) + " then " + name);
      NearOrder order = verifiedOrder(first);
      const auto m = namedOrder(name);
      ASSERT_TRUE(near_swap_verify(&m, &order));
      const auto fresh = verifiedOrder(name);
      EXPECT_EQ(0, memcmp(fresh.deposit.amount, order.deposit.amount,
                          sizeof(order.deposit.amount)));
      EXPECT_EQ(0, memcmp(fresh.deposit.token, order.deposit.token,
                          sizeof(order.deposit.token)));
      EXPECT_EQ(fresh.deposit.token_len, order.deposit.token_len);
      EXPECT_STREQ(fresh.deposit.send, order.deposit.send);
    }
  }
}

TEST_F(ContactBookSigning, NearSwapPaths) {
  constexpr uint32_t h = 0x80000000;
  const struct {
    const char* pair;
    std::vector<uint32_t> path;
    const char* label;
  } cases[] = {
      {"eth-btc", {h + 84, h, h, 0, 0}, "Bitcoin Account #0"},
      {"eth-btc", {h + 84, h, h, 0, 5}, "Bitcoin Account #0 Address #5"},
      {"eth-btc", {h + 84, h, h, 1, 0}, "Bitcoin Account #0 Change #0"},
      {"eth-btc", {h + 84, h, h, 1, 5}, "Bitcoin Account #0 Change #5"},
      {"eth-btc",
       {h + 84, h, h, 0, 1000000},
       "Bitcoin Account #0 Address #1000000"},
      {"eth-btc", {h + 84, h, h, 0, 1000001}, nullptr},
      {"eth-btc", {h + 84, h, h, 0, 0x7fffffff}, nullptr},
      {"eth-sol", {h + 44, h + 501, h, h}, "Solana Account #0"},
      {"eth-sol", {h + 44, h + 501, h}, nullptr},
      {"eth-sol", {h + 44, h + 501, h, h + 1}, nullptr},
      {"eth-sol", {h + 44, h + 501, h, h + 1234567890}, nullptr},
      {"eth-ton", {h + 44, h + 607, h}, "m/44'/607'/0'"},
      {"eth-ton", {h + 44, h + 607, h + 9}, "m/44'/607'/9'"},
      {"eth-ton", {h + 44, h + 607, h, h, h, h}, nullptr},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(::testing::PrintToString(c.path));
    char name[64] = {};
    EXPECT_EQ(c.label != nullptr,
              test_near_path(verifiedOrder(c.pair).destination, c.path.data(),
                             c.path.size(), orderScript(c.path), name));
    if (c.label) EXPECT_STREQ(c.label, name);
  }
}

TEST_F(ContactBookSigning, NearSwapIndexedOwner) {
  for (auto pair : {"eth-base", "eth-xrp"}) {
    auto m = namedOrder(pair);
    auto chain = verifiedOrder(pair).destination;
    for (unsigned index : {0u, 5u}) {
      SCOPED_TRACE(pair);
      auto path = m.payout_address_n;
      path[4] = index;
      HDNode node = {};
      ASSERT_TRUE(storage_getRootNode(SECP256K1_NAME, true, &node));
      ASSERT_TRUE(hdnode_private_ckd_cached(&node, path, 5, nullptr));
      hdnode_fill_public_key(&node);
      char address[64] = "0x";
      if (chain->kind == NEAR_EVM) {
        uint8_t hash[20];
        ASSERT_TRUE(hdnode_get_ethereum_pubkeyhash(&node, hash));
        ethereum_address_checksum(hash, address + 2, false, 1);
      } else {
        ASSERT_TRUE(ripple_getAddress(node.public_key, address));
      }
      EXPECT_EQ(index == 0, test_near_own(chain, address, path, 5));
    }
  }
}

namespace {
// Cancel the actual prompt, and ensure the order never reaches review.
void cancelOrderPrompt(MessageType prompt, FailureType failure) {
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));
  auto m = namedOrder("eth-ua");
  std::vector<MessageType> replies;
  kk_test_set_message_hook(
      [&](MessageType id, const void*) { replies.push_back(id); });
  fsm_test_clearLastFailure();
  receiveMessage(MessageType_MessageType_NearSwapOrder, NearSwapOrder_fields,
                 &m);
  kk_test_set_message_hook({});
  EXPECT_EQ((std::vector<MessageType>{prompt, MessageType_MessageType_Failure}),
            replies);
  EXPECT_EQ(failure, fsm_test_lastFailureCode());
  expectEmptySlot();
}
}  // namespace

#if ZCASH_PRIVACY
TEST_F(ContactBookSigning, NearSwapOrchardUnavailable) {
  const char* error = "Orchard key derivation failed (seed unavailable?)";
  storage_setPassphraseProtected(true);
  cancelOrderPrompt(MessageType_MessageType_PassphraseRequest,
                    FailureType_Failure_NotInitialized);
  EXPECT_STREQ(error, fsm_test_lastFailureMessage());

  LoadDevice imported = {};
  imported.has_node = true;
  storage_loadDevice(&imported);
  ASSERT_TRUE(storage_isInitialized());
  ASSERT_FALSE(storage_hasMnemonic());
  EXPECT_TRUE(loadOrder(namedOrder("eth-ua")).empty());
  EXPECT_EQ(FailureType_Failure_NotInitialized, fsm_test_lastFailureCode());
  EXPECT_STREQ(error, fsm_test_lastFailureMessage());
  expectEmptySlot();
}
#endif

TEST_F(ContactBookSigning, NearSwapDeviceState) {
  auto m = namedOrder("btc-eth");
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  msg_transport_reset();
  expectEmptySlot();
  storage_setPin("1234");
  session_clear(true);
  ASSERT_FALSE(session_isPinCached());
  cancelOrderPrompt(MessageType_MessageType_PinMatrixRequest,
                    FailureType_Failure_PinCancelled);
  storage_reset();
  ASSERT_FALSE(storage_isInitialized());
  EXPECT_TRUE(loadOrder(m).empty());
  EXPECT_EQ(FailureType_Failure_NotInitialized, fsm_test_lastFailureCode());
  expectEmptySlot();
}

TEST_F(ContactBookSigning, NearSwapMalformedDuringReview) {
  auto m = namedOrder("eth-zec");
  const auto expected = loadOrder(m);
  ASSERT_FALSE(expected.empty());
  ASSERT_TRUE(kkconfirm_preload(10, 0));
  fsm_test_clearLastFailure();
  kkconfirm_capture_start();
  bool injected = false;
  kk_test_set_poll_hook([&] {
    if (!injected && !kkconfirm_captured_titles().empty()) {
      injected = true;
      const uint8_t shortFrame[] = {'?', '#', '#'};
      usb_test_receive(shortFrame, sizeof(shortFrame));
    }
  });
  receiveMessage(MessageType_MessageType_NearSwapOrder, NearSwapOrder_fields,
                 &m);
  auto pages = kkconfirm_capture_finish();
  kk_test_set_poll_hook({});
  EXPECT_TRUE(injected);
  EXPECT_GT(kkconfirm_drain(), 0);
  EXPECT_EQ(std::vector<std::string>{expected.front()}, pages);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
  EXPECT_STREQ("Malformed tiny packet", fsm_test_lastFailureMessage());
  expectEmptySlot();
}

TEST_F(ContactBookSigning, NearSwapResetDuringPreload) {
  const auto m = namedOrder("eth-zec");
  const auto expected = loadOrder(m);
  ASSERT_GE(expected.size(), 2u);
  for (size_t page : {size_t(1), expected.size()}) {
    SCOPED_TRACE(page);
    contact_book_clear();
    ASSERT_TRUE(kkconfirm_preload(10, 1));
    bool reset = false, stored = false;
    kkconfirm_capture_start();
    kk_test_set_message_hook([&](MessageType id, const void*) {
      stored |= id == MessageType_MessageType_Success;
    });
    kk_test_set_poll_hook([&] {
      if (!reset && kkconfirm_captured_titles().size() == page) {
        reset = true;
        msg_transport_reset();
      }
    });
    receiveMessage(MessageType_MessageType_NearSwapOrder, NearSwapOrder_fields,
                   &m);
    kk_test_set_poll_hook({});
    kk_test_set_message_hook({});
    auto pages = kkconfirm_capture_finish();
    kkconfirm_drain();
    EXPECT_TRUE(reset);
    EXPECT_FALSE(stored);
    EXPECT_EQ(page, pages.size());
    expectEmptySlot();
  }
  EXPECT_EQ(expected, loadOrder(m));
  EXPECT_TRUE(contact_book_is_order());
}

// The order is stored before its Success. A Success that never reaches the
// host leaves no order for a later payment.
TEST_F(ContactBookSigning, NearSwapLostSuccessClearsTheOrder) {
  const auto m = namedOrder("eth-zec");
  bool lost = false;
  kk_test_set_message_hook([&](MessageType id, const void*) {
    if (id != MessageType_MessageType_Success) return;
    lost = true;
    kk_test_fail_next_write();
  });
  const auto pages = loadOrder(m);
  kk_test_set_message_hook({});
  ASSERT_TRUE(lost);
  EXPECT_FALSE(pages.empty());
  expectEmptySlot();
  EXPECT_EQ(pages, loadOrder(m));
  EXPECT_TRUE(contact_book_is_order());
}

TEST_F(ContactBookSigning, NearSwapBadEnvelope) {
  const auto valid = namedOrder("btc-eth");
  for (auto change : {0, 1, 2}) {
    auto m = valid;
    if (change == 0) m.version = 2;
    if (change == 1) m.refund_script_type = InputScriptType_SPENDADDRESS;
    if (change == 2) m.manager_signature.size = 63;
    EXPECT_TRUE(loadOrder(m).empty());
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    expectEmptySlot();
  }
  // Encode over-limit lengths on the wire, never past a nanopb array.
  for (bool signature : {true, false}) {
    uint8_t wire[1800] = {};
    auto stream = pb_ostream_from_buffer(wire, sizeof(wire));
    ASSERT_TRUE(
        pb_encode_tag(&stream, PB_WT_VARINT, NearSwapOrder_version_tag));
    ASSERT_TRUE(pb_encode_varint(&stream, 1));
    auto field = [&](unsigned tag, const uint8_t* data, size_t len,
                     size_t extra) {
      std::vector<uint8_t> bytes(data, data + len);
      bytes.resize(len + extra);
      ASSERT_TRUE(pb_encode_tag(&stream, PB_WT_STRING, tag));
      ASSERT_TRUE(pb_encode_string(&stream, bytes.data(), bytes.size()));
    };
    field(NearSwapOrder_manager_signature_tag, valid.manager_signature.bytes,
          64, signature ? 1 : 0);
    const auto& proof = valid.quote_projection;
    field(NearSwapOrder_quote_projection_tag, proof.bytes, proof.size,
          signature ? 0 : sizeof(proof.bytes) + 1 - proof.size);
    loadOrder(valid);
    ASSERT_TRUE(contact_book_is_order());
    fsm_test_clearLastFailure();
    receiveEncodedMessage(MessageType_MessageType_NearSwapOrder, wire,
                          stream.bytes_written);
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    EXPECT_STREQ("Could not parse protocol buffer message",
                 fsm_test_lastFailureMessage());
    expectEmptySlot();
  }
}

namespace {
enum class Payment {
  Eth,
  Erc20,
  Base,
  Wan,
  Approve,
  Trx,
  Trc20,
  TronApprove,
  Ton,
  Xrp,
  Bitcoin,
  Sol,
  Transfer,
  Checked,
  Close,
  Withdraw,
  StakeWithdraw,
  VoteWithdraw,
  Jupiter
};

// Test variants: an all-zero token contract or mint, a Solana payment
// instruction repeated in one transaction, and an SPL transfer to
// the deposit wallet itself instead of its token account.
bool zeroToken = false;
// Another token contract of the same length as the order's.
bool otherToken = false;
// A checked SPL transfer that names its recipient's wallet as owner hint.
bool ownerHint = false;
int repeat = 1;
bool depositWallet = false;

// The signed amountIn of a fixture, plus delta, as a 256-bit big-endian word.
std::vector<uint8_t> orderUnits(const NearOrder& order, int delta) {
  std::string terms;
  const std::string deposit =
      std::string("\"depositAddress\":\"") + order.deposit.address + "\"";
  for (const auto& o : orders)
    if (terms.empty() && strstr(o.terms, deposit.c_str())) terms = o.terms;
  const std::string key = "\"amountIn\":\"";
  size_t i = terms.find(key);
  EXPECT_NE(std::string::npos, i);
  std::vector<uint8_t> be(32, 0);
  for (i += key.size(); i < terms.size() && terms[i] != '"'; i++) {
    unsigned carry = terms[i] - '0';
    for (size_t j = 32; j--; carry >>= 8) be[j] = carry += be[j] * 10u;
  }
  if (delta > 0)
    for (size_t j = 32; j-- && ++be[j] == 0;) {
    }
  if (delta < 0)
    for (size_t j = 32; j-- && be[j]-- == 0;) {
    }
  return be;
}

uint64_t orderUnits64(const NearOrder& order, int delta) {
  auto be = orderUnits(order, delta);
  uint64_t v = 0;
  for (size_t i = 24; i < 32; i++) v = v << 8 | be[i];
  return v;
}

// One byte after a transfer's data: the programs ignore it, the parser does not.
bool paddedSol = false;

void solanaPayment(Payment kind, const NearOrder& order, int delta,
                   const char* to) {
  const bool stake = kind == Payment::StakeWithdraw;
  const bool checked = kind == Payment::Checked;
  const uint8_t program = kind == Payment::Withdraw || stake ? 5
                          : checked                          ? 4
                                                             : 3;
  SolanaSignTx tx = {};
  const uint32_t path[] = {0x8000002c, 0x800001f5, 0x80000000, 0x80000000};
  tx.address_n_count = 4;
  memcpy(tx.address_n, path, sizeof(path));
  tx.has_raw_tx = true;
  auto raw = tx.raw_tx.bytes;
  raw[0] = 1;  // legacy, one signer
  raw[2] = program - 2;
  raw[3] = program + 1;
  auto key = [&](int i) {
    return raw + (kind == Payment::Jupiter ? 5 : 4) + 32 * i;
  };
  auto decode = [&](int i, const char* address) {
    size_t n = 32;
    ASSERT_TRUE(b58tobin(key(i), &n, address));
    ASSERT_EQ(32u, n);
  };
  if (kind == Payment::Jupiter) {
    // The existing-account JupiterZ Fill in test_jupiter_rfq.py. The
    // synthetic maker is fee payer and the device signs as taker (slot 1).
    const uint8_t header[] = {SOL_VERSION_FLAG, 2, 0, 6, 11};
    memcpy(raw, header, sizeof(header));
    memset(key(0), 0x11, 32);
    decode(1, order.refund);
    memcpy(key(6), SOL_COMPUTE_BUDGET_PROGRAM, 32);
    decode(7, "So11111111111111111111111111111111111111112");
    memcpy(key(8), SOL_TOKEN_PROGRAM, 32);
    decode(9, "61DFfeTKM7trxYcPQCM78bJ794ddZprZpAwAnLiwTpYH");
    decode(10, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
    ASSERT_TRUE(
        solana_deriveAssociatedTokenAddress(key(1), key(8), key(10), key(2)));
    ASSERT_TRUE(
        solana_deriveAssociatedTokenAddress(key(0), key(8), key(10), key(3)));
    ASSERT_TRUE(
        solana_deriveAssociatedTokenAddress(key(0), key(8), key(7), key(4)));
    memset(key(11), 0x44, 32);  // blockhash
    auto ixs = contactHex(
        "0306000903a86100000000000006000502400d0300"    // unit price and limit
        "090b01000904020307080a080525a860b7a35c0a28a0"  // Fill
        "0065cd1d00000000801d2c040000000080d8db7000000000050000000000");
    tx.raw_tx.size = std::copy(ixs.begin(), ixs.end(), key(12)) - raw;
    ASSERT_EQ(462u, tx.raw_tx.size);
    return receiveMessage(MessageType_MessageType_SolanaSignTx,
                          SolanaSignTx_fields, &tx);
  }
  decode(0, order.refund);
  memset(key(1), 0x11, 32);  // token or nonce account
  decode(2, to);
  if (checked || kind == Payment::Transfer || kind == Payment::Close)
    memcpy(key(program), SOL_TOKEN_PROGRAM, 32);
  if (checked || kind == Payment::Transfer) {
    // The deposit's token account; an unchecked transfer names no mint.
    uint8_t mint[32], ata[32];
    size_t n = 32;
    ASSERT_TRUE(b58tobin(mint, &n,
                         zeroToken
                             ? "11111111111111111111111111111111"
                             : "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
    if (checked) memcpy(key(3), mint, 32);
    if (checked && ownerHint) {
      tx.token_recipient_owner_count = 1;
      tx.token_recipient_owner[0].size = 32;
      memcpy(tx.token_recipient_owner[0].bytes, key(2), 32);
    }
    ASSERT_TRUE(
        solana_deriveAssociatedTokenAddress(key(2), key(program), mint, ata));
    if (!depositWallet) memcpy(key(2), ata, 32);
  }
  if (kind == Payment::Withdraw) {
    decode(3, "SysvarRecentB1ockHashes11111111111111111111");
    decode(4, "SysvarRent111111111111111111111111111111111");
  }
  // Account indices followed by the instruction length, opcode and data.
  std::vector<uint8_t> ix;
  switch (kind) {
    case Payment::Transfer:
      ix = {3, 1, 2, 0, 9, 3, 1, 0, 0, 0, 0, 0, 0, 0};
      break;
    case Payment::Checked:
      ix = {4, 1, 3, 2, 0, 10, 12, 1, 0, 0, 0, 0, 0, 0, 0, 6};
      break;
    case Payment::Close:
      ix = {3, 1, 2, 0, 1, 9};
      break;
    case Payment::Withdraw:
      ix = {5, 1, 2, 3, 4, 0, 12, 5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
      break;
    case Payment::StakeWithdraw:
      memcpy(key(program), SOL_STAKE_PROGRAM, 32);
      decode(3, "SysvarC1ock11111111111111111111111111111111");
      decode(4, "SysvarStakeHistory1111111111111111111111111");
      ix = {5, 1, 2, 3, 4, 0, 12, SOL_STAKE_WITHDRAW_IX, 0, 0, 0, 1,
            0, 0, 0, 0, 0, 0, 0};
      break;
    case Payment::VoteWithdraw:
      memcpy(key(program), SOL_VOTE_PROGRAM, 32);
      ix = {3, 1, 2, 0, 12, SOL_VOTE_WITHDRAW_IX, 0, 0, 0, 1, 0, 0,
            0, 0, 0, 0, 0};
      break;
    case Payment::Sol:
      ix = {2, 0, 2, 12, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
      break;
    default:
      FAIL();
  }
  if (kind == Payment::Sol || kind == Payment::Checked ||
      kind == Payment::Transfer) {
    uint64_t amount = orderUnits64(order, delta);
    const int at = kind == Payment::Sol ? 8 : kind == Payment::Checked ? 7 : 6;
    for (int i = 0; i < 8; i++, amount >>= 8) ix[at + i] = (uint8_t)amount;
    if (paddedSol) {
      ix[kind == Payment::Sol ? 3 : 5]++;
      ix.push_back(0);
    }
  }
  auto p = key(program + 2);  // skip blockhash
  *p++ = repeat;
  for (int i = 0; i < repeat; i++) {
    *p++ = program;
    p = std::copy(ix.begin(), ix.end(), p);
  }
  tx.raw_tx.size = p - raw;
  receiveMessage(MessageType_MessageType_SolanaSignTx, SolanaSignTx_fields,
                 &tx);
}

void bitcoinPayment(const char* address, uint64_t amount, const char* second,
                    const std::function<void()>& between = {}) {
  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = second ? 2 : 1;
  receiveMessage(MessageType_MessageType_SignTx, SignTx_fields, &start);
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.inputs_count = 1;
  auto& input = ack.tx.inputs[0];
  input.prev_hash.size = 32;
  input.has_script_type = input.has_amount = true;
  const uint64_t secondAmount = !second                    ? 0
                                : !strcmp(address, second) ? amount
                                                           : 10000;
  input.amount = amount + secondAmount + 10000;
  input.script_type = InputScriptType_SPENDWITNESS;
  input.address_n_count = 5;
  input.address_n[0] = 0x80000054;
  input.address_n[1] = input.address_n[2] = 0x80000000;
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  bool first = true;
  for (const char* to : {address, second}) {
    if (!to) break;
    if (!first && between) between();
    ack = {};
    ack.has_tx = true;
    ack.tx.outputs_count = 1;
    auto& out = ack.tx.outputs[0];
    out.amount = first ? amount : secondAmount;
    first = false;
    out.has_address = true;
    ASSERT_LT(strlen(to), sizeof(out.address));
    strcpy(out.address, to);
    out.script_type = OutputScriptType_PAYTOADDRESS;
    receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &ack);
  }
}

// A TRC-20 transfer the parser does not take: 1 has a byte set in the
// recipient word's padding, 2 a byte after the amount.
int malformedTron = 0;

/* The payment of the order's signed amount plus delta, to `to` or else the
 * deposit address. A Bitcoin payment may add a second output. */
void sendPayment(Payment kind, const NearOrder& order, int delta = 0,
                 const char* to = nullptr, const char* second = nullptr) {
  if (!to) to = order.deposit.address;
  // Serialized by near_payments.payment using the matching signed terms, and
  // for a delta the same with amount + delta.
  auto wire = [delta](MessageType id, std::string hex, const char* amount,
                      const char* more, const char* less) {
    if (delta) {
      const size_t at = hex.find(amount);
      EXPECT_NE(std::string::npos, at);
      hex.replace(at, strlen(amount), delta > 0 ? more : less);
    }
    auto bytes = contactHex(hex.c_str());
    receiveEncodedMessage(id, bytes.data(), bytes.size());
  };
  switch (kind) {
    case Payment::Bitcoin:
      return bitcoinPayment(to, orderUnits64(order, delta), second);
    case Payment::Trx:
      return wire(
          MessageType_MessageType_TronSignTx,
          "08ac8080800808c381808008088080808008080008001a87010a02abcd22084242"
          "4242424242424080d095ffbc315a69080112650a2d747970652e676f6f676c6561"
          "7069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e7472616374"
          "12340a1541f2cd810c48c401d392ead3c6e1e1cb9f57750a58121541b16dc9722b"
          "b7d424630a6f9eb517d6ef0710a858188088debe0170f08195ffbc31",
          "188088debe01", "188188debe01", "18ff87debe01");
    case Payment::TronApprove:
    case Payment::Trc20: {
      std::string hex =
          std::string(
              "08ac8080800808c381808008088080808008080008001ad3010a02ab"
              "cd22084242"
              "4242424242424080d095ffbc315aae01081f12a9010a31747970652e"
              "676f6f676c"
              "65617069732e636f6d2f70726f746f636f6c2e54726967676572536d"
              "617274436f"
              "6e747261637412740a1541f2cd810c48c401d392ead3c6e1e1cb9f57"
              "750a581215"
              "41a614f803b6fd780986a42c78ec9c7f77e6ded13c2244") +
          (kind == Payment::TronApprove ? "095ea7b3" : "a9059cbb") +
          "0000000000000000000000002aab7ffd2d4cc9fb4e2c071c44a8ceaf147b75ba"
          "00"
          "00000000000000000000000000000000000000000000000000000007270e0070"
          "f0"
          "8195ffbc3190018087a70e";
      if (otherToken) {  // an unlisted TRC-20 contract in place of USDT
        const std::string usdt = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";
        hex.replace(hex.find(usdt), usdt.size(), std::string(40, '1'));
      }
      if (malformedTron == 1) {
        hex.replace(hex.find("a9059cbb") + 8, 2, "01");
      } else if (malformedTron == 2) {
        const char* longer[][2] = {{"001ad3010a", "001ad4010a"},
                                   {"5aae01081f12a901", "5aaf01081f12aa01"},
                                   {"6163741274", "6163741275"},
                                   {"2244a9059cbb", "2245a9059cbb"},
                                   {"07270e0070f0", "07270e000070f0"}};
        for (const auto& l : longer) {
          EXPECT_NE(std::string::npos, hex.find(l[0])) << l[0];
          hex.replace(hex.find(l[0]), strlen(l[0]), l[1]);
        }
      }
      return wire(MessageType_MessageType_TronSignTx, hex, "07270e0070",
                  "07270e0170", "07270dff70");
    }
    case Payment::Ton:
      return wire(
          MessageType_MessageType_TonSignTx,
          "08ac8080800808df848080080880808080081a20689b5216e24432b3ee608c39c9"
          "b114bdcbc91862d97c17364c6dd7953e9a7de22080e2cfaa0628013a3055514248"
          "6d593178554731334e2d494a376b6f5a4d477a65624a62536a53556e77616e345a"
          "526175695078516a665265408090dfc04a4801",
          "689b5216e24432b3ee608c39c9b114bdcbc91862d97c17364c6dd7953e9a7de2208"
          "0e2cfaa0628013a30555142486d593178554731334e2d494a376b6f5a4d477a6562"
          "4a62536a53556e77616e345a526175695078516a665265408090",
          "74e0bda5b62259c41dc31ef303ab48f4920f729797511632728ce13ab6a7c52b208"
          "0e2cfaa0628013a30555142486d593178554731334e2d494a376b6f5a4d477a6562"
          "4a62536a53556e77616e345a526175695078516a665265408190",
          "97160f90a330863f10fc6298ca09a3e2444f0a9ad4a74023e1ebb0ce075237c4208"
          "0e2cfaa0628013a30555142486d593178554731334e2d494a376b6f5a4d477a6562"
          "4a62536a53556e77616e345a526175695078516a66526540ff8f");
    case Payment::Xrp:
      return wire(
          MessageType_MessageType_RippleSignTx,
          "08ac80808008089081808008088080808008080008001064188080808008201932"
          "290880dac40912227242684a476776465636566b42704677337566397242555455"
          "6d6e6a63704273707a",
          "0880dac409", "0881dac409", "08ffd9c409");
    case Payment::Eth:
    case Payment::Base:
    case Payment::Erc20:
    case Payment::Approve:
    case Payment::Wan: {
      uint8_t dest[20];
      ASSERT_TRUE(near_swap_evm_address(to, dest));
      EthereumSignTx tx = contactTx(dest);
      const auto units = orderUnits(order, delta);
      auto first = std::find_if(units.begin(), units.end(),
                                [](uint8_t b) { return b != 0; });
      tx.value.size =
          std::copy(first, units.end(), tx.value.bytes) - tx.value.bytes;
      tx.chain_id = std::stoul(order.deposit.source->network + 7);
      if (kind == Payment::Wan) {
        tx.has_tx_type = true;
        tx.tx_type = 1;
      } else if (kind != Payment::Eth) {
        bool base = kind == Payment::Base;
        tx.chain_id = base ? 8453 : 1;
        auto contract =
            zeroToken ? std::vector<uint8_t>(20)
            : otherToken
                ? contactHex("dac17f958d2ee523a2206206994597c13d831ec7")
                : contactHex(base ? "833589fcd6edb6e08f4c7c32d4f71b54bda02913"
                                  : "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
        memcpy(tx.to.bytes, contract.data(), 20);
        tx.value.size = 0;
        tx.has_data_length = tx.has_data_initial_chunk = true;
        tx.data_length = tx.data_initial_chunk.size = 68;
        auto data = tx.data_initial_chunk.bytes;
        memcpy(
            data,
            kind == Payment::Approve ? "\x09\x5e\xa7\xb3" : "\xa9\x05\x9c\xbb",
            4);
        memcpy(data + 16, dest, 20);
        std::copy(units.begin(), units.end(), data + 36);
      }
      return receiveMessage(MessageType_MessageType_EthereumSignTx,
                            EthereumSignTx_fields, &tx);
    }
    default:
      return solanaPayment(kind, order, delta, to);
  }
}

struct PaymentCase {
  const char* pair;
  Payment kind;
};
enum class Decision { Accept, DeclineDeposit, Reset, ResetLast };
using Pages = std::vector<std::pair<std::string, std::string>>;
Pages paymentReview(PaymentCase c, Decision action) {
  const auto order = verifiedOrder(c.pair);
  EXPECT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  fsm_test_clearLastFailure();
  std::vector<MessageType> replies;
  kk_test_set_message_hook([&](MessageType id, const void* msg) {
    if (id == MessageType_MessageType_TxRequest) {
      auto req = static_cast<const TxRequest*>(msg);
      EXPECT_FALSE(req->has_serialized && req->serialized.has_signature);
    } else if (id != MessageType_MessageType_ButtonRequest)
      replies.push_back(id);
  });
  size_t answered = 0, declined = 0;
  kkconfirm_capture_start();
  kk_test_set_poll_hook([&] {
    auto titles = kkconfirm_captured_titles();
    if (titles.size() == answered) return;
    answered = titles.size();
    bool deposit = titles.back().find("NEAR 1CLICK") == 0;
    if ((action == Decision::Reset && answered == 1) ||
        (action == Decision::ResetLast &&
         answered == (c.kind == Payment::Eth ? 2u : 3u))) {
      EXPECT_TRUE(deposit);
      EXPECT_TRUE(contact_book_is_order());
      msg_transport_reset();
      EXPECT_FALSE(contact_book_is_order());
    }
    if (!declined && action == Decision::DeclineDeposit && deposit)
      declined = answered;
    EXPECT_TRUE(kkconfirm_answerButtonRequest(!declined));
  });
  sendPayment(c.kind, order);
  kk_test_set_poll_hook({});
  kk_test_set_message_hook({});
  auto titles = kkconfirm_captured_titles();
  auto bodies = kkconfirm_capture_finish();
  const int pending = kkconfirm_drain();  // No trailing sentinel pair.
  const bool reset = action == Decision::Reset || action == Decision::ResetLast;
  if (!reset) EXPECT_EQ(-2, pending);
  EXPECT_FALSE(titles.empty()) << fsm_test_lastFailureMessage();
  if (action == Decision::Accept) {
    EXPECT_EQ(0, fsm_test_lastFailureCode()) << fsm_test_lastFailureMessage();
    EXPECT_EQ(1u, replies.size());
  } else if (reset) {
    EXPECT_TRUE(replies.empty());  // The transport is gone.
    EXPECT_FALSE(fsm_workflowInProgress());
  } else {
    EXPECT_EQ(std::vector<MessageType>{MessageType_MessageType_Failure},
              replies);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode())
        << fsm_test_lastFailureMessage();
    EXPECT_FALSE(signing_is_active());
    EXPECT_FALSE(ethereum_signing_isInProgress());
    if (action == Decision::DeclineDeposit) {
      EXPECT_GT(declined, 0u);
      EXPECT_EQ(declined, titles.size());
    }
  }
  expectEmptySlot();
  Pages pages;
  for (size_t i = 0; i < titles.size(); ++i)
    pages.emplace_back(titles[i], bodies[i]);
  return pages;
}
}  // namespace

TEST_F(ContactBookSigning, NearSwapDepositReset) {
  const PaymentCase cases[] = {{"eth-zec", Payment::Eth},
                               {"usdcbase-btc", Payment::Base}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    auto pages = paymentReview(c, Decision::Reset);
    ASSERT_EQ(1u, pages.size());
    EXPECT_EQ("NEAR 1CLICK 1/2", pages.front().first);
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    pages = paymentReview(c, Decision::ResetLast);
    ASSERT_EQ(c.kind == Payment::Eth ? 2u : 3u, pages.size());
    std::string body;
    for (size_t i = 0; i < pages.size(); i++) {
      EXPECT_EQ(
          i < 2 ? "NEAR 1CLICK " + std::to_string(i + 1) + "/2" : "NEAR 1CLICK",
          pages[i].first);
      EXPECT_FALSE(pages[i].second.empty());
      body += pages[i].second;
    }
    const auto deposit = verifiedOrder(c.pair).deposit;
    EXPECT_EQ(std::string("~ Verified deposit\nSend ") + deposit.send +
                  (c.kind == Payment::Eth ? "\n" : " on Base") +
                  deposit.address,
              body);
  }
}

TEST_F(ContactBookSigning, NearSwapDeclineDeposit) {
  const PaymentCase cases[] = {
      {"usdcsol-eth", Payment::Checked}, {"sol-zec", Payment::Sol},
      {"trx-eth", Payment::Trx},         {"usdttrx-eth", Payment::Trc20},
      {"ton-eth", Payment::Ton},         {"xrp-eth", Payment::Xrp},
      {"btc-eth", Payment::Bitcoin},     {"usdceth-zec", Payment::Erc20}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    SCOPED_TRACE(static_cast<int>(c.kind));
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    auto pages = paymentReview(c, Decision::DeclineDeposit);
    ASSERT_FALSE(pages.empty());
    EXPECT_EQ(0u, pages.back().second.find("~ Verified deposit\nSend "));
  }
}

TEST_F(ContactBookSigning, NearSwapNonPayments) {
  const PaymentCase cases[] = {{"usdceth-zec", Payment::Approve},
                               {"usdttrx-eth", Payment::TronApprove}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    auto baseline = paymentReview(c, Decision::Accept);
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    auto pages = paymentReview(c, Decision::Accept);
    EXPECT_EQ(baseline, pages);
    for (const auto& page : pages)
      EXPECT_EQ(std::string::npos, page.first.find("NEAR 1CLICK"));
  }
}

namespace {
struct PaymentRun {
  Pages pages;
  std::vector<MessageType> replies;
  int failure;
  bool signed_tx;            // a single-step signer returned its signature
  RequestType utxo_request;  // the last TxRequest's type
};

// Approves every page of a payment and records what was shown and sent.
PaymentRun runPayment(Payment kind, const NearOrder& order, int delta = 0,
                      const char* to = nullptr, const char* second = nullptr) {
  PaymentRun run = {};
  EXPECT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  fsm_test_clearLastFailure();
  kk_test_set_message_hook([&](MessageType id, const void* msg) {
    if (id == MessageType_MessageType_TxRequest) {
      auto req = static_cast<const TxRequest*>(msg);
      EXPECT_FALSE(req->has_serialized && req->serialized.has_signature);
      EXPECT_TRUE(req->has_request_type);
      run.utxo_request = req->request_type;
    }
    // Every signature field present and of its full size.
    switch (id) {
      case MessageType_MessageType_EthereumTxRequest: {
        auto r = static_cast<const EthereumTxRequest*>(msg);
        run.signed_tx |= r->has_signature_v && r->has_signature_r &&
                         r->signature_r.size == 32 && r->has_signature_s &&
                         r->signature_s.size == 32;
        break;
      }
      case MessageType_MessageType_SolanaSignedTx: {
        auto r = static_cast<const SolanaSignedTx*>(msg);
        run.signed_tx |= r->has_signature && r->signature.size == 64;
        break;
      }
      case MessageType_MessageType_TronSignedTx: {
        auto r = static_cast<const TronSignedTx*>(msg);
        run.signed_tx |= r->has_signature && r->signature.size == 65;
        break;
      }
      case MessageType_MessageType_TonSignedTx: {
        auto r = static_cast<const TonSignedTx*>(msg);
        run.signed_tx |= r->has_signature && r->signature.size == 64;
        break;
      }
      case MessageType_MessageType_RippleSignedTx: {
        // A DER signature: SEQUENCE of two INTEGERs.
        auto r = static_cast<const RippleSignedTx*>(msg);
        run.signed_tx |= r->has_signature && r->signature.size >= 8 &&
                         r->signature.bytes[0] == 0x30 &&
                         r->signature.bytes[1] + 2u == r->signature.size &&
                         r->has_serialized_tx && r->serialized_tx.size > 0;
        break;
      }
      default:
        break;
    }
    if (id != MessageType_MessageType_ButtonRequest) run.replies.push_back(id);
  });
  size_t answered = 0;
  kkconfirm_capture_start();
  kk_test_set_poll_hook([&] {
    auto titles = kkconfirm_captured_titles();
    if (titles.size() == answered) return;
    answered = titles.size();
    EXPECT_TRUE(kkconfirm_answerButtonRequest(true));
  });
  sendPayment(kind, order, delta, to, second);
  kk_test_set_poll_hook({});
  kk_test_set_message_hook({});
  auto titles = kkconfirm_captured_titles();
  auto bodies = kkconfirm_capture_finish();
  EXPECT_EQ(-2, kkconfirm_drain());
  for (size_t i = 0; i < titles.size(); ++i)
    run.pages.emplace_back(titles[i], bodies[i]);
  run.failure = fsm_test_lastFailureCode();
  signing_abort();
  ethereum_signing_abort();
  return run;
}

bool isRefusal(const std::pair<std::string, std::string>& page) {
  return page.first.find("NEAR 1CLICK REFUSED") == 0;
}

bool isDeposit(const std::pair<std::string, std::string>& page) {
  return page.first.find("NEAR 1CLICK") == 0 && !isRefusal(page);
}

// Refused before any signature, and the device's last page says why.
void expectRefusal(const PaymentRun& run) {
  EXPECT_EQ(FailureType_Failure_ActionCancelled, run.failure);
  EXPECT_STREQ("Refused: not the signed 1Click payment",
               fsm_test_lastFailureMessage());
  // A UTXO signer first asks for its input and output. runPayment also
  // checks that none of those requests carries a signature.
  ASSERT_FALSE(run.replies.empty());
  EXPECT_EQ(MessageType_MessageType_Failure, run.replies.back());
  for (size_t i = 0; i + 1 < run.replies.size(); i++)
    EXPECT_EQ(MessageType_MessageType_TxRequest, run.replies[i]);
  std::string why;
  for (const auto& page : run.pages)
    if (isRefusal(page)) why += page.second;
  ASSERT_FALSE(run.pages.empty());
  EXPECT_TRUE(isRefusal(run.pages.back())) << run.pages.back().first;
  EXPECT_EQ(
      "This request does not match the signed 1Click order. "
      "Nothing is signed.",
      why);
}

size_t depositPages(const Pages& pages) {
  return std::count_if(pages.begin(), pages.end(), isDeposit);
}

// The pages of `baseline` missing from `pages` once its deposit pages are
// dropped, which must be one contiguous run; empty if nothing is missing.
Pages missingPages(const Pages& baseline, Pages pages) {
  pages.erase(std::remove_if(pages.begin(), pages.end(), isDeposit),
              pages.end());
  size_t head = 0, tail = 0;
  while (head < pages.size() && head < baseline.size() &&
         pages[head] == baseline[head])
    head++;
  while (tail < pages.size() - head && tail < baseline.size() - head &&
         pages[pages.size() - 1 - tail] == baseline[baseline.size() - 1 - tail])
    tail++;
  EXPECT_EQ(pages.size(), head + tail) << "pages were added or changed";
  return Pages(baseline.begin() + head, baseline.end() - tail);
}

// Joins each numbered run "T 1/n" .. "T n/n" into one logical screen "T",
// checking the sequence, as the renderer pages a long body.
Pages logicalScreens(const Pages& pages) {
  Pages screens;
  for (size_t i = 0; i < pages.size(); ++i) {
    std::string title = pages[i].first, body = pages[i].second;
    const size_t at = title.rfind(" 1/");
    if (at != std::string::npos) {
      const std::string total = title.substr(at + 3);
      title.resize(at);
      for (int k = 2; k <= std::stoi(total); ++k) {
        EXPECT_LT(i + 1, pages.size());
        if (i + 1 >= pages.size()) break;
        EXPECT_EQ(title + " " + std::to_string(k) + "/" + total,
                  pages[i + 1].first);
        body += pages[++i].second;
      }
    }
    screens.emplace_back(title, body);
  }
  return screens;
}

// Every signer that states its amount, with the ordinary page it replaces.
const struct {
  const char* pair;
  Payment kind;
  const char* page;  // the replaced page's body, with the deposit's amount
} matched[] = {
    {"btc-eth", Payment::Bitcoin, "0.001 BTC"},
    {"eth-zec", Payment::Eth, "0.01 ETH"},
    {"gno-eth", Payment::Eth, "30 xDAI"},  // above 2^64 wei
    {"usdceth-zec", Payment::Erc20, "30 USDC"},
    {"usdcbase-btc", Payment::Base, "30000000 base units"},  // unknown token
    {"sol-zec", Payment::Sol, "0.300000000 SOL"},
    {"usdcsol-eth", Payment::Checked, "30 USDC"},
    {"trx-eth", Payment::Trx, "400 TRX"},
    {"usdttrx-eth", Payment::Trc20, "120 USDT"},
    {"xrp-eth", Payment::Xrp, "20 XRP"},
    {"ton-eth", Payment::Ton, "20 TON"},
};
}  // namespace

// The verified deposit of a fixture, for signers tested elsewhere.
NearDeposit nearTestDeposit(const char* pair) {
  return verifiedOrder(pair).deposit;
}

TEST_F(ContactBookSigning, NearSwapInvalidPaymentArguments) {
  const auto order = verifiedOrder("usdcsol-eth");
  contact_book_store_order(&order.deposit);
  ASSERT_TRUE(contact_book_is_order());
  uint8_t bytes[33] = {};
  ASSERT_FALSE(contact_book_pay(bytes, sizeof(bytes), bytes, 32));
  EXPECT_FALSE(contact_book_pay(bytes, 32, bytes, sizeof(bytes)));
  EXPECT_FALSE(contact_book_pay(nullptr, 32, bytes, 32));
  EXPECT_FALSE(contact_book_pay(bytes, 32, nullptr, 32));
  EXPECT_TRUE(contact_book_pay(nullptr, 0, nullptr, 0));
  EXPECT_FALSE(contact_book_confirm_ata(nullptr, bytes, bytes));
  EXPECT_FALSE(contact_book_confirm_ata(bytes, nullptr, bytes));
  EXPECT_FALSE(contact_book_confirm_ata(bytes, bytes, nullptr));
  contact_book_store_order(nullptr);
  expectEmptySlot();
  NearDeposit empty = {};
  contact_book_store_order(&empty);
  expectEmptySlot();
}

TEST_F(ContactBookSigning, NearSwapBitcoinCashDestinations) {
  static const NearChain chain = {"bch",
                                  "bip122:000000000000000000651ef99cb9fcbe",
                                  "BitcoinCash",
                                  "BCH",
                                  8,
                                  NEAR_UTXO};
  NearDeposit order = {};
  order.source = &chain;
  order.amount[sizeof(order.amount) - 1] = 1;
  strcpy(order.send, "0.00000001 BCH");

  for (bool script : {false, true}) {
    SCOPED_TRACE(script);
    uint8_t raw[21] = {};
    raw[1] = 0x42;
    char legacy[64], otherType[64], cash[130], different[130];
    raw[0] = script ? 5 : 0;
    ASSERT_TRUE(base58_encode_check(raw, sizeof(raw), HASHER_SHA2D, legacy,
                                    sizeof(legacy)));
    raw[0] = script ? 0 : 5;
    ASSERT_TRUE(base58_encode_check(raw, sizeof(raw), HASHER_SHA2D, otherType,
                                    sizeof(otherType)));
    raw[0] = script ? 8 : 0;
    ASSERT_TRUE(cash_addr_encode(cash, "bitcoincash", raw, sizeof(raw)));
    raw[1] ^= 1;
    ASSERT_TRUE(cash_addr_encode(different, "bitcoincash", raw, sizeof(raw)));
    const auto* colon = strchr(cash, ':');
    ASSERT_NE(nullptr, colon);
    const std::string payload = colon + 1;
    const std::string upperPrefix = "BITCOINCASH:" + payload;
    std::string upper = cash;
    for (char& c : upper)
      if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    const std::pair<std::string, std::string> aliases[] = {
        {cash, legacy},    {legacy, cash},         {payload, legacy},
        {legacy, payload}, {upperPrefix, payload}, {payload, upperPrefix},
        {legacy, upper},   {upper, cash}};
    for (const auto& pair : aliases) {
      SCOPED_TRACE(pair.first);
      SCOPED_TRACE(pair.second);
      strcpy(order.address, pair.first.c_str());
      ASSERT_TRUE(kkconfirm_preload(8, 1));
      auto pay = [&](const char* to, uint64_t amount) {
        return contact_book_pay_u64(nullptr, 0, amount) &&
               contact_book_confirm_coin(chain.coin, to);
      };
      contact_book_store_order(&order);
      EXPECT_TRUE(pay(otherType, 2));
      EXPECT_FALSE(contact_book_covered());
      EXPECT_TRUE(pay(different, 2));
      EXPECT_FALSE(contact_book_covered());
      EXPECT_TRUE(pay(pair.second.c_str(), 1));
      EXPECT_TRUE(contact_book_covered());
      EXPECT_FALSE(pay(pair.first.c_str(), 1));
      EXPECT_TRUE(contact_book_refused());
      contact_book_store_order(&order);
      EXPECT_FALSE(pay(pair.second.c_str(), 2));
      EXPECT_TRUE(contact_book_refused());
      kkconfirm_drain();
    }
  }
}

TEST_F(ContactBookSigning, NearSwapReviewShowsTheDepositFirst) {
  for (const char* pair : {"btc-eth", "eth-zec", "sol-zec"}) {
    SCOPED_TRACE(pair);
    const auto order = verifiedOrder(pair);
    const auto m = namedOrder(pair);
    EXPECT_TRUE(kkconfirm_preload(10, 1));
    kkconfirm_capture_start();
    receiveMessage(MessageType_MessageType_NearSwapOrder, NearSwapOrder_fields,
                   &m);
    auto titles = kkconfirm_captured_titles();
    auto bodies = kkconfirm_capture_finish();
    kkconfirm_drain();
    ASSERT_TRUE(contact_book_is_order()) << fsm_test_lastFailureMessage();
    std::vector<std::string> sections;
    std::string deposit;
    for (size_t i = 0; i < titles.size(); i++) {
      std::string section = titles[i].substr(0, titles[i].find(" 1/"));
      section = section.substr(0, section.find(" 2/"));
      if (sections.empty() || sections.back() != section)
        sections.push_back(section);
      if (section == "NEAR 1CLICK") deposit += bodies[i];
    }
    EXPECT_EQ((std::vector<std::string>{"NEAR 1CLICK", "NEAR SWAP PAYOUT",
                                        "NEAR SWAP REFUND"}),
              sections);
    EXPECT_EQ(std::string("~ Verified deposit\nSend ") + order.deposit.send +
                  "\n" + order.deposit.address,
              deposit);
    contact_book_clear();
  }
}

TEST_F(ContactBookSigning, NearSwapDepositNetworkWithoutRefundPath) {
  auto m = namedOrder("arb-btc");
  m.refund_address_n_count = 0;
  const auto pages = loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  std::string body;
  for (const auto& page : pages) body += page;
  EXPECT_EQ(
      0u,
      body.find(std::string("~ Verified deposit\nSend 0.01 ETH on Arbitrum\n") +
                verifiedOrder("arb-btc").deposit.address));
}

TEST_F(ContactBookSigning, NearSwapMatchedPaymentReplacesTheOutputPage) {
  for (const auto& c : matched) {
    SCOPED_TRACE(c.pair);
    const auto order = verifiedOrder(c.pair);
    const auto baseline = runPayment(c.kind, order);
    ASSERT_EQ(0, baseline.failure);
    ASSERT_EQ(0u, depositPages(baseline.pages));
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    const auto run = runPayment(c.kind, order);
    EXPECT_EQ(0, run.failure) << fsm_test_lastFailureMessage();
    EXPECT_EQ(baseline.replies, run.replies);
    EXPECT_GE(depositPages(run.pages), 1u);
    // Exactly one logical screen of the baseline is gone: the output review.
    const auto before = logicalScreens(baseline.pages);
    auto after = logicalScreens(run.pages);
    after.erase(std::remove_if(after.begin(), after.end(), isDeposit),
                after.end());
    ASSERT_EQ(before.size(), after.size() + 1);
    size_t replaced = 0;
    while (replaced < after.size() && before[replaced] == after[replaced])
      replaced++;
    EXPECT_TRUE(std::equal(after.begin() + replaced, after.end(),
                           before.begin() + replaced + 1));
    EXPECT_NE(std::string::npos, before[replaced].second.find(c.page))
        << before[replaced].second;
    contact_book_clear();
  }
}

TEST_F(ContactBookSigning, NearSwapStreamedTransferRequiresCompleteData) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  struct RestorePolicy {
    ~RestorePolicy() { storage_setPolicy("AdvancedMode", false); }
  } restore;
  const auto order = verifiedOrder("usdceth-zec");
  auto tx = contactTx(order.deposit.token);
  tx.value.size = 0;
  tx.has_data_length = tx.has_data_initial_chunk = true;
  tx.data_length = 68;
  auto data = tx.data_initial_chunk.bytes;
  memcpy(data, "\xa9\x05\x9c\xbb", 4);
  ASSERT_TRUE(near_swap_evm_address(order.deposit.address, data + 16));
  const auto amount = orderUnits(order, 1);
  std::copy(amount.begin(), amount.end(), data + 36);
  for (unsigned split : {1u, 4u, 36u, 67u}) {
    SCOPED_TRACE(split);
    tx.data_initial_chunk.size = split;
    for (bool loaded : {false, true}) {
      SCOPED_TRACE(loaded);
      if (loaded) {
        loadOrder(namedOrder("usdceth-zec"));
        ASSERT_TRUE(contact_book_is_order());
      }
      fsm_test_clearLastFailure();
      ASSERT_TRUE(kkconfirm_preload(12, 1));
      bool requested = false, signed_tx = false;
      kk_test_set_message_hook([&](MessageType id, const void* msg) {
        if (id != MessageType_MessageType_EthereumTxRequest) return;
        const auto* reply = static_cast<const EthereumTxRequest*>(msg);
        requested |= reply->has_data_length;
        signed_tx |= reply->has_signature_v && reply->has_signature_r &&
                     reply->signature_r.size == 32 && reply->has_signature_s &&
                     reply->signature_s.size == 32;
      });
      receiveMessage(MessageType_MessageType_EthereumSignTx,
                     EthereumSignTx_fields, &tx);
      if (requested) {
        EthereumTxAck ack = {};
        ack.has_data_chunk = true;
        ack.data_chunk.size = tx.data_length - split;
        memcpy(ack.data_chunk.bytes, data + split, ack.data_chunk.size);
        receiveMessage(MessageType_MessageType_EthereumTxAck,
                       EthereumTxAck_fields, &ack);
      }
      kk_test_set_message_hook({});
      kkconfirm_drain();
      // A loaded order needs the whole transfer in one chunk; without one,
      // AdvancedMode still needs the 4-byte selector up front.
      const bool refused = loaded || split < 4;
      EXPECT_EQ(!refused, requested);
      EXPECT_EQ(!refused, signed_tx);
      EXPECT_EQ(refused ? FailureType_Failure_SyntaxError : 0,
                fsm_test_lastFailureCode())
          << fsm_test_lastFailureMessage();
      EXPECT_FALSE(ethereum_signing_isInProgress());
      expectEmptySlot();
    }
  }
}

// Solidity contracts ignore trailing calldata and old ones mask the recipient
// word, so these still pay the deposit. None is the plain transfer an order
// can be compared with.
TEST_F(ContactBookSigning, NearSwapMalformedTransferIsRefused) {
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  struct RestorePolicy {
    ~RestorePolicy() { storage_setPolicy("AdvancedMode", false); }
  } restore;
  const auto order = verifiedOrder("usdceth-zec");
  const struct {
    const char* name;
    unsigned total, first;
    bool dirty, value;
  } cases[] = {{"trailing byte", 69, 69, false, false},
               {"trailing byte in a later chunk", 69, 68, false, false},
               {"trailing word", 100, 100, false, false},
               {"dirty recipient word", 68, 68, true, false},
               {"with ETH", 68, 68, false, true}};
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    auto tx = contactTx(order.deposit.token);
    tx.value.size = c.value ? 1 : 0;
    tx.value.bytes[0] = 1;
    tx.has_data_length = tx.has_data_initial_chunk = true;
    tx.data_length = c.total;
    tx.data_initial_chunk.size = c.first;
    auto data = tx.data_initial_chunk.bytes;
    memset(data, 0, 100);
    memcpy(data, "\xa9\x05\x9c\xbb", 4);
    if (c.dirty) data[4] = 1;
    ASSERT_TRUE(near_swap_evm_address(order.deposit.address, data + 16));
    const auto amount = orderUnits(order, 1);
    std::copy(amount.begin(), amount.end(), data + 36);
    // An order on another chain, EVM or not, says nothing about this one.
    for (const char* pair : {"", "sol-zec", "usdcbase-btc", "usdceth-zec"}) {
      SCOPED_TRACE(pair);
      const bool loaded = !strcmp(pair, "usdceth-zec");
      if (*pair) {
        loadOrder(namedOrder(pair));
        ASSERT_TRUE(contact_book_is_order());
      }
      fsm_test_clearLastFailure();
      ASSERT_TRUE(kkconfirm_preload(12, 1));
      bool requested = false, signed_tx = false;
      kk_test_set_message_hook([&](MessageType id, const void* msg) {
        if (id != MessageType_MessageType_EthereumTxRequest) return;
        const auto* reply = static_cast<const EthereumTxRequest*>(msg);
        requested |= reply->has_data_length;
        signed_tx |= reply->has_signature_r && reply->has_signature_s;
      });
      receiveMessage(MessageType_MessageType_EthereumSignTx,
                     EthereumSignTx_fields, &tx);
      if (requested) {
        EthereumTxAck ack = {};
        ack.has_data_chunk = true;
        ack.data_chunk.size = c.total - c.first;
        receiveMessage(MessageType_MessageType_EthereumTxAck,
                       EthereumTxAck_fields, &ack);
      }
      kk_test_set_message_hook({});
      kkconfirm_drain();
      EXPECT_EQ(!loaded, signed_tx);
      EXPECT_EQ(loaded ? FailureType_Failure_SyntaxError : 0,
                fsm_test_lastFailureCode())
          << fsm_test_lastFailureMessage();
      EXPECT_FALSE(ethereum_signing_isInProgress());
      expectEmptySlot();
    }
  }
}

// The same for an instruction the Solana parser does not know.
TEST_F(ContactBookSigning, NearSwapUnknownSolanaInstructionIsRefused) {
  struct Restore {
    ~Restore() {
      paddedSol = false;
      storage_setPolicy("AdvancedMode", false);
    }
  } restore;
  paddedSol = true;
  const PaymentCase cases[] = {{"sol-zec", Payment::Sol},
                               {"usdcsol-eth", Payment::Checked}};
  for (bool advanced : {false, true}) {
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", advanced));
    for (const auto& c : cases) {
      SCOPED_TRACE(c.pair);
      const auto order = verifiedOrder(c.pair);
      EXPECT_TRUE(runPayment(c.kind, order).signed_tx)
          << fsm_test_lastFailureMessage();
      loadOrder(namedOrder("eth-zec"));
      EXPECT_TRUE(runPayment(c.kind, order).signed_tx);
      loadOrder(namedOrder(c.pair));
      ASSERT_TRUE(contact_book_is_order());
      const auto run = runPayment(c.kind, order);
      expectRefusal(run);
      EXPECT_FALSE(run.signed_tx);
      expectEmptySlot();
    }
  }
}

// Keys of a lookup table the host resolved are not proven, so a payment that
// uses one cannot be compared either.
TEST_F(ContactBookSigning, NearSwapHostLookupTableIsRefused) {
  const auto order = verifiedOrder("sol-zec");
  SolanaSignTx tx = {};
  const uint32_t path[] = {0x8000002c, 0x800001f5, 0x80000000, 0x80000000};
  tx.address_n_count = 4;
  memcpy(tx.address_n, path, sizeof(path));
  // v0: the signer and the System program, then a transfer to entry 0 of the
  // table, which the host says is the deposit.
  std::vector<uint8_t> raw = {SOL_VERSION_FLAG, 1, 0, 1, 2};
  uint8_t signer[32], deposit[32];
  size_t n = 32;
  ASSERT_TRUE(b58tobin(signer, &n, order.refund));
  n = 32;
  ASSERT_TRUE(b58tobin(deposit, &n, order.deposit.address));
  raw.insert(raw.end(), signer, signer + 32);
  raw.insert(raw.end(), 32, 0);     // System program
  raw.insert(raw.end(), 32, 0x44);  // blockhash
  const uint8_t transfer[] = {1, 1, 2, 0, 2, 12, 2, 0, 0, 0};
  raw.insert(raw.end(), transfer, transfer + sizeof(transfer));
  uint64_t amount = orderUnits64(order, 1);
  for (int i = 0; i < 8; i++, amount >>= 8) raw.push_back((uint8_t)amount);
  raw.push_back(1);
  raw.insert(raw.end(), 32, 0x55);  // table
  raw.insert(raw.end(), {1, 0, 0});
  tx.has_raw_tx = true;
  tx.raw_tx.size = raw.size();
  std::copy(raw.begin(), raw.end(), tx.raw_tx.bytes);
  tx.lut_account_count = 1;
  tx.lut_account[0].size = 32;
  memcpy(tx.lut_account[0].bytes, deposit, 32);
  for (const char* pair : {"", "eth-zec", "sol-zec"}) {
    SCOPED_TRACE(pair);
    const bool refused = !strcmp(pair, "sol-zec");
    if (*pair) {
      loadOrder(namedOrder(pair));
      ASSERT_TRUE(contact_book_is_order());
    }
    fsm_test_clearLastFailure();
    ASSERT_TRUE(kkconfirm_preload(20, 0));
    bool signed_tx = false;
    kk_test_set_message_hook([&](MessageType id, const void*) {
      signed_tx |= id == MessageType_MessageType_SolanaSignedTx;
    });
    receiveMessage(MessageType_MessageType_SolanaSignTx, SolanaSignTx_fields,
                   &tx);
    kk_test_set_message_hook({});
    kkconfirm_drain();
    EXPECT_EQ(!refused, signed_tx);
    EXPECT_STREQ(refused ? "Refused: not the signed 1Click payment" : "",
                 fsm_test_lastFailureMessage());
    expectEmptySlot();
  }
}

// A blind TON request is refused for an order of the coin. A token order can
// be paid only that way, so it is still reviewed as blind.
TEST_F(ContactBookSigning, NearSwapBlindTonRequestIsRefused) {
  struct Restore {
    ~Restore() { storage_setPolicy("AdvancedMode", false); }
  } restore;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  const auto order = verifiedOrder("ton-eth");
  ASSERT_EQ(0, order.deposit.token_len);
  auto token = order.deposit;
  token.token_len = 1;
  memset(token.amount, 0, sizeof(token.amount));
  const auto other = verifiedOrder("eth-zec").deposit;
  const struct {
    const NearDeposit* loaded;
    bool refused;
  } cases[] = {
      {nullptr, false}, {&other, false}, {&token, false}, {&order.deposit, true}};
  auto bytes = contactHex(
      "08ac8080800808df848080080880808080081a20689b5216e24432b3ee608c39c9b114bd"
      "cbc91862d97c17364c6dd7953e9a7de2");
  for (const auto& c : cases) {
    SCOPED_TRACE(&c - cases);
    if (c.loaded) contact_book_store_order(c.loaded);
    fsm_test_clearLastFailure();
    ASSERT_TRUE(kkconfirm_preload(4, 0));
    bool signed_tx = false;
    kk_test_set_message_hook([&](MessageType id, const void*) {
      signed_tx |= id == MessageType_MessageType_TonSignedTx;
    });
    receiveEncodedMessage(MessageType_MessageType_TonSignTx, bytes.data(),
                          bytes.size());
    kk_test_set_message_hook({});
    kkconfirm_drain();
    EXPECT_EQ(!c.refused, signed_tx) << fsm_test_lastFailureMessage();
    EXPECT_STREQ(c.refused ? "Refused: not the signed 1Click payment" : "",
                 fsm_test_lastFailureMessage());
    expectEmptySlot();
  }
}

// TRON takes such a call only as unverified data, where nothing is compared.
TEST_F(ContactBookSigning, NearSwapMalformedTronTransferIsRefused) {
  const auto order = verifiedOrder("usdttrx-eth");
  struct Restore {
    ~Restore() {
      malformedTron = 0;
      storage_setPolicy("AdvancedMode", false);
    }
  } restore;
  for (bool advanced : {false, true}) {
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", advanced));
    for (int shape : {1, 2}) {
      SCOPED_TRACE(shape);
      malformedTron = shape;
      const auto baseline = runPayment(Payment::Trc20, order);
      EXPECT_TRUE(baseline.signed_tx) << fsm_test_lastFailureMessage();
      // An order on another chain says nothing about a TRON request.
      loadOrder(namedOrder("eth-zec"));
      EXPECT_TRUE(runPayment(Payment::Trc20, order).signed_tx);
      loadOrder(namedOrder("usdttrx-eth"));
      ASSERT_TRUE(contact_book_is_order());
      const auto run = runPayment(Payment::Trc20, order);
      expectRefusal(run);
      EXPECT_FALSE(run.signed_tx);
      expectEmptySlot();
    }
  }
}

#if ZCASH_PRIVACY
// A viewing key goes only to the connection that asked for it.
TEST_F(ContactBookSigning, UsbResetCancelsTheZcashViewingKeyExport) {
  ZcashGetOrchardFVK request = {};
  request.has_account = true;
  for (bool interrupted : {false, true}) {
    SCOPED_TRACE(interrupted);
    ASSERT_TRUE(kkconfirm_preload(1, 1));
    int keys = 0, prompts = 0;
    kk_test_set_message_hook([&](MessageType id, const void*) {
      keys += id == MessageType_MessageType_ZcashOrchardFVK;
      prompts += id == MessageType_MessageType_ButtonRequest;
    });
    bool reset = false;
    kk_test_set_poll_hook([&] {
      if (interrupted && prompts && !reset) {
        reset = true;
        msg_transport_reset();
      }
    });
    receiveMessage(MessageType_MessageType_ZcashGetOrchardFVK,
                   ZcashGetOrchardFVK_fields, &request);
    kk_test_set_poll_hook({});
    kk_test_set_message_hook({});
    kkconfirm_drain();
    EXPECT_EQ(interrupted, reset);
    EXPECT_EQ(1, prompts);
    EXPECT_EQ(interrupted ? 0 : 1, keys);
  }
}
#endif

TEST_F(ContactBookSigning, NearSwapAnotherAmountIsRefused) {
  for (const auto& c : matched) {
    for (int delta : {1, -1}) {
      SCOPED_TRACE(c.pair);
      SCOPED_TRACE(delta);
      const auto order = verifiedOrder(c.pair);
      loadOrder(namedOrder(c.pair));
      ASSERT_TRUE(contact_book_is_order());
      const auto run = runPayment(c.kind, order, delta);
      expectRefusal(run);
      EXPECT_EQ(0u, depositPages(run.pages));
      expectEmptySlot();
      // Refused, not reviewed: the same request without an order signs. A
      // Bitcoin request stops before its signatures: the reviewed outputs
      // lead on to the next unsigned stage.
      const auto again = runPayment(c.kind, order, delta);
      EXPECT_EQ(0, again.failure) << fsm_test_lastFailureMessage();
      EXPECT_EQ(0u, depositPages(again.pages));
      if (c.kind == Payment::Bitcoin) {
        ASSERT_FALSE(again.replies.empty());
        EXPECT_EQ(MessageType_MessageType_TxRequest, again.replies.back());
        EXPECT_EQ(RequestType_TXINPUT, again.utxo_request);
      } else {
        EXPECT_TRUE(again.signed_tx);
      }
    }
  }
}

TEST_F(ContactBookSigning, NearSwapSameAmountElsewhereIsReviewedAsToday) {
  const struct {
    const char* pair;
    Payment kind;
    const char* other;  // else the wallet's refund address
  } cases[] = {
      {"btc-eth", Payment::Bitcoin, nullptr},
      {"eth-zec", Payment::Eth, nullptr},
      {"usdceth-zec", Payment::Erc20, nullptr},
      {"sol-zec", Payment::Sol, nullptr},
      // Base58 is case-sensitive: the deposit with one letter's case
      // changed is another Solana key.
      {"sol-zec", Payment::Sol, "V3apTLHUytr1xo4S1xmToUbncURcmjXJpj8v4oqj6eD"},
      {"usdcsol-eth", Payment::Checked, nullptr}};
  for (const auto& c : cases) {
    SCOPED_TRACE(c.pair);
    const auto order = verifiedOrder(c.pair);
    const char* other = c.other ? c.other : order.refund;
    SCOPED_TRACE(other);
    ASSERT_STRNE(order.deposit.address, other);
    const auto baseline = runPayment(c.kind, order, 0, other);
    ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    const auto run = runPayment(c.kind, order, 0, other);
    EXPECT_EQ(baseline.pages, run.pages);
    EXPECT_EQ(baseline.replies, run.replies);
    contact_book_clear();
  }
}

// An unchecked SPL transfer names no mint, so the device cannot tell the
// deposit's token account: its own pages only, at any amount (flash budget).
// Even a transfer whose destination is the deposit wallet itself is never
// shown as the verified deposit.
TEST_F(ContactBookSigning, NearSwapUncheckedTransferIsNotCompared) {
  struct Reset {
    ~Reset() { depositWallet = false; }
  } reset;
  const auto order = verifiedOrder("usdcsol-eth");
  for (bool wallet : {false, true}) {
    depositWallet = wallet;
    for (int delta : {0, 1}) {
      SCOPED_TRACE(testing::Message() << wallet << " " << delta);
      const auto baseline = runPayment(Payment::Transfer, order, delta);
      ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
      loadOrder(namedOrder("usdcsol-eth"));
      ASSERT_TRUE(contact_book_is_order());
      const auto run = runPayment(Payment::Transfer, order, delta);
      EXPECT_EQ(0, run.failure) << fsm_test_lastFailureMessage();
      EXPECT_EQ(baseline.pages, run.pages);
      EXPECT_EQ(0u, depositPages(run.pages));
      contact_book_clear();
    }
  }
}

// The owner key is not its associated token account. Naming the owner as
// the token account must never display the quote, even with a checked mint.
TEST_F(ContactBookSigning, NearSwapCheckedTransferToDepositWallet) {
  struct Reset {
    ~Reset() { depositWallet = false; }
  } reset;
  depositWallet = true;
  const auto order = verifiedOrder("usdcsol-eth");
  for (int delta : {0, 1}) {
    SCOPED_TRACE(delta);
    const auto baseline = runPayment(Payment::Checked, order, delta);
    ASSERT_EQ(0, baseline.failure);
    loadOrder(namedOrder("usdcsol-eth"));
    ASSERT_TRUE(contact_book_is_order());
    const auto run = runPayment(Payment::Checked, order, delta);
    EXPECT_EQ(baseline.replies, run.replies);
    EXPECT_EQ(baseline.pages, run.pages);
    EXPECT_EQ(0u, depositPages(run.pages));
  }
}

// Lamports or value moved to the deposit by anything but a payment (a nonce
// withdrawal, an account close, a Wanchain-type request) are refused.
TEST_F(ContactBookSigning, NearSwapOtherMovesToTheDepositAreRefused) {
  const PaymentCase cases[] = {{"usdcsol-eth", Payment::Close},
                               {"sol-zec", Payment::Withdraw},
                               {"sol-zec", Payment::StakeWithdraw},
                               {"sol-zec", Payment::VoteWithdraw},
                               {"eth-zec", Payment::Wan}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    SCOPED_TRACE(static_cast<int>(c.kind));
    const auto order = verifiedOrder(c.pair);
    const auto baseline = runPayment(c.kind, order);
    ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
    if (c.kind == Payment::StakeWithdraw || c.kind == Payment::VoteWithdraw) {
      loadOrder(namedOrder("eth-zec"));
      ASSERT_TRUE(contact_book_is_order());
      const auto other = runPayment(c.kind, order);
      EXPECT_EQ(baseline.pages, other.pages);
      EXPECT_EQ(baseline.replies, other.replies);
    }
    loadOrder(namedOrder(c.pair));
    ASSERT_TRUE(contact_book_is_order());
    const auto run = runPayment(c.kind, order);
    expectRefusal(run);
    EXPECT_EQ(0u, depositPages(run.pages));
    expectEmptySlot();
  }
}

// An order whose token the device cannot name has no amount to compare: its
// first payment shows both pages, a second one is refused.
TEST_F(ContactBookSigning, NearSwapUnknownTokenIsPaidOnce) {
  struct Reset {
    ~Reset() { repeat = 1; }
  } reset;
  const auto order = verifiedOrder("usdcsol-eth");
  const auto baseline = runPayment(Payment::Checked, order);
  ASSERT_EQ(0, baseline.failure);
  ASSERT_FALSE(baseline.pages.empty());
  NearDeposit unknown = order.deposit;
  memset(unknown.amount, 0, sizeof(unknown.amount));
  unknown.token_len = 1;
  for (int n : {1, 2}) {
    SCOPED_TRACE(n);
    repeat = n;
    contact_book_store_order(&unknown);
    const auto run = runPayment(Payment::Checked, order);
    EXPECT_GE(depositPages(run.pages), 1u);
    if (n == 1) {
      EXPECT_EQ(0, run.failure) << fsm_test_lastFailureMessage();
      EXPECT_TRUE(missingPages(baseline.pages, run.pages).empty());
      EXPECT_EQ(baseline.replies, run.replies);
    } else
      expectRefusal(run);
    contact_book_clear();
  }
}

TEST_F(ContactBookSigning, NearSwapJupiterRefusesOnlySolanaOrders) {
  const auto order = verifiedOrder("sol-zec");
  const auto baseline = runPayment(Payment::Jupiter, order);
  ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
  ASSERT_EQ(2u, baseline.pages.size());
  EXPECT_EQ("SOLANA: JUPITERZ TO ME (5 BPS)", baseline.pages[0].first);
  EXPECT_EQ(std::vector<MessageType>{MessageType_MessageType_SolanaSignedTx},
            baseline.replies);
  for (const char* pair : {"sol-zec", "usdcsol-eth", "eth-zec"}) {
    SCOPED_TRACE(pair);
    loadOrder(namedOrder(pair));
    ASSERT_TRUE(contact_book_is_order());
    const auto run = runPayment(Payment::Jupiter, order);
    if (std::string(pair) == "eth-zec") {
      EXPECT_EQ(baseline.pages, run.pages);
      EXPECT_EQ(baseline.replies, run.replies);
    } else {
      expectRefusal(run);
      EXPECT_EQ(0u, depositPages(run.pages));
    }
    expectEmptySlot();
  }
}

// Both native and token orders on Solana are identified by their source.
TEST_F(ContactBookSigning, NearSwapSolanaOrderIsKnown) {
  for (const char* pair : {"sol-zec", "usdcsol-eth", "btc-eth", "eth-zec"}) {
    SCOPED_TRACE(pair);
    loadOrder(namedOrder(pair));
    ASSERT_TRUE(contact_book_is_order());
    EXPECT_EQ(std::string(pair).find("sol") != std::string::npos,
              contact_book_is_order_on(NEAR_SOL));
    contact_book_clear();
  }
  EXPECT_FALSE(contact_book_is_order_on(NEAR_SOL));
}

TEST_F(ContactBookSigning, NearSwapPollBetweenOutputs) {
  const auto order = verifiedOrder("btc-eth");
  const char* to = order.deposit.address;
  enum Event { FeaturesPoll, CoinsPoll, PingPoll, Reset, ResetThenIdle };
  for (auto event : {FeaturesPoll, CoinsPoll, PingPoll, Reset, ResetThenIdle}) {
    SCOPED_TRACE(event);
    loadOrder(namedOrder("btc-eth"));
    ASSERT_TRUE(contact_book_is_order());
    ASSERT_TRUE(kkconfirm_preload(12, 1));
    bool between = false;
    kk_test_set_message_hook([](MessageType type, const void* msg) {
      if (type == MessageType_MessageType_TxRequest) {
        const auto* request = static_cast<const TxRequest*>(msg);
        EXPECT_FALSE(request->has_serialized &&
                     request->serialized.has_signature);
      }
    });
    bitcoinPayment(to, orderUnits64(order, 0), to, [&] {
      between = true;
      EXPECT_TRUE(signing_is_active());
      EXPECT_TRUE(contact_book_consuming());
      if (event == Reset || event == ResetThenIdle) {
        msg_transport_reset();
        if (event == ResetThenIdle) {
          toggle_screensaver();
          EXPECT_FALSE(signing_is_active());
        }
        return;
      }
      GetFeatures features = {};
      GetCoinTable coins = {};
      Ping ping = {};
      if (event == FeaturesPoll)
        receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                       &features);
      else if (event == CoinsPoll)
        receiveMessage(MessageType_MessageType_GetCoinTable,
                       GetCoinTable_fields, &coins);
      else
        receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
      EXPECT_TRUE(contact_book_is_order());
      EXPECT_TRUE(contact_book_consuming());
    });
    kk_test_set_message_hook({});
    kkconfirm_drain();
    EXPECT_TRUE(between);
    if (event == Reset || event == ResetThenIdle)
      EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
                fsm_test_lastFailureCode());
    else
      EXPECT_STREQ("Refused: not the signed 1Click payment",
                   fsm_test_lastFailureMessage());
    EXPECT_FALSE(signing_is_active());
    expectEmptySlot();
    signing_abort();
  }
}

TEST_F(ContactBookSigning, NearSwapSecondOutputIsReviewed) {
  const auto order = verifiedOrder("btc-eth");
  const char* other = order.refund;
  const auto baseline = runPayment(Payment::Bitcoin, order, 0, nullptr, other);
  ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
  loadOrder(namedOrder("btc-eth"));
  const auto run = runPayment(Payment::Bitcoin, order, 0, nullptr, other);
  EXPECT_EQ(0, run.failure) << fsm_test_lastFailureMessage();
  EXPECT_GE(depositPages(run.pages), 1u);
  const auto missing = missingPages(baseline.pages, run.pages);
  ASSERT_EQ(1u, missing.size());
  EXPECT_NE(std::string::npos, missing[0].second.find("0.001 BTC"));
  // The second output's page is still shown.
  EXPECT_TRUE(
      std::any_of(run.pages.begin(), run.pages.end(), [&](const auto& p) {
        return p.second.find("0.0001 BTC") != std::string::npos;
      }));
  contact_book_clear();
}

// Another asset to the deposit is refused: a token for a coin order, even
// one whose contract or mint is all zeros, the coin for a token order, and
// another token of the same length with the same recipient and amount (USDT
// for a USDC order, an unlisted TRC-20 contract for a USDT order).
TEST_F(ContactBookSigning, NearSwapAnotherAssetIsRefused) {
  struct Reset {
    ~Reset() { zeroToken = otherToken = false; }
  } reset;
  const struct {
    const char* pair;
    Payment kind;
    bool zero, other;
  } cases[] = {{"eth-zec", Payment::Erc20, false, false},
               {"eth-zec", Payment::Erc20, true, false},
               {"usdceth-zec", Payment::Eth, false, false},
               {"usdceth-zec", Payment::Erc20, false, true},
               {"usdttrx-eth", Payment::Trc20, false, true},
               {"sol-zec", Payment::Checked, false, false},
               {"sol-zec", Payment::Checked, true, false},
               {"usdcsol-eth", Payment::Sol, false, false}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    SCOPED_TRACE(c.zero);
    SCOPED_TRACE(c.other);
    zeroToken = c.zero;
    otherToken = c.other;
    const auto order = verifiedOrder(c.pair);
    const auto baseline = runPayment(c.kind, order);
    ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
    loadOrder(namedOrder(c.pair));
    const auto run = runPayment(c.kind, order);
    expectRefusal(run);
    EXPECT_EQ(0u, depositPages(run.pages));
    expectEmptySlot();
  }
}

// A checked transfer naming the deposit wallet as its owner hint takes the
// derived-recipient path, which compares the payment as well: the exact
// amount replaces the amount page, one unit more or less is refused.
TEST_F(ContactBookSigning, NearSwapCheckedTransferWithOwnerHint) {
  struct Reset {
    ~Reset() { ownerHint = false; }
  } reset;
  ownerHint = true;
  const auto order = verifiedOrder("usdcsol-eth");
  const auto baseline = runPayment(Payment::Checked, order);
  ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
  ASSERT_EQ(0u, depositPages(baseline.pages));
  ASSERT_TRUE(std::any_of(
      baseline.pages.begin(), baseline.pages.end(), [](const auto& p) {
        return p.second.find("Token account derived for wallet") == 0;
      }));
  loadOrder(namedOrder("usdcsol-eth"));
  ASSERT_TRUE(contact_book_is_order());
  const auto run = runPayment(Payment::Checked, order);
  EXPECT_EQ(0, run.failure) << fsm_test_lastFailureMessage();
  EXPECT_EQ(baseline.replies, run.replies);
  EXPECT_GE(depositPages(run.pages), 1u);
  const auto missing = missingPages(baseline.pages, run.pages);
  ASSERT_EQ(1u, missing.size());
  EXPECT_EQ(0u, missing[0].second.find("Send 30 USDC to "))
      << missing[0].second;
  contact_book_clear();
  for (int delta : {1, -1}) {
    SCOPED_TRACE(delta);
    loadOrder(namedOrder("usdcsol-eth"));
    ASSERT_TRUE(contact_book_is_order());
    expectRefusal(runPayment(Payment::Checked, order, delta));
    expectEmptySlot();
  }
}

// Two payments of the order to its deposit in one request pay it twice: the
// second is refused, as another amount is.
TEST_F(ContactBookSigning, NearSwapSecondDepositIsRefused) {
  struct Reset {
    ~Reset() { repeat = 1; }
  } reset;
  repeat = 2;
  const PaymentCase cases[] = {{"sol-zec", Payment::Sol},
                               {"usdcsol-eth", Payment::Checked}};
  for (auto c : cases) {
    SCOPED_TRACE(c.pair);
    const auto order = verifiedOrder(c.pair);
    const auto baseline = runPayment(c.kind, order);
    ASSERT_EQ(0, baseline.failure) << fsm_test_lastFailureMessage();
    loadOrder(namedOrder(c.pair));
    const auto run = runPayment(c.kind, order);
    expectRefusal(run);
    EXPECT_EQ(std::vector<MessageType>{MessageType_MessageType_Failure},
              run.replies);
    EXPECT_GE(depositPages(run.pages), 1u);
    expectEmptySlot();
  }
}

TEST_F(ContactBookSigning, NearSwapClearedOrderSkipsNothing) {
  for (const auto& c : matched) {
    for (bool cancel : {false, true}) {
      SCOPED_TRACE(c.pair);
      const auto order = verifiedOrder(c.pair);
      const auto baseline = runPayment(c.kind, order);
      loadOrder(namedOrder(c.pair));
      ASSERT_TRUE(contact_book_is_order());
      if (cancel)
        keepkey_before_message_dispatch(MessageType_MessageType_Cancel);
      else
        msg_transport_reset();
      expectEmptySlot();
      EXPECT_EQ(baseline.pages, runPayment(c.kind, order).pages);
    }
  }
}

TEST_F(ContactBookSigning, NearSwapOwners) {
  for (const auto& o : orders) {
    SCOPED_TRACE(o.name);
    auto m = orderMessage(o);
    auto pages = loadOrder(m);
#if !ZCASH_PRIVACY
    if (!strcmp(o.name, "eth-ua")) {
      EXPECT_TRUE(pages.empty());
      EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
      expectEmptySlot();
      continue;
    }
#endif
    ASSERT_TRUE(contact_book_is_order()) << fsm_test_lastFailureMessage();
    ASSERT_FALSE(pages.empty());
    contact_book_clear();
    if (!o.payout.empty()) {
      m.payout_address_n[2]++;
      EXPECT_TRUE(loadOrder(m).empty());
      EXPECT_FALSE(contact_book_is_order());
      m.payout_address_n[2]--;
      m.payout_address_n[0] = 0x8000002f;
      EXPECT_TRUE(loadOrder(m).empty());
      m = orderMessage(o);
      m.payout_script_type = InputScriptType_SPENDMULTISIG;
      EXPECT_TRUE(loadOrder(m).empty());
    }
    m = orderMessage(o);
    m.refund_address_n[2]++;
    EXPECT_TRUE(loadOrder(m).empty());
    m.refund_address_n_count = m.payout_address_n_count = 0;
    pages = loadOrder(m);
    ASSERT_TRUE(contact_book_is_order());
    EXPECT_GE(pages.size(), 2u);
    contact_book_clear();
  }
}
TEST_F(ContactBookSigning, NearSwapRecipient) {
  const auto o = std::find_if(
      std::begin(orders), std::end(orders),
      [](const OrderFixture& x) { return !strcmp(x.name, "eth-zec"); });
  ASSERT_NE(o, std::end(orders));
  auto m = orderMessage(*o);
  auto recipient = contactHex("0248A01A85E0936D100B25cbD045F331D2223995");
  auto tx = contactTx(recipient.data());
  const uint8_t deposit[7] = {0x23, 0x86, 0xf2, 0x6f, 0xc1, 0, 0};  // 0.01 ETH
  tx.value.size = sizeof(deposit);
  std::memcpy(tx.value.bytes, deposit, sizeof(deposit));
  const auto baseline = contactReview(tx, 0);
  ASSERT_EQ(1u, baseline.size());
  std::vector<std::string> screens;
  for (int yes = 0; yes < 3; yes++) {
    loadOrder(m);
    ASSERT_TRUE(contact_book_is_order());
    screens = contactReview(tx, yes);
    ASSERT_EQ((size_t)yes + 1, screens.size());
    EXPECT_EQ("~ Verified deposit\nSend 0.01 ETH\n", screens.front());
    if (yes)
      EXPECT_EQ("0x0248A01A85E0936D100B25cbD045F331D2223995", screens[1]);
    // The fee follows: the deposit page replaced the Send page.
    if (yes == 2) EXPECT_NE(baseline.front(), screens.back());
    EXPECT_FALSE(contact_book_is_order());
    EXPECT_EQ(baseline, contactReview(tx, 0));
  }
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  tx.chain_id = 8453;
  screens = contactReview(tx, 0);
  ASSERT_FALSE(screens.empty());
  EXPECT_EQ(std::string::npos, screens.front().find("Verified deposit"));
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  tx.chain_id = 1;
  tx.has_data_length = tx.has_data_initial_chunk = true;
  tx.data_length = tx.data_initial_chunk.size = 4;
  screens = contactReview(tx, 0);
  ASSERT_FALSE(screens.empty());
  EXPECT_EQ(std::string::npos, screens.front().find("Verified deposit"));
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  m.manager_signature.bytes[1] ^= 1;
  EXPECT_TRUE(loadOrder(m).empty());
  EXPECT_FALSE(contact_book_is_order());
}

TEST_F(ContactBookSigning, NearSwapLifetime) {
  loadAllWallet();
  auto m = orderMessage(orders[0]);
  auto own = loadOrder(m);
  ASSERT_TRUE(contact_book_is_order()) << fsm_test_lastFailureMessage();
  ASSERT_FALSE(own.empty());
  for (size_t i = 0; i < own.size(); i++) {
    EXPECT_EQ(i + 1, loadOrder(m, i).size());
    EXPECT_FALSE(contact_book_is_order());
    EXPECT_EQ(own, loadOrder(m));
  }
  m.refund_address_n_count = m.payout_address_n_count = 0;
  auto pages = loadOrder(m);
  ASSERT_GE(pages.size(), 2u);
  for (size_t i = 0; i < pages.size(); i++) {
    EXPECT_EQ(i + 1, loadOrder(m, i).size());
    EXPECT_FALSE(contact_book_is_order());
    EXPECT_EQ(pages, loadOrder(m));
    ASSERT_TRUE(contact_book_is_order());
  }
  sendContactProof(PROOF3_0);
  EXPECT_FALSE(contact_book_is_order());
  EXPECT_STREQ("Alice", contact_book_label());
  loadOrder(m);
  EXPECT_EQ(nullptr, contact_book_label());
  ASSERT_TRUE(contact_book_is_order());
  session_clear(true);
  EXPECT_FALSE(contact_book_is_order());
  for (auto id : {MessageType_MessageType_Cancel, MessageType_MessageType_Ping,
                  MessageType_MessageType_GetAddress,
                  MessageType_MessageType_GetFeatures}) {
    loadOrder(m);
    ASSERT_TRUE(contact_book_is_order());
    keepkey_before_message_dispatch(id);
    EXPECT_FALSE(contact_book_is_order());
  }
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  fsm_sendFailure(FailureType_Failure_Other, "failed");
  EXPECT_FALSE(contact_book_is_order());
  loadOrder(m);
  ASSERT_TRUE(contact_book_is_order());
  contact_book_begin();
  EXPECT_TRUE(contact_book_consuming());
  contact_book_begin();
  EXPECT_FALSE(contact_book_is_order());
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  ASSERT_TRUE(signing_is_active());
  EXPECT_FALSE(
      keepkey_before_message_dispatch(MessageType_MessageType_NearSwapOrder));
  EXPECT_FALSE(contact_book_is_order());
  signing_abort();
}

TEST_F(ContactBookSigning, BadCoinPageBetweenTxAcksKeepsProof) {
  sendContactProof(PROOF3_0);
  ASSERT_TRUE(keepkey_before_message_dispatch(MessageType_MessageType_SignTx));
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  signing_init(&start, coinByName("Bitcoin"), &root);
  TransactionType input = {};
  input.inputs_count = 1;
  input.inputs[0].prev_hash.size = 32;
  signing_txack(&input);
  ASSERT_TRUE(signing_is_active()) << fsm_test_lastFailureMessage();
  GetCoinTable bad = {};
  bad.has_start = true;
  receiveMessage(MessageType_MessageType_GetCoinTable, GetCoinTable_fields,
                 &bad);
  EXPECT_STREQ("Incorrect GetCoinTable parameters",
               fsm_test_lastFailureMessage());
  EXPECT_STREQ("Alice", contact_book_label());
  TxAck invalid = {};
  receiveMessage(MessageType_MessageType_TxAck, TxAck_fields, &invalid);
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(nullptr, contact_book_label());
}

TEST_F(ContactBookSigning, LabelsAPlainSendThenShowsTheAddress) {
  sendContactProof(PROOF3_0);
  ASSERT_STREQ("Alice", contact_book_label()) << "no AdvancedMode needed";

  auto screens = contactReview(contactTx(alice.data()), 2);
  ASSERT_EQ(3u, screens.size());
  EXPECT_EQ("Send 1 ETH to Alice", screens[0]);
  EXPECT_EQ(kAliceChecksum, screens[1]);
  EXPECT_EQ(nullptr, contact_book_label());

  /* One proof, one request: the next send shows the address. */
  screens = contactReview(contactTx(alice.data()), 0);
  ASSERT_EQ(1u, screens.size());
  EXPECT_EQ(std::string("Send 1 ETH to ") + kAliceChecksum, screens[0]);
}

TEST_F(ContactBookSigning, NeverLabelsAWanchainTypeRequest) {
  for (uint32_t type : {1u, 6u}) {
    sendContactProof(PROOF3_0);
    ASSERT_STREQ("Alice", contact_book_label());
    EthereumSignTx tx = contactTx(alice.data());
    tx.has_tx_type = true;
    tx.tx_type = type;
    const auto screens = contactReview(tx, 0);
    ASSERT_EQ(1u, screens.size()) << type;
    EXPECT_EQ(std::string("Send 1 WAN to ") + kAliceChecksum, screens[0]);
  }
}

TEST_F(ContactBookSigning, LabelsAKnownTokenTransferRecipient) {
  static const uint8_t usdc[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                                   0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                                   0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
  EthereumSignTx tx = contactTx(usdc);
  tx.value.size = 0;
  tx.has_data_length = tx.has_data_initial_chunk = true;
  tx.data_length = tx.data_initial_chunk.size = 68;
  std::memcpy(tx.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  std::memcpy(tx.data_initial_chunk.bytes + 16, alice.data(), 20);
  tx.data_initial_chunk.bytes[67] = 1;

  sendContactProof(PROOF3_0);
  auto screens = contactReview(tx, 1);
  ASSERT_EQ(2u, screens.size());
  EXPECT_EQ("Send 0.000001 USDC to Alice", screens[0]);
  EXPECT_EQ(kAliceChecksum, screens[1]);
}

/* A label is for a plain recipient only: a call with calldata to the same
 * address keeps the raw address and the AdvancedMode gate. */
TEST_F(ContactBookSigning, NeverLabelsAContractCall) {
  EthereumSignTx tx = contactTx(alice.data());
  tx.has_data_length = tx.has_data_initial_chunk = true;
  tx.data_length = tx.data_initial_chunk.size = 4;
  std::memcpy(tx.data_initial_chunk.bytes, "\xde\xad\xbe\xef", 4);

  sendContactProof(PROOF3_0);
  auto screens = contactReview(tx, 0);
  ASSERT_EQ(1u, screens.size());
  EXPECT_EQ(std::string("Send 1 ETH to ") + kAliceChecksum, screens[0]);
}

/* An approval names a spender, and an unknown token has no trusted symbol or
 * decimals: neither is a plain recipient. */
TEST_F(ContactBookSigning, NeverLabelsAnApprovalOrAnUnknownToken) {
  static const uint8_t usdc[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                                   0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                                   0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
  EthereumSignTx approve = contactTx(usdc);
  approve.value.size = 0;
  approve.has_data_length = approve.has_data_initial_chunk = true;
  approve.data_length = approve.data_initial_chunk.size = 68;
  std::memcpy(approve.data_initial_chunk.bytes, "\x09\x5e\xa7\xb3", 4);
  std::memcpy(approve.data_initial_chunk.bytes + 16, alice.data(), 20);
  approve.data_initial_chunk.bytes[67] = 1;

  sendContactProof(PROOF3_0);
  auto screens = contactReview(approve, 1);
  ASSERT_EQ(2u, screens.size());
  EXPECT_EQ(std::string(kAliceChecksum) + "?", screens[1]);
  EXPECT_EQ(std::string::npos, screens[0].find("Alice")) << screens[0];
  /* The body pages; the spender's address moves whole to the next one. */
  EXPECT_NE(std::string::npos, screens[0].find("by")) << screens[0];
  EXPECT_EQ(std::string::npos, screens[0].find("0xd8dA")) << screens[0];

  const uint8_t unknown_token[20] = {0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                                     0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                                     0x77, 0x77, 0x77, 0x77, 0x77, 0x77};
  EthereumSignTx transfer = contactTx(unknown_token);
  transfer.value.size = 0;
  transfer.has_data_length = transfer.has_data_initial_chunk = true;
  transfer.data_length = transfer.data_initial_chunk.size = 68;
  std::memcpy(transfer.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  std::memcpy(transfer.data_initial_chunk.bytes + 16, alice.data(), 20);
  transfer.data_initial_chunk.bytes[67] = 1;

  sendContactProof(PROOF3_0);
  screens = contactReview(transfer, 0);
  ASSERT_FALSE(screens.empty());
  for (const auto& screen : screens)
    EXPECT_EQ(std::string::npos, screen.find("Alice")) << screen;
}

/* Only a send is labelled: a typed-data request does not carry the proof to
 * the send after it. */
TEST_F(ContactBookSigning, ATypedDataRequestDropsTheProof) {
  sendContactProof(PROOF3_0);
  ASSERT_STREQ("Alice", contact_book_label());
  EthereumSignTypedData typed = {};
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(0, 1));
  receiveMessage(MessageType_MessageType_EthereumSignTypedData,
                 EthereumSignTypedData_fields, &typed);
  kkconfirm_drain();
  EXPECT_EQ(nullptr, contact_book_label());
}

/* EIP-155 contacts require the binary Ethereum destination type. */
TEST_F(ContactBookSigning, CertificationRefusesOtherDestinations) {
  auto request = contactHex(REQ3);
  ClearsignAttestorSign sign = {};
  sign.has_payload = true;
  /* First entry: 1-byte network length, "eip155:1", then the type byte. */
  const size_t type_offset = 14 + 1 + 8;
  ASSERT_EQ(CONTACT_BOOK_DEST_EVM_ADDRESS, request[type_offset]);
  request[type_offset] = CONTACT_BOOK_DEST_UTXO_SCRIPT;
  sign.payload.size = request.size();
  std::memcpy(sign.payload.bytes, request.data(), request.size());
  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  receiveMessage(MessageType_MessageType_ClearsignAttestorSign,
                 ClearsignAttestorSign_fields, &sign);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain()) << "refused before any screen";
}

/* One metadata message per transaction, the last one wins, so a contact
 * label never coexists with a contract description. */
TEST_F(ContactBookSigning, ContactAndContractMetadataReplaceEachOther) {
  sendContactProof(PROOF3_0);
  ASSERT_STREQ("Alice", contact_book_label());

  /* Any other metadata message drops it, even one the device refuses. */
  EthereumTxMetadata other = {};
  other.has_signed_payload = true;
  other.signed_payload.size = 64;
  receiveMessage(MessageType_MessageType_EthereumTxMetadata,
                 EthereumTxMetadata_fields, &other);
  EXPECT_EQ(nullptr, contact_book_label());

  /* The other direction, a proof replacing loaded metadata, needs a signer
   * and a verified blob; it is not exercised here. */
  sendContactProof(PROOF3_0);
  EXPECT_STREQ("Alice", contact_book_label());
}

/* 7.16: a certified envelope drops the label, and a later proof drops the
 * certified claim, so the two never describe one transaction together. */
TEST_F(ContactBookSigning, ContactAndCertifiedMetadataReplaceEachOther) {
  sendContactProof(PROOF3_0);
  ASSERT_STREQ("Alice", contact_book_label());

  EthereumTxMetadata envelope = {};
  envelope.has_signed_payload = envelope.has_key_id = true;
  envelope.key_id = METADATA_KEYID_DELEGATE;
  envelope.signed_payload.size = 1 + 139 + 80;
  envelope.signed_payload.bytes[0] = METADATA_VERSION_CERTIFIED;
  receiveMessage(MessageType_MessageType_EthereumTxMetadata,
                 EthereumTxMetadata_fields, &envelope);
  EXPECT_EQ(nullptr, contact_book_label());
  ASSERT_TRUE(signed_metadata_certified_claimed());

  sendContactProof(PROOF3_0);
  EXPECT_STREQ("Alice", contact_book_label());
  EXPECT_FALSE(signed_metadata_certified_claimed());
  EXPECT_FALSE(signed_metadata_available());
}

TEST_F(ContactBookSigning, AnotherWalletsCertificationIsRefused) {
  sendContactProof(PROOF3_0_OTHER_KEY);
  EXPECT_EQ(nullptr, contact_book_label());
  auto screens = contactReview(contactTx(alice.data()), 0);
  ASSERT_EQ(1u, screens.size());
  EXPECT_EQ(std::string("Send 1 ETH to ") + kAliceChecksum, screens[0]);
}

TEST_F(ContactBookSigning, OtherRequestsDropTheProof) {
  sendContactProof(PROOF3_0);
  Ping ping = {};
  receiveMessage(MessageType_MessageType_Ping, Ping_fields, &ping);
  EXPECT_STREQ("Alice", contact_book_label()) << "status polls keep it";
  Cancel cancel = {};
  receiveMessage(MessageType_MessageType_Cancel, Cancel_fields, &cancel);
  EXPECT_EQ(nullptr, contact_book_label());
}

/* Certification needs no AdvancedMode and shows every contact before the
 * root is signed. The last screen is declined, so nothing is signed here. */
TEST_F(ContactBookSigning, CertificationReviewsEveryContact) {
  const auto request = contactHex(REQ3);
  ClearsignAttestorSign sign = {};
  sign.has_payload = true;
  sign.payload.size = request.size();
  std::memcpy(sign.payload.bytes, request.data(), request.size());

  fsm_test_clearLastFailure();
  kkconfirm_drain();
  ASSERT_TRUE(kkconfirm_preload(6, 1));
  kkconfirm_capture_start();
  receiveMessage(MessageType_MessageType_ClearsignAttestorSign,
                 ClearsignAttestorSign_fields, &sign);
  const auto screens = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
  const std::vector<std::string> expected = {
      "Approve 3 contacts?\nRevision 7",
      "Alice\neip155:1",
      kAliceChecksum,
      "Bob Base\neip155:8453",
      "0x2222222222222222222222222222222222222222",
      "Carol\neip155:1",
      "0x3333333333333333333333333333333333333333"};
  EXPECT_EQ(expected, screens);

  /* More than 16 contacts is refused before any screen. */
  const auto too_many = contactHex(REQ17);
  sign.payload.size = too_many.size();
  std::memcpy(sign.payload.bytes, too_many.data(), too_many.size());
  fsm_test_clearLastFailure();
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  receiveMessage(MessageType_MessageType_ClearsignAttestorSign,
                 ClearsignAttestorSign_fields, &sign);
  EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
  EXPECT_EQ(0, kkconfirm_drain());
}

// Vault's three network IDs are not the first 16 bytes of each genesis
// hash. A valid witness for another namespace must leave the ordinary
// output review intact, even where two coins share an address prefix.
TEST_F(ContactBookSigning, NativeContactProofIsScopedToTheHostNetwork) {
  const char* shared = "D597kHXGdkwkryF9oGhz9Bp1ypTpD1u99Z";
  const struct {
    const char *coin, *address, *host, *genesis;
  } cases[] = {
      {"Dogecoin", shared, "00000000001a91e3dace36e2be3bf030",
       "1a91e3dace36e2be3bf030a65679fe82"},
      {"Dash", "Xags3HEXJ4G4Uuf8va2eSxLCw2KCyEhiJ7",
       "000007d91d1254d60e2dd1ae58038307", "00000ffd590b1485b3caadc19b22e637"},
      {"DigiByte", shared, "4da631f2ac1bed857bd968c67c913978",
       "7497ea1b465eb39f1c8f507bc877078f"},
  };
  for (const auto& c : cases) {
    const auto* coin = coinByName(c.coin);
    ASSERT_NE(nullptr, coin);
    const char* other =
        !strcmp(c.host, cases[0].host) ? cases[2].host : cases[0].host;
    for (const auto* id : {c.host, c.genesis, other}) {
      const std::string network = std::string("bip122:") + id;
      SCOPED_TRACE(std::string(c.coin) + " " + network);
      std::vector<uint8_t> req = contactHex("4b4b414252455131010000000101");
      req.push_back(network.size());
      req.insert(req.end(), network.begin(), network.end());
      req.push_back(CONTACT_BOOK_DEST_ADDRESS_TEXT);
      req.push_back(strlen(c.address));
      req.insert(req.end(), c.address, c.address + strlen(c.address));
      req.insert(req.end(), {1, 'A'});

      // Certify the one-entry book on the fixture wallet.
      ClearsignAttestorSign sign = {};
      sign.has_payload = true;
      sign.payload.size = req.size();
      std::memcpy(sign.payload.bytes, req.data(), req.size());
      ClearsignAttestorSignature reply = {};
      kk_test_set_message_hook([&](MessageType type, const void* msg) {
        if (type == MessageType_MessageType_ClearsignAttestorSignature)
          reply = *static_cast<const ClearsignAttestorSignature*>(msg);
      });
      kkconfirm_drain();
      EXPECT_TRUE(kkconfirm_preload(3, 0));
      receiveMessage(MessageType_MessageType_ClearsignAttestorSign,
                     ClearsignAttestorSign_fields, &sign);
      kk_test_set_message_hook({});
      ASSERT_EQ(33u, reply.public_key.size);
      ASSERT_EQ(64u, reply.signature.size);
      auto proof = contactHex("4b4b414250524631010000000101");
      std::vector<uint8_t> leaf = {'K', 'K', 'A', 'B', 'L', 'E', 'A', 'F'};
      leaf.insert(leaf.end(), req.begin() + 14, req.end());
      uint8_t hash[32];
      sha256_Raw(leaf.data(), leaf.size(), hash);
      proof.insert(proof.end(), hash, hash + sizeof(hash));
      proof.insert(proof.end(), reply.public_key.bytes,
                   reply.public_key.bytes + reply.public_key.size);
      proof.insert(proof.end(), reply.signature.bytes,
                   reply.signature.bytes + reply.signature.size);
      proof.insert(proof.end(), req.begin() + 14, req.end());
      proof.insert(proof.end(), {0, 0});
      sendContactProof(proof);
      contact_book_begin();
      ASSERT_STREQ("A", contact_book_label());

      // Decline the ordinary output after any matching label. The proof is
      // consumed even when that output is refused.
      TxOutputType out = {};
      out.has_address = true;
      ASSERT_LT(strlen(c.address), sizeof(out.address));
      std::memcpy(out.address, c.address, strlen(c.address) + 1);
      out.script_type = OutputScriptType_PAYTOADDRESS;
      out.amount = 100000000;
      TxOutputBinType compiled = {};
      const bool named = !strcmp(id, c.host);
      for (bool label : {named, false}) {
        kkconfirm_drain();
        ASSERT_TRUE(kkconfirm_preload(label ? 1 : 0, 1));
        kkconfirm_capture_start();
        EXPECT_EQ(-1, compile_output(coin, nullptr, &out, &compiled, true));
        const auto screens = kkconfirm_capture_finish();
        ASSERT_EQ(label ? 2u : 1u, screens.size());
        if (label) EXPECT_EQ("A\n" + network, screens.front());
        EXPECT_EQ(std::string("Send 1.0 ") + coin->coin_shortcut + " to\n" +
                      c.address,
                  screens.back());
        EXPECT_FALSE(contact_book_covered());
        contact_book_begin();
        EXPECT_EQ(nullptr, contact_book_label());
      }
    }
  }
}

TEST_F(ContactBookSigning, MaximumContactBookReachesEveryReviewOverUsb) {
  // Encode the wire field independently of the generated nanopb struct: the
  // old 1024-byte decoder limit must fail this test before reaching a prompt.
  const auto send_request = [](const std::vector<uint8_t>& request) {
    std::vector<uint8_t> encoded = {0x0a};  // payload, field 1, bytes
    size_t length = request.size();
    while (length >= 128) {
      encoded.push_back((length & 0x7f) | 0x80);
      length >>= 7;
    }
    encoded.push_back(length);
    encoded.insert(encoded.end(), request.begin(), request.end());
    receiveEncodedMessage(MessageType_MessageType_ClearsignAttestorSign,
                          encoded.data(), encoded.size());
  };

  for (const auto& network : {std::string("eip155:1313161554"),
                              std::string("cosmos:") + std::string(56, '1')}) {
    SCOPED_TRACE(network);
    std::vector<uint8_t> request = {'K', 'K', 'A', 'B', 'R', 'E', 'Q',
                                    '1', 1,   0,   0,   0,   1,   16};
    std::vector<std::string> labels;
    for (uint8_t i = 0; i < 16; i++) {
      const std::string label =
          std::string(22, 'L') + char('0' + i / 10) + char('0' + i % 10);
      labels.push_back(label);
      request.push_back(network.size());
      request.insert(request.end(), network.begin(), network.end());
      request.push_back(network.compare(0, 7, "eip155:") == 0
                            ? CONTACT_BOOK_DEST_EVM_ADDRESS
                            : CONTACT_BOOK_DEST_ADDRESS_TEXT);
      request.push_back(20);
      request.insert(request.end(), 20, 'A' + i);
      request.push_back(label.size());
      request.insert(request.end(), label.begin(), label.end());
    }
    ASSERT_EQ(network.size() == 17 ? 1054u : 1790u, request.size());
    fsm_test_clearLastFailure();
    kkconfirm_drain();
    ASSERT_TRUE(kkconfirm_preload(32, 1));  // Decline the final address screen.
    kkconfirm_capture_start();
    send_request(request);
    const auto screens = kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    ASSERT_EQ(33u, screens.size());
    EXPECT_EQ("Approve 16 contacts?\nRevision 1", screens[0]);
    for (size_t i = 0; i < labels.size(); i++)
      EXPECT_EQ(labels[i] + "\n" + network, screens[1 + 2 * i]);

    if (request.size() == 1790) {
      request.push_back(0);  // Trailing data inside the expanded wire envelope.
      fsm_test_clearLastFailure();
      kkconfirm_capture_start();
      send_request(request);
      EXPECT_TRUE(kkconfirm_capture_finish().empty());
      EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    }
  }
  std::vector<uint8_t> book = {'K', 'K', 'A', 'B', 'R', 'E', 'Q',
                               '1', 1,   0,   0,   0,   1,   16};
  std::string expected = "Approve 16 contacts?\nRevision 1";
  const std::string network = "nano:" + std::string(58, '1');
  int approvals = 16;  // Summary and labels, less the last address page.
  for (uint8_t i = 0; i < 16; ++i) {
    const std::string label(24, 'a' + i);
    const std::string address(255, 'A' + i);
    book.push_back(network.size());
    book.insert(book.end(), network.begin(), network.end());
    book.insert(book.end(), {CONTACT_BOOK_DEST_ADDRESS_TEXT, 255});
    book.insert(book.end(), address.begin(), address.end());
    book.push_back(label.size());
    book.insert(book.end(), label.begin(), label.end());
    expected += label + "\n" + network + address;
    char buf[BODY_CHAR_MAX];
    for (auto p = address.c_str(); *p; ++approvals)
      p += confirm_page_take(p, BODY_WIDTH, buf, sizeof(buf));
  }
  ASSERT_EQ(5550u, book.size());
  ASSERT_TRUE(kkconfirm_preload(approvals, 1));
  fsm_test_clearLastFailure();
  kkconfirm_capture_start();
  send_request(book);
  std::string shown;
  for (const auto& page : kkconfirm_capture_finish()) shown += page;
  EXPECT_EQ(expected, shown);
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
}

/* Verified against this session's attestor key: a lock or a passphrase change
 * ends it. */
TEST(Fsm, SessionClearDropsTheContactProof) {
  const auto proof = contactHex(PROOF3_0);
  const auto key = contactHex(ATTESTOR_PUBKEY_ALL);
  ASSERT_TRUE(
      contact_book_process_proof(proof.data(), proof.size(), key.data()));
  session_clear(/*clear_pin=*/true);
  EXPECT_EQ(nullptr, contact_book_label());
}
#endif

TEST(Fsm, RetiredEosIsAbsentFromCoinTableAndWireMap) {
  fsm_init();
  EXPECT_EQ(nullptr, coinByName("EOS"));
  EXPECT_FALSE(isAccountBased("EOS"));
  for (auto type : {MessageType_MessageType_EosGetPublicKey,
                    MessageType_MessageType_EosSignTx,
                    MessageType_MessageType_EosTxActionAck,
                    MessageType_MessageType_EosPublicKey,
                    MessageType_MessageType_EosTxActionRequest,
                    MessageType_MessageType_EosSignedTx}) {
    EXPECT_EQ(nullptr, message_fields(NORMAL_MSG, type, IN_MSG));
    EXPECT_EQ(nullptr, message_fields(NORMAL_MSG, type, OUT_MSG));
  }
}

TEST(Fsm, InputQuorumCheckedOnTxAck) {
  fsm_init();
  TxAck ack = {};
  auto& in = ack.tx.inputs[0];
  HDNode root = {};
  ASSERT_TRUE(hdnode_from_seed(in.prev_hash.bytes, 32, "secp256k1", &root));
  hdnode_fill_public_key(&root);
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  in.script_type = InputScriptType_SPENDMULTISIG;
  ack.has_tx = in.has_multisig = in.multisig.has_m = true;
  ack.tx.inputs_count = in.multisig.pubkeys_count = 1;
  auto& key = in.multisig.pubkeys[0].node;
  key.has_public_key = true;
  memcpy(key.public_key.bytes, root.public_key, key.public_key.size = 33);
  key.chain_code.size = in.prev_hash.size = 32;
  for (auto m : {2, 1}) {
    in.multisig.m = m;
    signing_init(&start, coinByName("Bitcoin"), &root);
    fsm_msgTxAck(&ack);
    EXPECT_EQ(m == 1, signing_is_active());
    if (m == 2)
      EXPECT_STREQ("Invalid multisig quorum", fsm_test_lastFailureMessage());
  }
  signing_abort();
}
// Both input amounts must be authenticated before the output shape is known.
TEST(Fsm, MultiInputFeeUsesAuthenticatedFundingOutputs) {
  kk_test_board_init();
  fsm_init();
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  for (const char* name : {"Bitcoin", "Litecoin", "BitcoinCash", "BitcoinGold",
                           "BitcoinSV", "Zcash"}) {
    const CoinInfo* coin = coinByName(name);
    if (!coin) continue;  // Bitcoin-only build.
    const int scenarios = strcmp(name, "Zcash") == 0 ? 6 : 3;
    for (int scenario = 0; scenario < scenarios; ++scenario) {
      SCOPED_TRACE(std::string(name) + " scenario " + std::to_string(scenario));
      SignTx start = {};
      start.inputs_count = 2;
      start.outputs_count = 1;
      if (strcmp(name, "Zcash") == 0) {
        start.has_overwintered = start.overwintered = true;
        start.version = 4;
      }
      const uint64_t amounts[] = {10000, 10001};
      signing_init(&start, coin, &root);
      for (unsigned index = 0; index < 2; ++index) {
        TransactionType current = {}, meta = {}, ancestor = {}, funding = {};
        current.inputs_count = ancestor.inputs_count =
            funding.bin_outputs_count = 1;
        meta.inputs_cnt = meta.outputs_cnt = meta.version = 1;
        auto& spend = current.inputs[0];
        spend.script_type = !coin->force_bip143 && coin->segwit
                                ? InputScriptType_SPENDWITNESS
                                : InputScriptType_SPENDADDRESS;
        spend.address_n_count = 1;
        spend.address_n[0] = index;
        spend.prev_hash.size = 32;
        spend.has_amount = true;
        spend.amount = amounts[index];
        auto& prev = ancestor.inputs[0];
        prev.prev_hash.size = 32;
        prev.prev_index = 0xffffffffU;
        auto& output = funding.bin_outputs[0];
        output.amount = spend.amount;
        if (spend.script_type == InputScriptType_SPENDADDRESS) {
          HDNode child = root;
          ASSERT_TRUE(hdnode_private_ckd(&child, index));
          hdnode_fill_public_key(&child);
          uint8_t hash[20];
          ecdsa_get_pubkeyhash(child.public_key, HASHER_SHA2_RIPEMD, hash);
          output.script_pubkey.size = compile_script_sig(
              coin->address_type, hash, output.script_pubkey.bytes);
          ASSERT_EQ(25u, output.script_pubkey.size);
        } else {
          size_t len = 0;
          ASSERT_TRUE(fill_input_script_pubkey(
              coin, &root, &spend, output.script_pubkey.bytes, &len,
              sizeof(output.script_pubkey.bytes)));
          output.script_pubkey.size = len;
        }
        TxStruct parent = {};
        const bool sapling_parent = start.overwintered && index == 1;
        meta.version = sapling_parent ? 4 : 1;
        meta.has_expiry = sapling_parent;
        meta.expiry = sapling_parent ? 69121 : 0;
        tx_init(&parent, 1, 1, meta.version, 0, meta.expiry, 0, HASHER_SHA2D,
                sapling_parent, sapling_parent ? 0x892f2085U : 0);
        ASSERT_NE(0u, tx_serialize_input_hash(&parent, &prev));
        ASSERT_NE(0u, tx_serialize_output_hash(&parent, &output));
        tx_hash_final(&parent, spend.prev_hash.bytes, true);
        if (sapling_parent) {
          // Reversed SHA256d of the independently packed v4 wire transaction:
          // 0400008085202f8901 + 32 zero bytes + ffffffff0000000000
          // 0111270000000000001976a914b670bf3271d07183a27cacd438c99a42fcb01e0e88ac
          // 00000000010e01000000000000000000000000
          const uint8_t txid[32] = {
              0xa5, 0xe8, 0xe1, 0x9c, 0x98, 0x9f, 0xe4, 0x5b, 0x72, 0x54, 0xc5,
              0xbd, 0xe8, 0x99, 0x2e, 0xee, 0x05, 0xc6, 0x42, 0xa4, 0x3a, 0x82,
              0x25, 0xae, 0xdc, 0xeb, 0x7d, 0x34, 0x36, 0x69, 0x3c, 0x21};
          ASSERT_EQ(0, memcmp(txid, spend.prev_hash.bytes, sizeof(txid)));
        }
        if (index == 1 && scenario == 1) ++spend.amount;
        if (index == 1 && scenario == 2) ++meta.lock_time;
        if (sapling_parent && scenario == 3) {
          // The pinned legacy client's TXMETA omits expiry.
          meta.has_expiry = false;
          meta.expiry = 0;
        }
        // TXEXTRADATA carries the same independently hashed v4 tail after
        // locktime, including expiry even when TXMETA also specifies it.
        const bool streamed = sapling_parent && scenario >= 4;
        const uint8_t tail[15] = {0x01, 0x0e, 0x01};
        if (streamed) {
          meta.has_extra_data_len = true;
          meta.extra_data_len = sizeof(tail);
        }
        signing_txack(&current);
        signing_txack(&meta);
        signing_txack(&ancestor);
        signing_txack(&funding);
        if (streamed) {
          ASSERT_TRUE(signing_is_active());
          TransactionType extra = {};
          extra.has_extra_data = true;
          extra.extra_data.size = sizeof(tail);
          memcpy(extra.extra_data.bytes, tail, sizeof(tail));
          if (scenario == 5) extra.extra_data.bytes[0] ^= 1;
          signing_txack(&extra);
        }
        const bool accepted = index == 0 || scenario == 0 || scenario == 4;
        ASSERT_EQ(accepted, signing_is_active());
        if (!accepted) {
          EXPECT_STREQ(scenario == 1 ? "Input amount does not match prevout"
                                     : "Encountered invalid prevhash 2",
                       fsm_test_lastFailureMessage());
        }
      }
      if (scenario == 0 && strcmp(name, "Bitcoin") == 0) {
        TransactionType payment = {};
        payment.outputs_count = 1;
        auto& out = payment.outputs[0];
        out.amount = 9000;
        out.script_type = OutputScriptType_PAYTOADDRESS;
        out.has_address = true;
        strcpy(out.address, "1BoatSLRHtKNngkdXEeobR76b53LETtpyT");
        char expected[48];
        snprintf(expected, sizeof(expected), "transaction fee of 0.%08u BTC.",
                 unsigned(amounts[0] + amounts[1] - out.amount));
        unsigned polls = 0;
        kk_test_set_poll_hook([&] {
          if (polls++ % 2 == 0) {
            ButtonAck ack = {};
            receiveMessage(MessageType_MessageType_ButtonAck, ButtonAck_fields,
                           &ack);
          } else {
            DebugLinkDecision yes = {};
            yes.yes_no = true;
            receiveMessage(MessageType_MessageType_DebugLinkDecision,
                           DebugLinkDecision_fields, &yes);
          }
        });
        kkconfirm_capture_start();
        signing_txack(&payment);
        kk_test_set_poll_hook({});
        std::string shown;
        for (const auto& page : kkconfirm_capture_finish()) shown += page;
        EXPECT_TRUE(signing_is_active()) << fsm_test_lastFailureMessage();
        EXPECT_NE(std::string::npos, shown.find(expected)) << shown;
      }
      signing_abort();
    }
  }
}

TEST(Fsm, LegacyOutpointsChangeDuplicateDigest) {
  fsm_init();
  HDNode root = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  SignTx start = {};
  start.inputs_count = start.outputs_count = 1;
  TransactionType tx = {};
  tx.inputs_count = 1;
  tx.inputs[0].prev_hash.size = 32;
  tx.inputs[0].script_type = InputScriptType_SPENDADDRESS;
  char prev[DIGEST_STR_LEN], digest[2][DIGEST_STR_LEN];
  for (unsigned i = 0; i < 2; ++i) {
    tx.inputs[0].prev_index = i;
    signing_init(&start, coinByName("Bitcoin"), &root);
    signing_txack(&tx);
    ASSERT_TRUE(signing_is_active());
    txin_dgst_final();
    txin_dgst_getstrs(prev, digest[i], sizeof(prev));
    signing_abort();
  }
  EXPECT_STRNE(digest[0], digest[1]);
}

TEST(Fsm, LowLevelPinRevocationTerminatesSigning) {
  fsm_init();
  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  SessionState session = {};
  Storage storage = {};
  storage.pub.has_pin = true;
  session_clear_impl(&session, &storage, true);
  EXPECT_FALSE(signing_is_active());
  signing_abort();
}

TEST(Fsm, LowLevelSoftClearPreservesSigning) {
  fsm_init();
  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  SessionState session = {};
  Storage storage = {};
  storage.pub.has_pin = true;
  session_clear_impl(&session, &storage, false);
  EXPECT_TRUE(signing_is_active());
  signing_abort();
}

/* A rejected frame must not be able to resume a signing session -- but it must
 * not be able to destroy a setup ceremony either. Every unmapped message id
 * reaches the same handler, and on bitcoin-only firmware that is every
 * multi-chain message a host probes with, so a routine EthereumGetAddress
 * would otherwise memzero a recovery the user is 20 words into. */
TEST(Fsm, TransportFailureEndsSigningButKeepsRecoveryCeremony) {
  kk_test_board_init();
  fsm_init();
  setup_abort();

  ASSERT_TRUE(setup_stage(false, "english", "recovery", 0, 0, false));
  setup_arm(SETUP_RECOVERY);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RECOVERY));

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  // Exactly what lib/board/messages.c does for a message id that is not in
  // the map, via the handler fsm_init() installed.
  call_msg_failure_handler(FailureType_Failure_UnexpectedMessage,
                           "Unknown message");

  EXPECT_FALSE(signing_is_active())
      << "a rejected frame left a signing session a later ack could resume";
  EXPECT_TRUE(setup_isArmedAs(SETUP_RECOVERY))
      << "an unmapped host probe tore down the ceremony the user was in";

  setup_abort();
  layoutHomeForced();
}

TEST(Fsm, TransportFailureDisarmsResetBeforeAStaleEntropyAck) {
  kk_test_board_init();
  fsm_init();
  setup_abort();

  ASSERT_TRUE(setup_stage(false, "english", "reset", 0, 0, false));
  setup_arm(SETUP_RESET);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));

  call_msg_failure_handler(FailureType_Failure_UnexpectedMessage,
                           "Malformed frame");

  EXPECT_FALSE(setup_isArmed())
      << "a rejected frame left reset armed for a stale EntropyAck";
  layoutHomeForced();
}

TEST(Fsm, UnrelatedGetFeaturesDoesNotDeferAnActiveSigningAutoLock) {
  kk_test_board_init();
  fsm_init();
  layoutHomeForced();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);

  SignTx start = {};
  start.inputs_count = 1;
  start.outputs_count = 1;
  HDNode root = {};
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  signing_init(&start, coin, &root);
  ASSERT_TRUE(signing_is_active());

  leave_home();
  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  uint8_t get_features[64] = {'?', '#', '#'};
  get_features[3] =
      static_cast<uint8_t>(MessageType_MessageType_GetFeatures >> 8);
  get_features[4] = static_cast<uint8_t>(MessageType_MessageType_GetFeatures);
  handle_usb_rx(get_features, sizeof(get_features));
  ASSERT_TRUE(signing_is_active());
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_FALSE(signing_is_active());
  EXPECT_EQ(SCREENSAVER, home_get_state());

  layoutHomeForced();
}

TEST(Fsm, WorkflowResponseAtHomeDoesNotDeferTheAutoLock) {
  kk_test_board_init();
  fsm_init();
  layoutHomeForced();
  storage_setAutoLockDelayMs(STORAGE_MIN_SCREENSAVER_TIMEOUT);

  increment_idle_time(STORAGE_MIN_SCREENSAVER_TIMEOUT - 1);
  TxRequest next = {};
  ASSERT_TRUE(msg_write(MessageType_MessageType_TxRequest, &next));
  increment_idle_time(1);
  toggle_screensaver();
  EXPECT_EQ(SCREENSAVER, home_get_state());

  layoutHomeForced();
}

extern "C" {
void reset_probe_begin(int abort_phase);
void reset_probe_end(void);
unsigned reset_probe_seen(void);
unsigned reset_probe_errors(void);
const char* reset_probe_entropy_words(void);
const char* reset_probe_backup_words(void);
}
namespace {
struct ResetProbeScope {
  explicit ResetProbeScope(int abort_phase) { reset_probe_begin(abort_phase); }
  ~ResetProbeScope() { reset_probe_end(); }
};
}  // namespace

TEST(DiceCeremonyPrivacy,
     Mixed128DerivationAndDevicePagesUseIndependentFixture) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  // Python hashlib oracle: draw=00..1f, rolls=(123456)*N truncated to 50.
  const uint8_t expected_seed[32] = {
      0xd7, 0x17, 0xae, 0xc4, 0x8f, 0x55, 0x58, 0x59, 0x5a, 0x60, 0x62,
      0xd1, 0xec, 0x03, 0xf9, 0x72, 0x24, 0x63, 0x62, 0x24, 0x56, 0xc6,
      0x31, 0x12, 0x37, 0xdd, 0x95, 0x82, 0x53, 0xf6, 0x24, 0x87};
  const std::string expected_mnemonic = mnemonic_from_data(expected_seed, 16);
  uint8_t draw[32];
  for (unsigned i = 0; i < 32; ++i) draw[i] = i;
  const std::string expected_entropy_words = mnemonic_from_data(draw, 32);
  reset_init(128, false, false, "english", "privacy", false, 0, 0, true, false);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  EXPECT_TRUE(reset_debug_is_private());
  EXPECT_EQ(expected_entropy_words, reset_probe_entropy_words());
  const uint8_t host_entropy[32] = {0xa5};
  reset_entropy(host_entropy, sizeof(host_entropy));
  ASSERT_TRUE(storage_hasMnemonic());
  EXPECT_EQ(expected_mnemonic, storage_getMnemonic());
  EXPECT_EQ(expected_mnemonic, reset_probe_backup_words());
  EXPECT_EQ(126u, reset_probe_seen());
  EXPECT_EQ(0u, reset_probe_errors());
  EXPECT_FALSE(reset_debug_is_private());
  EXPECT_FALSE(setup_isArmed());
}

TEST(DiceCeremonyPrivacy,
     Mixed256DerivationAndDevicePagesUseIndependentFixture) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  // Python hashlib oracle: draw=00..1f, rolls=(123456)*N truncated to 99.
  const uint8_t expected_seed[32] = {
      0x2d, 0xf1, 0x8b, 0xfa, 0x9b, 0x97, 0xb3, 0x84, 0xb8, 0xd3, 0x05,
      0xcf, 0x7b, 0xe0, 0xa9, 0x98, 0x23, 0x04, 0x51, 0xce, 0x42, 0x5b,
      0xf4, 0x8d, 0xd9, 0x25, 0xf8, 0xb8, 0x70, 0x81, 0x1f, 0x58};
  const std::string expected_mnemonic = mnemonic_from_data(expected_seed, 32);
  uint8_t draw[32];
  for (unsigned i = 0; i < 32; ++i) draw[i] = i;
  const std::string expected_entropy_words = mnemonic_from_data(draw, 32);
  reset_init(256, false, false, "english", "privacy", false, 0, 0, true, false);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  EXPECT_TRUE(reset_debug_is_private());
  EXPECT_EQ(expected_entropy_words, reset_probe_entropy_words());
  const uint8_t host_entropy[32] = {0xa5};
  reset_entropy(host_entropy, sizeof(host_entropy));
  ASSERT_TRUE(storage_hasMnemonic());
  EXPECT_EQ(expected_mnemonic, storage_getMnemonic());
  EXPECT_EQ(expected_mnemonic, reset_probe_backup_words());
  EXPECT_EQ(126u, reset_probe_seen());
  EXPECT_EQ(0u, reset_probe_errors());
  EXPECT_FALSE(reset_debug_is_private());
  EXPECT_FALSE(setup_isArmed());
}

TEST(DiceCeremonyPrivacy,
     Only128DerivationAndDevicePagesUseIndependentFixture) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  // Python hashlib oracle: draw=00..1f, rolls=(123456)*N truncated to 50.
  const uint8_t expected_seed[32] = {
      0xee, 0x72, 0xae, 0x91, 0x5a, 0x4e, 0x6e, 0xa7, 0xcc, 0xbe, 0xb8,
      0xe5, 0xe5, 0xee, 0xce, 0xf2, 0x9a, 0x1d, 0x0d, 0x90, 0xf0, 0x53,
      0x18, 0x37, 0x26, 0xa4, 0x24, 0xb6, 0xd3, 0xb0, 0x73, 0x25};
  const std::string expected_mnemonic = mnemonic_from_data(expected_seed, 16);
  uint8_t draw[32];
  for (unsigned i = 0; i < 32; ++i) draw[i] = i;
  const std::string expected_entropy_words = mnemonic_from_data(draw, 32);
  reset_init(128, false, false, "english", "privacy", false, 0, 0, true, true);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  EXPECT_TRUE(reset_debug_is_private());
  EXPECT_EQ(std::string(), reset_probe_entropy_words());
  const uint8_t host_entropy[32] = {0xa5};
  reset_entropy(host_entropy, sizeof(host_entropy));
  ASSERT_TRUE(storage_hasMnemonic());
  EXPECT_EQ(expected_mnemonic, storage_getMnemonic());
  EXPECT_EQ(expected_mnemonic, reset_probe_backup_words());
  EXPECT_EQ(122u, reset_probe_seen());
  EXPECT_EQ(0u, reset_probe_errors());
  EXPECT_FALSE(reset_debug_is_private());
  EXPECT_FALSE(setup_isArmed());
}

TEST(DiceCeremonyPrivacy,
     Only256DerivationAndDevicePagesUseIndependentFixture) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  // Python hashlib oracle: draw=00..1f, rolls=(123456)*N truncated to 99.
  const uint8_t expected_seed[32] = {
      0x55, 0x88, 0xd3, 0x63, 0x0b, 0xd1, 0x9f, 0x63, 0x75, 0xb7, 0xbd,
      0x92, 0x24, 0x57, 0xaf, 0x34, 0xea, 0x9c, 0x74, 0xf0, 0x08, 0x07,
      0x56, 0x6a, 0x1c, 0xf8, 0x08, 0xe4, 0x45, 0xdc, 0x8c, 0x20};
  const std::string expected_mnemonic = mnemonic_from_data(expected_seed, 32);
  uint8_t draw[32];
  for (unsigned i = 0; i < 32; ++i) draw[i] = i;
  const std::string expected_entropy_words = mnemonic_from_data(draw, 32);
  reset_init(256, false, false, "english", "privacy", false, 0, 0, true, true);
  ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
  EXPECT_TRUE(reset_debug_is_private());
  EXPECT_EQ(std::string(), reset_probe_entropy_words());
  const uint8_t host_entropy[32] = {0xa5};
  reset_entropy(host_entropy, sizeof(host_entropy));
  ASSERT_TRUE(storage_hasMnemonic());
  EXPECT_EQ(expected_mnemonic, storage_getMnemonic());
  EXPECT_EQ(expected_mnemonic, reset_probe_backup_words());
  EXPECT_EQ(122u, reset_probe_seen());
  EXPECT_EQ(0u, reset_probe_errors());
  EXPECT_FALSE(reset_debug_is_private());
  EXPECT_FALSE(setup_isArmed());
}

TEST(DiceCeremonyPrivacy, AbortAtEveryPhaseWipesAndAllowsOrdinaryRestart) {
  kk_test_board_init();
  fsm_init();
  for (int phase = 1; phase <= 6; ++phase) {
    SCOPED_TRACE(phase);
    ScopedFlash flash;
    ResetProbeScope probe(phase);
    reset_init(128, false, false, "english", "abort", false, 0, 0, true, false);
    if (setup_isArmed()) {
      const uint8_t external[32] = {1};
      reset_entropy(external, sizeof(external));
    }
    EXPECT_NE(0u, reset_probe_seen() & (1u << phase));
    EXPECT_EQ(0u, reset_probe_errors());
    EXPECT_FALSE(setup_isArmed());
    EXPECT_FALSE(reset_debug_is_private());
    EXPECT_FALSE(storage_hasMnemonic());
    EXPECT_STREQ("", reset_get_word());
    uint8_t bytes[32] = {};
    EXPECT_EQ(32u, reset_get_int_entropy(bytes));
    for (uint8_t byte : bytes) EXPECT_EQ(0, byte);
    EXPECT_EQ(0u, reset_get_dice_digest(bytes));
    reset_init(128, false, false, "english", "ordinary", false, 0, 0, false,
               false);
    ASSERT_TRUE(setup_isArmedAs(SETUP_RESET));
    EXPECT_FALSE(reset_debug_is_private());
    ASSERT_EQ(32u, reset_get_int_entropy(bytes));
    for (unsigned i = 0; i < 32; ++i) EXPECT_EQ(i, bytes[i]);
  }
}

// Gated tests key on Features.capabilities: one that stops being reported
// turns its tests into accepted skips. Dropping a capability therefore has to
// be a visible edit here. A block that adds a capability appends it.
TEST(Fsm, FeaturesReportExactlyTheStagedCapabilities) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  fsm_msgGetFeatures(nullptr);
  size_t size = 0;
  Features features;
  ASSERT_GE((fsm_test_responseArena(&size), size), sizeof(features));
  std::memcpy(&features, fsm_test_responseArena(&size), sizeof(features));
  const std::vector<Features_Capability> expected = {
      Features_Capability_CAPABILITY_ENTROPY_AUDIT_BUDGET,
      Features_Capability_CAPABILITY_PROMPT_WORKFLOW_UNWIND,
      Features_Capability_CAPABILITY_PROTECTED_PING_PRESENCE,
      Features_Capability_CAPABILITY_SAFE_RESET_CEREMONY,
      Features_Capability_CAPABILITY_SESSION_TRUST_LIFETIME,
#if !BITCOIN_ONLY
      Features_Capability_CAPABILITY_LEGACY_EVM_ROUTER_SIGNING,
      Features_Capability_CAPABILITY_THOR_DEPOSIT_REVIEW,
      Features_Capability_CAPABILITY_EVM_MAX_AMOUNT_REVIEW,
      Features_Capability_CAPABILITY_EVM_UNKNOWN_TOKEN_REVIEW,
      Features_Capability_CAPABILITY_EVM_TX_METADATA,
      Features_Capability_CAPABILITY_ERC20_UNLIMITED_APPROVE_REVIEW,
      Features_Capability_CAPABILITY_ERC20_UNLIMITED_PERMIT_REVIEW,
      Features_Capability_CAPABILITY_EIP712_CHUNKED_VALUES,
      Features_Capability_CAPABILITY_ERC7730_RUNTIME_REVIEW,
      Features_Capability_CAPABILITY_OSMOSIS_WIRE_GUARDS,
      Features_Capability_CAPABILITY_RIPPLE_MEMO_POLICY,
      Features_Capability_CAPABILITY_HIVE_RELEASE_REVIEW,
      Features_Capability_CAPABILITY_SOLANA_RUNTIME_REVIEW,
      Features_Capability_CAPABILITY_MAYA_SINGLE_MESSAGE,
      Features_Capability_CAPABILITY_TENDERMINT_PROGRESS,
      Features_Capability_CAPABILITY_TRON_TRC20_REVIEW,
      Features_Capability_CAPABILITY_SOLANA_LUT_ATTESTATION,
      Features_Capability_CAPABILITY_EVM_CERTIFIED_INTENT,
      Features_Capability_CAPABILITY_PERMIT2_REVIEW,
      Features_Capability_CAPABILITY_SOLANA_CERTIFIED_REVIEW,
      Features_Capability_CAPABILITY_CERTIFIED_CONTACTS,
      Features_Capability_CAPABILITY_CERTIFIED_CONTACTS_ALL_CHAINS,
      Features_Capability_CAPABILITY_ERC7730_TYPED_ITERATION,
      Features_Capability_CAPABILITY_ERC7730_TYPED_SETTLEMENT,
      Features_Capability_CAPABILITY_SAFE_TYPED_CALLS,
      Features_Capability_CAPABILITY_UNVERIFIED_TX_CONFIRM,
      Features_Capability_CAPABILITY_EVM_SIGNED_TOKEN_IDENTITY,
      Features_Capability_CAPABILITY_SOLANA_TWO_STEP_SIGNING,
      Features_Capability_CAPABILITY_NEAR_SWAP_ORDER,
      Features_Capability_CAPABILITY_NEAR_SWAP_MATCHED,
      Features_Capability_CAPABILITY_DIGIDOLLAR_ADDRESS,
      Features_Capability_CAPABILITY_DIGIDOLLAR_TRANSFER,
#endif
#if MONERO_SIGNING
      Features_Capability_CAPABILITY_MONERO_SIGNING,
#endif
  };
  EXPECT_EQ(expected, std::vector<Features_Capability>(
                          features.capabilities,
                          features.capabilities + features.capabilities_count));
}

TEST(Fsm, PinChangeCancellationAndMismatchSendExactlyOneFailure) {
  kk_test_board_init();
  fsm_init();
  for (int stage = 0; stage < 3; stage++) {
    SCOPED_TRACE(stage);  // first matrix, second matrix, mismatched entries
    ScopedFlash flash;
    storage_setMnemonic("all all all all all all all all all all all all");
    ASSERT_FALSE(storage_hasPin());
    ASSERT_TRUE(kkconfirm_preload_no_sentinel(1, 0));
    if (stage > 0) {
      const uint8_t first[] = {0x0a, 0x01, '1'};
      ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_PinMatrixAck,
                                     first, sizeof(first)));
    }
    if (stage == 2) {
      // Different lengths guarantee a mismatch regardless of matrix shuffle.
      const uint8_t second[] = {0x0a, 0x02, '2', '2'};
      ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_PinMatrixAck,
                                     second, sizeof(second)));
    } else {
      ASSERT_TRUE(
          kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));
    }
    ChangePin change = {};
    receiveMessage(MessageType_MessageType_ChangePin, ChangePin_fields,
                   &change);
    const auto replies = kkconfirm_readResponseIds();
    EXPECT_EQ(1, std::count(replies.begin(), replies.end(),
                            MessageType_MessageType_Failure));
    EXPECT_EQ(stage == 2 ? FailureType_Failure_ActionCancelled
                         : FailureType_Failure_PinCancelled,
              fsm_test_lastFailureCode());
    EXPECT_TRUE(storage_isInitialized());
    EXPECT_FALSE(storage_hasPin());
    GetFeatures request = {};
    receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                   &request);
    EXPECT_EQ(std::vector<uint16_t>{MessageType_MessageType_Features},
              kkconfirm_readResponseIds());
  }
}

TEST(Fsm, RecoveryPinCancellationSendsExactlyOneFailure) {
  kk_test_board_init();
  fsm_init();
  // Establish the client's UDP return address before the first PIN request.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  for (int cancel_at : {1, 2}) {
    SCOPED_TRACE(cancel_at);
    ScopedFlash flash;
    ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
    if (cancel_at == 2) {
      const uint8_t first[] = {0x0a, 0x01, '1'};
      ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_PinMatrixAck,
                                     first, sizeof(first)));
    }
    ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));

    RecoveryDevice recovery = {};
    recovery.has_word_count = true;
    recovery.word_count = 12;
    recovery.has_pin_protection = recovery.pin_protection = true;
    receiveMessage(MessageType_MessageType_RecoveryDevice,
                   RecoveryDevice_fields, &recovery);
    std::vector<uint16_t> expected(cancel_at,
                                   MessageType_MessageType_PinMatrixRequest);
    expected.push_back(MessageType_MessageType_Failure);
    EXPECT_EQ(expected, kkconfirm_readResponseIds());
    EXPECT_EQ(FailureType_Failure_PinCancelled, fsm_test_lastFailureCode());
    EXPECT_FALSE(storage_hasPin());
    EXPECT_FALSE(storage_isInitialized());
    EXPECT_FALSE(setup_isArmed());
    setup_arm(SETUP_RECOVERY);
    EXPECT_FALSE(setup_isArmed()) << "cancel left a staged recovery";

    GetFeatures request = {};
    receiveMessage(MessageType_MessageType_GetFeatures, GetFeatures_fields,
                   &request);
    EXPECT_EQ(std::vector<uint16_t>{MessageType_MessageType_Features},
              kkconfirm_readResponseIds());
  }
}

// DebugLinkGetState is also serviced inside the PIN, passphrase and confirm
// waits. The suspended outer handler may already hold its pending response in
// the shared RESP_INIT arena, so the debug reply must not be built there.
TEST(Fsm, DebugLinkGetStateLeavesPendingResponseIntact) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  size_t size = 0;
  uint8_t* arena = fsm_test_responseArena(&size);
  ASSERT_NE(nullptr, arena);
  ASSERT_GT(size, 0u);
  std::memset(arena, 0x5a, size);
  DebugLinkGetState get = {};
  fsm_msgDebugLinkGetState(&get);
  for (size_t i = 0; i < size; ++i) ASSERT_EQ(0x5a, arena[i]) << "offset " << i;
}

// FlashDump arrives on the debug endpoint, so its private-display refusal must
// be answered there, without memory; a normal-channel Failure leaves the debug
// caller waiting.
TEST(Fsm, PrivateDisplayFlashDumpRefusalAnswersOnDebugChannel) {
  ASSERT_TRUE(kkconfirm_openDebugPeer());
  DebugLinkFlashDump dump = {};
  dump.has_address = dump.has_length = true;
  dump.address = 0x20000000;
  dump.length = 32;
  bip85_set_private_display(true);
  fsm_test_clearLastFailure();
  fsm_msgDebugLinkFlashDump(&dump);
  bip85_set_private_display(false);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());

  // One frame: an empty DebugLinkFlashDumpResponse, i.e. no memory bytes.
  uint8_t frame[64] = {};
  ASSERT_TRUE(kkconfirm_readDebugFrame(frame));
  EXPECT_EQ('#', frame[1]);
  EXPECT_EQ('#', frame[2]);
  EXPECT_EQ(MessageType_MessageType_DebugLinkFlashDumpResponse,
            (frame[3] << 8) | frame[4]);
  EXPECT_EQ(0, frame[5] | frame[6] | frame[7] | frame[8]);
}

TEST(DiceCeremonyPrivacy, AbortClearsCanvasBeforeDiagnosticsResume) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  reset_init(128, false, false, "english", "canvas", false, 0, 0, true, false);
  ASSERT_TRUE(reset_debug_is_private());
  Canvas* canvas = display_canvas();
  ASSERT_NE(nullptr, canvas->buffer);
  const size_t size = canvas->width * canvas->height;
  std::memset(canvas->buffer, 0xa5, size);
  DebugLinkFlashDump dump = {};
  dump.has_address = dump.has_length = true;
  dump.address = 0x20000000;
  dump.length = 32;
  fsm_test_clearLastFailure();
  fsm_msgDebugLinkFlashDump(&dump);
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode());
  setup_abort();
  EXPECT_FALSE(reset_debug_is_private());
  for (size_t i = 0; i < size; ++i) ASSERT_EQ(0, canvas->buffer[i]);
}

TEST(DiceCeremonyPrivacy, AbortClearsConfirmTextBeforeDiagnosticsResume) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  ResetProbeScope probe(0);
  reset_init(128, false, false, "english", "text", false, 0, 0, true, false);
  ASSERT_TRUE(reset_debug_is_private());
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ASSERT_TRUE(confirm(ButtonRequestType_ButtonRequest_DiceRoll, "Dice Rolls",
                      "%s", "private page"));
  EXPECT_EQ(0, kkconfirm_drain());
  ASSERT_STREQ("private page", confirm_debug_body());
  setup_abort();
  EXPECT_FALSE(reset_debug_is_private());
  EXPECT_STREQ("", confirm_debug_title());
  EXPECT_STREQ("", confirm_debug_body());
}

TEST(Fsm, DebugLinkConfirmationTextTracksEveryPage) {
  struct Cleanup {
    ~Cleanup() {
      kk_test_set_poll_hook({});
      kkconfirm_capture_finish();
      kkconfirm_drain();
      confirm_debug_clear();
    }
  } cleanup;
  const std::string body =
      "first alpha beta gamma delta epsilon zeta eta theta iota kappa lambda "
      "middle mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega "
      "last alpha beta gamma delta epsilon zeta eta theta iota kappa lambda";
  for (bool constant_power : {false, true}) {
    SCOPED_TRACE(constant_power);
    ASSERT_TRUE(kkconfirm_preload(20, 0));
    confirm_debug_clear();
    std::vector<std::string> reported_bodies, reported_titles;
    kk_test_set_poll_hook([&] {
      const std::string shown = confirm_debug_body();
      if (reported_bodies.empty() || reported_bodies.back() != shown) {
        reported_bodies.push_back(shown);
        reported_titles.emplace_back(confirm_debug_title());
      }
    });
    kkconfirm_capture_start();
    const bool ok = constant_power
                        ? confirm_constant_power_paged(
                              ButtonRequestType_ButtonRequest_Other, "Page",
                              "1. abandon\n2. ability\n3. able\n4. about\n"
                              "5. above\n6. absent\n7. absorb\n8. abstract")
                        : confirm(ButtonRequestType_ButtonRequest_Other, "Page",
                                  "%s", body.c_str());
    kk_test_set_poll_hook({});
    const auto displayed = kkconfirm_capture_finish();
    ASSERT_TRUE(ok);
    ASSERT_GT(displayed.size(), 1u);
    EXPECT_EQ(displayed, reported_bodies);
    EXPECT_EQ(kkconfirm_capture_titles(), reported_titles);
    if (!constant_power)
      EXPECT_NE(std::string::npos, reported_titles[0].find("1/"));
    kkconfirm_drain();
  }
}

TEST(Fsm, Bip85CompletionAndCancelClearConfirmText) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  struct WipeOnExit {
    ~WipeOnExit() { storage_wipe(); }
  } cleanup;
  LoadDevice load = allLoad();
  storage_loadDevice(&load);
  GetBip85Mnemonic request = {};
  request.word_count = 12;
  for (bool cancel : {false, true}) {
    SCOPED_TRACE(cancel);
    // Approve the derivation prompt, then every page or only the first.
    ASSERT_TRUE(kkconfirm_preload(cancel ? 2 : 20, cancel ? 1 : 0));
    fsm_test_clearLastFailure();
    fsm_msgGetBip85Mnemonic(&request);
    EXPECT_EQ(cancel ? FailureType_Failure_ActionCancelled : 0,
              static_cast<int>(fsm_test_lastFailureCode()));
    kkconfirm_drain();
    EXPECT_FALSE(bip85_debug_is_private());
    EXPECT_STREQ("", confirm_debug_title());
    EXPECT_STREQ("", confirm_debug_body());
  }
}

TEST(Fsm, LockedStorageRefusesResetAndSetupCommitWithoutChangingFlash) {
  kk_test_board_init();
  fsm_init();
  const uint32_t versions[] = {
#if BITCOIN_ONLY
      STORAGE_VERSION_BTC_ONLY_BASE + STORAGE_VERSION + 1,
#else
      STORAGE_VERSION + 1,
      STORAGE_VERSION_BTC_ONLY_BASE + STORAGE_VERSION,
#endif
  };
  for (uint32_t version : versions) {
    SCOPED_TRACE(version);
    ScopedFlash flash;
    struct WipeOnExit {
      ~WipeOnExit() { storage_wipe(); }
    } cleanup;
    auto* active =
        reinterpret_cast<uint8_t*>(flash_write_helper(storage_getLocation()));
    std::memcpy(active + 44, &version, sizeof(version));
    // The committed record's CRC trailer covers the version word, so the
    // patch invalidates it. The record is then no longer a framed one and is
    // found by its magic alone, with its version read as-is: the same shape a
    // future-format wallet has when it arrives without this firmware's CRC.
    storage_init();
    ASSERT_TRUE(storage_isFirmwareTooOld() || storage_isBitcoinOnlyLocked());
    const auto before = flash.bytes;
    ResetDevice reset = {};
    reset.has_strength = true;
    reset.strength = 128;
    fsm_test_clearLastFailure();
    receiveMessage(MessageType_MessageType_ResetDevice, ResetDevice_fields,
                   &reset);
    // Same split as
    // IncompatibleStorage.CreationRefusesBeforeStagingOrConfirmation:
    // bitcoin-only locks keep Failure_Other (CHECK_NOT_BTC_ONLY_LOCKED); a
    // normal-band wallet newer than this build is UnexpectedMessage
    // (CHECK_STORAGE_WRITABLE).
    EXPECT_EQ(storage_isBitcoinOnlyLocked()
                  ? FailureType_Failure_Other
                  : FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    EXPECT_FALSE(setup_isArmed());
    ASSERT_TRUE(setup_stage(false, "english", "blocked", 0, 0, false));
    setup_arm(SETUP_RESET);
    fsm_test_clearLastFailure();
    EXPECT_FALSE(setup_commit(
        SETUP_RESET, "all all all all all all all all all all all all", false));
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    EXPECT_FALSE(setup_isArmed());
    EXPECT_FALSE(storage_hasMnemonic());
    EXPECT_EQ(before, flash.bytes);
  }
}

// 7.14.3: every settings handler refuses a locked wallet before asking for a
// button press. firmware-unit maps no flash (see ScopedFlash), so the locked
// image is a scratch one instead of setup()'s global mapping.
TEST(Fsm, BitcoinOnlyLockRefusesSettingsHandlersBeforeAnyConfirm) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;

  flash_erase_word(FLASH_STORAGE1);
  flash_erase_word(FLASH_STORAGE2);
  flash_erase_word(FLASH_STORAGE3);
#if BITCOIN_ONLY
  // In-band but NEWER than this build understands -- the only way a
  // bitcoin-only image reaches the same lock.
  const uint32_t version = STORAGE_VERSION_BTC_ONLY + 1;
#else
  const uint32_t version = STORAGE_VERSION_BTC_ONLY;
#endif
  ASSERT_TRUE(flash_write(FLASH_STORAGE1, 0, STORAGE_MAGIC_LEN,
                          (const uint8_t*)STORAGE_MAGIC_STR));
  // Offset 44: the version word, immediately after the 44-byte Metadata.
  ASSERT_TRUE(flash_write(FLASH_STORAGE1, 44, sizeof(version),
                          (const uint8_t*)&version));
  storage_init();
  ASSERT_TRUE(storage_isBitcoinOnlyLocked());
  ASSERT_FALSE(storage_isInitialized());

  ApplyPolicies policies = {};
  policies.policy_count = 1;
  policies.policy[0].has_policy_name = true;
  std::strcpy(policies.policy[0].policy_name, "AdvancedMode");
  policies.policy[0].has_enabled = true;
  policies.policy[0].enabled = true;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  fsm_msgApplyPolicies(&policies);
  EXPECT_EQ(0, kkconfirm_drain())
      << "ApplyPolicies asked for a button press it could never persist";
  EXPECT_FALSE(storage_isPolicyEnabled("AdvancedMode"))
      << "the policy changed in RAM only, so this boot disagrees with flash";

  ApplySettings settings = {};
  settings.has_label = true;
  std::strcpy(settings.label, "locked");
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  fsm_msgApplySettings(&settings);
  EXPECT_EQ(0, kkconfirm_drain())
      << "ApplySettings asked for a button press it could never persist";

  ChangePin pin = {};
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  fsm_msgChangePin(&pin);
  EXPECT_EQ(0, kkconfirm_drain())
      << "ChangePin ran the Create PIN ceremony on a device it cannot write";

  // Authenticator account changes persist too; storage_commit() would drop
  // them silently, so the command must be refused rather than succeed.
  Ping auth = {};
  auth.has_message = true;
  std::strcpy(auth.message, "\x15initializeAuth:JBSWY3DPEHPK3PXP");
  fsm_test_clearLastFailure();
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  fsm_msgPing(&auth);
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, fsm_test_lastFailureCode())
      << "an authenticator write on a locked wallet must be refused";

  storage_wipe();
  EXPECT_FALSE(storage_isBitcoinOnlyLocked());
  layoutHomeForced();
}

#if !BITCOIN_ONLY
// 7.14.3: a recipient-mismatch compile error must still scrub the derived
// node. Uses ScopedFlash for the same reason as the test above.
TEST(Fsm, EthereumTransferRecipientMismatchWipesDerivedNode) {
  kk_test_board_init();
  fsm_init();
  ScopedFlash flash;
  storage_wipe();
  LoadDevice load = allLoad();
  storage_loadDevice(&load);
  ASSERT_TRUE(storage_isInitialized());

  const uint8_t usdc[20] = {0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b,
                            0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                            0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48};
  const TokenType* token = tokenByChainAddress(1, usdc);
  ASSERT_NE(UnknownToken, token);
  EthereumSignTx msg = {};
  msg.has_chain_id = true;
  msg.chain_id = 1;
  msg.has_address_type = true;
  msg.address_type = OutputAddressType_TRANSFER;
  msg.to_address_n_count = 5;
  const uint32_t path[5] = {0x8000002c, 0x8000003c, 0x80000000, 0, 0};
  memcpy(msg.to_address_n, path, sizeof(path));
  msg.has_to = true;
  msg.to.size = 20;
  memcpy(msg.to.bytes, token->address, 20);
  msg.has_data_length = true;
  msg.data_length = 68;
  msg.has_data_initial_chunk = true;
  msg.data_initial_chunk.size = 68;
  memcpy(msg.data_initial_chunk.bytes, "\xa9\x05\x9c\xbb", 4);
  msg.data_initial_chunk.bytes[67] = 1;
  ASSERT_TRUE(ethereum_isStandardERC20Transfer(&msg));

  // The ABI recipient is zero; prove it differs from the derived account.
  HDNode node = {};
  ASSERT_TRUE(storage_getRootNode(SECP256K1_NAME, true, &node));
  ASSERT_TRUE(hdnode_private_ckd_cached(&node, path, 5, nullptr));
  uint8_t recipient[20] = {};
  ASSERT_TRUE(hdnode_get_ethereum_pubkeyhash(&node, recipient));
  const uint8_t zeros[20] = {};
  ASSERT_NE(0, memcmp(recipient, zeros, sizeof(recipient)));

  ASSERT_TRUE(kkconfirm_preload(1, 0));
  fsm_test_seedDerivedNode();
  fsm_msgEthereumSignTx(&msg);
  EXPECT_EQ(0, kkconfirm_drain()) << "must reach the transfer approval";
  EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  storage_wipe();
  layoutHomeForced();
}
#endif

TEST(Fsm, PasskeyResetRotatesGenerationAndClearsAllMetadata) {
  ScopedFlash flash;
  rng_health_force_verdict(true);
  PasskeyStorage original;
  storage_getPasskeyData(&original);

  PasskeyStorage populated;
  memset(&populated, 0, sizeof(populated));
  populated.version = 1;
  populated.pin_set = 1;
  populated.pin_retries = 3;
  populated.credentials[0].occupied = 1;
  populated.credentials[0].user_id_length = 1;
  populated.credentials[0].user_id[0] = 0x42;
  storage_setPasskeyData(&populated);

  uint8_t before[PASSKEY_CREDENTIAL_GENERATION_SIZE];
  bool legacy_enabled = false;
  ASSERT_TRUE(storage_getPasskeyCredentialGeneration(before, &legacy_enabled));
  EXPECT_TRUE(legacy_enabled);

  ASSERT_TRUE(storage_resetPasskeyData());
  PasskeyStorage reset;
  storage_getPasskeyData(&reset);
  EXPECT_EQ(reset.version, PASSKEY_STORAGE_VERSION);
  EXPECT_EQ(reset.pin_set, 0);
  EXPECT_EQ(reset.pin_retries, PASSKEY_PIN_RETRIES);
  EXPECT_EQ(reset.credentials[0].occupied, 0);
  EXPECT_EQ(reset.legacy_credentials_enabled, 0);
  EXPECT_NE(memcmp(before, reset.credential_generation, sizeof(before)), 0);

  storage_setPasskeyData(&original);
}

/* SRS-7.16 R-4.2: a commit cut short at any point boots into the newest
 * complete record, never a pending or corrupt one. */
namespace {
int ActiveSectors() {
  int n = 0;
  for (int s = FLASH_STORAGE1; s <= FLASH_STORAGE3; s++)
    n += memcmp((const void*)flash_write_helper((Allocation)s),
                STORAGE_MAGIC_STR, STORAGE_MAGIC_LEN) == 0;
  return n;
}
char* Sector(Allocation s) { return (char*)flash_write_helper(s); }
// The state a power cut leaves after staging: the record copied to the spare
// sector without its magic, with its trailer, and the old record erased.
Allocation CutAfterStaging(bool corrupt) {
  Allocation active;
  EXPECT_TRUE(find_active_storage(&active));
  const Allocation pending = next_storage(next_storage(active));
  char* dst = Sector(pending);
  memset(dst, 0xff, STORAGE_SECTOR_LEN);
  memcpy(dst + 4, Sector(active) + 4, 2572 - 4);
  const uint32_t crc = calc_crc32(dst + 4, (2572 - 4) / 4);
  memcpy(dst + 2572, "crc1", 4);
  memcpy(dst + 2576, &crc, 4);
  if (corrupt) dst[100] ^= 1;
  memset(Sector(active), 0xff, STORAGE_SECTOR_LEN);
  return pending;
}
}  // namespace

TEST(Fsm, StorageCommitLeavesOneMarkedRecord) {
  ScopedFlash flash;
  storage_setLabel("one");
  storage_commit();
  storage_setLabel("two");
  storage_commit();
  EXPECT_EQ(1, ActiveSectors());
  Allocation active;
  ASSERT_TRUE(find_active_storage(&active));
  EXPECT_EQ(0, memcmp(Sector(next_storage(active)), STORAGE_PROTECT_OFF_MAGIC,
                      sizeof(STORAGE_PROTECT_OFF_MAGIC)));
  storage_init();
  EXPECT_STREQ("two", storage_getLabel());
}

TEST(Fsm, StorageRecoversACommitCutAfterStaging) {
  ScopedFlash flash;
  storage_setLabel("kept");
  storage_commit();
  const Allocation pending = CutAfterStaging(false);
  EXPECT_EQ(0, ActiveSectors());
  storage_init();
  Allocation active;
  ASSERT_TRUE(find_active_storage(&active));
  EXPECT_EQ(pending, active);
  EXPECT_EQ(0, memcmp(Sector(next_storage(active)), STORAGE_PROTECT_OFF_MAGIC,
                      sizeof(STORAGE_PROTECT_OFF_MAGIC)));
  EXPECT_STREQ("kept", storage_getLabel());
}

TEST(Fsm, RcPasskeyLayoutUpgradePreservesGenerationAndIgnoresOldPadding) {
  ScopedFlash flash;
  PasskeyStorage old_format;
  storage_getPasskeyData(&old_format);
  old_format.version = 2;
  memset(old_format.credential_generation, 0x23,
         sizeof(old_format.credential_generation));
  memset(old_format.retired_ids, 0x5a, sizeof(old_format.retired_ids));
  old_format.credentials[0].occupied = 1;
  old_format.credentials[0].resident_only = 0x55;  // formerly reserved
  storage_setPasskeyData(&old_format);

  storage_init();
  PasskeyStorage upgraded;
  storage_getPasskeyData(&upgraded);
  EXPECT_EQ(PASSKEY_STORAGE_VERSION, upgraded.version);
  EXPECT_EQ(0, memcmp(old_format.credential_generation,
                      upgraded.credential_generation,
                      sizeof(upgraded.credential_generation)));
  EXPECT_EQ(1, upgraded.credentials[0].occupied);
  EXPECT_EQ(0, upgraded.credentials[0].resident_only);
  const uint8_t empty[sizeof(upgraded.retired_ids)] = {};
  EXPECT_EQ(0, memcmp(empty, upgraded.retired_ids, sizeof(empty)));
}

TEST(Fsm, PasskeyDeleteRecoversTheVerifiedPendingRecord) {
  ScopedFlash flash;
  PasskeyStorage passkeys;
  storage_getPasskeyData(&passkeys);
  passkeys.version = PASSKEY_STORAGE_VERSION;
  auto& slot = passkeys.credentials[0];
  slot.occupied = true;
  memset(slot.credential_id, 0x5a, sizeof(slot.credential_id));
  const PasskeyCredential credential = slot;
  storage_setPasskeyData(&passkeys);
  Allocation active;
  ASSERT_TRUE(find_active_storage(&active));
  memset(Sector(next_storage(next_storage(active))), 0x5a, 1000);
  storage_init();
  PasskeyCredential reread;
  ASSERT_TRUE(storage_getPasskeySlot(0, &reread));
  EXPECT_EQ(0, memcmp(&reread, &credential, sizeof(reread)));

  ASSERT_TRUE(storage_deletePasskeySlot(0, &credential));
  CutAfterStaging(false);
  storage_init();
  EXPECT_FALSE(storage_getPasskeySlot(0, &reread));
  EXPECT_TRUE(storage_isPasskeyRetired(credential.credential_id));
}

TEST(Fsm, LegacyPasskeyDeleteBeforeFirstUseStaysRetiredAfterReboot) {
  ScopedFlash flash;
  rng_health_force_verdict(true);
  PasskeyStorage passkeys;
  storage_getPasskeyData(&passkeys);
  passkeys.version = 1;
  for (int i = 0; i < 2; ++i) {
    passkeys.credentials[i].occupied = 1;
    memset(passkeys.credentials[i].rp_id_hash, 0x30 + i, 32);
    memset(passkeys.credentials[i].credential_id, 0x40 + i, 64);
  }
  const PasskeyCredential deleted = passkeys.credentials[0];
  const PasskeyCredential kept = passkeys.credentials[1];
  storage_setPasskeyData(&passkeys);
  storage_init();

  ASSERT_TRUE(storage_deletePasskeySlot(0, &deleted));
  storage_init();

  PasskeyStorage after;
  storage_getPasskeyData(&after);
  EXPECT_EQ(PASSKEY_STORAGE_VERSION, after.version);
  EXPECT_EQ(1, after.legacy_credentials_enabled);
  EXPECT_TRUE(storage_isPasskeyRetired(deleted.credential_id));
  EXPECT_FALSE(storage_isPasskeyRetired(kept.credential_id));
  PasskeyCredential reread;
  EXPECT_FALSE(storage_getPasskeySlot(0, &reread));
  ASSERT_TRUE(storage_getPasskeySlot(1, &reread));
  EXPECT_EQ(0, memcmp(&reread, &kept, sizeof(reread)));
}

namespace {
// Writes the pre-version-4 slot tail: a 48-byte name over user_name and rp_id.
void SetOldLayoutName(PasskeyCredential* credential, const char* name) {
  uint8_t* tail = reinterpret_cast<uint8_t*>(credential) +
                  offsetof(PasskeyCredential, user_name);
  memset(tail, 0, 48);
  memcpy(tail, name, strlen(name));
  credential->rp_id_length = 0x77;  // formerly reserved
}
// 14 ASCII bytes, then a two-byte character across the 15-byte limit.
const char kLongName[] = "abcdefghijklmn\xc3\xa9 and more after it";
}  // namespace

TEST(Fsm, PasskeyV3RecordMovesToV4KeepingRetiredIdsAndGeneration) {
  ScopedFlash flash;
  PasskeyStorage old_format;
  storage_getPasskeyData(&old_format);
  old_format.version = 3;
  memset(old_format.credential_generation, 0x23,
         sizeof(old_format.credential_generation));
  old_format.legacy_credentials_enabled = 1;
  memset(old_format.retired_ids[0], 0x5a, PASSKEY_RETIRED_ID_SIZE);
  old_format.credentials[0].occupied = 1;
  old_format.credentials[0].resident_only = 1;
  memset(old_format.credentials[0].credential_id, 0x44, 64);
  SetOldLayoutName(&old_format.credentials[0], kLongName);
  old_format.credentials[1].occupied = 1;
  SetOldLayoutName(&old_format.credentials[1], "short");
  storage_setPasskeyData(&old_format);

  storage_init();
  PasskeyStorage upgraded;
  storage_getPasskeyData(&upgraded);
  EXPECT_EQ(4, upgraded.version);
  EXPECT_EQ(0, memcmp(old_format.credential_generation,
                      upgraded.credential_generation,
                      sizeof(upgraded.credential_generation)));
  EXPECT_EQ(1, upgraded.legacy_credentials_enabled);
  EXPECT_EQ(0, memcmp(old_format.retired_ids, upgraded.retired_ids,
                      sizeof(upgraded.retired_ids)));
  EXPECT_EQ(1, upgraded.credentials[0].resident_only);
  EXPECT_EQ(0, memcmp(old_format.credentials[0].credential_id,
                      upgraded.credentials[0].credential_id, 64));
  EXPECT_STREQ("abcdefghijklmn", upgraded.credentials[0].user_name);
  EXPECT_STREQ("short", upgraded.credentials[1].user_name);
  const uint8_t empty[PASSKEY_RP_ID_MAX] = {};
  for (int i = 0; i < 2; ++i) {
    EXPECT_EQ(0, upgraded.credentials[i].rp_id_length);
    EXPECT_EQ(0, memcmp(empty, upgraded.credentials[i].rp_id, sizeof(empty)));
  }

  /* Committing the converted record and booting again changes nothing. */
  storage_commit();
  storage_init();
  PasskeyStorage again;
  storage_getPasskeyData(&again);
  EXPECT_EQ(0, memcmp(&upgraded, &again, sizeof(again)));
}

TEST(Fsm, PasskeyV1RecordMovesToV4ThroughTheGenerationHelper) {
  ScopedFlash flash;
  rng_health_force_verdict(true);
  PasskeyStorage passkeys;
  storage_getPasskeyData(&passkeys);
  passkeys.version = 1;
  for (int i = 0; i < 2; ++i) {
    passkeys.credentials[i].occupied = 1;
    memset(passkeys.credentials[i].rp_id_hash, 0x30 + i, 32);
    memset(passkeys.credentials[i].credential_id, 0x40 + i, 64);
    SetOldLayoutName(&passkeys.credentials[i], kLongName);
  }
  storage_setPasskeyData(&passkeys);
  storage_init();

  PasskeyStorage loaded;
  storage_getPasskeyData(&loaded);
  EXPECT_EQ(1, loaded.version);  // migrated by the first credential operation
  EXPECT_STREQ("abcdefghijklmn", loaded.credentials[1].user_name);
  EXPECT_EQ(0, loaded.credentials[1].rp_id_length);

  /* Delete before first use: the P1 path, now through the v4 layout. */
  const PasskeyCredential deleted = loaded.credentials[0];
  const PasskeyCredential kept = loaded.credentials[1];
  ASSERT_TRUE(storage_deletePasskeySlot(0, &deleted));
  storage_init();
  PasskeyStorage after;
  storage_getPasskeyData(&after);
  EXPECT_EQ(4, after.version);
  EXPECT_EQ(1, after.legacy_credentials_enabled);
  EXPECT_TRUE(storage_isPasskeyRetired(deleted.credential_id));
  EXPECT_FALSE(storage_isPasskeyRetired(kept.credential_id));
  EXPECT_EQ(0, memcmp(&after.credentials[1], &kept, sizeof(kept)));
}

TEST(Fsm, StorageKeepsTheOldRecordWhenStagingIsCut) {
  ScopedFlash flash;
  storage_setLabel("old");
  storage_commit();
  Allocation active;
  ASSERT_TRUE(find_active_storage(&active));
  char* spare = Sector(next_storage(next_storage(active)));
  memset(spare, 0x5a, 1000);  // a half-written stage, no trailer
  storage_init();
  EXPECT_STREQ("old", storage_getLabel());
}

// An erase of the old sector cut short can leave its magic readable over
// damaged data; the complete staged record must still win.
TEST(Fsm, StorageStagedRecordWinsOverAHalfErasedOldSector) {
  ScopedFlash flash;
  storage_setLabel("staged");
  storage_commit();
  Allocation old;
  ASSERT_TRUE(find_active_storage(&old));
  const Allocation pending = CutAfterStaging(false);
  memset(Sector(old), 0x5a, 2000);
  memcpy(Sector(old), STORAGE_MAGIC_STR, STORAGE_MAGIC_LEN);
  storage_init();
  Allocation active;
  ASSERT_TRUE(find_active_storage(&active));
  EXPECT_EQ(pending, active);
  EXPECT_EQ(1, ActiveSectors());
  EXPECT_STREQ("staged", storage_getLabel());
}

// An erase of the old record cut after clearing only its magic leaves a
// stale record that looks staged; the newer commit must win, never roll back.
TEST(Fsm, StorageNeverRollsBackToAStaleRecordMissingItsMagic) {
  ScopedFlash flash;
  // Each commit moves two sectors on, so three rounds cover every placement
  // of the stale record relative to the new one.
  for (int round = 0; round < 3; round++) {
    storage_setLabel("old");
    storage_commit();
    Allocation old_sector;
    ASSERT_TRUE(find_active_storage(&old_sector));
    std::vector<char> old_bytes(Sector(old_sector), Sector(old_sector) + 2580);
    storage_setLabel("new");
    storage_commit();
    Allocation new_sector;
    ASSERT_TRUE(find_active_storage(&new_sector));
    for (int pass = 0; pass < 2; pass++) {  // new already active, then staged
      // The old record without its magic, as an interrupted erase leaves it.
      memcpy(Sector(old_sector), old_bytes.data(), old_bytes.size());
      memset(Sector(old_sector), 0xff, STORAGE_MAGIC_LEN);
      if (pass == 1) memset(Sector(new_sector), 0xff, STORAGE_MAGIC_LEN);
      storage_init();
      Allocation active;
      ASSERT_TRUE(find_active_storage(&active));
      EXPECT_EQ(new_sector, active) << "round " << round << " pass " << pass;
      EXPECT_EQ(1, ActiveSectors());
      EXPECT_STREQ("new", storage_getLabel());
    }
  }
}

TEST(Fsm, StorageNeverRecoversACorruptPendingRecord) {
  ScopedFlash flash;
  storage_setLabel("lost");
  storage_commit();
  CutAfterStaging(true);
  storage_init();
  EXPECT_STRNE("lost", storage_getLabel());
}

namespace {
// A CTAP 2.0 ClientPIN host: real ECDH, AES-256-CBC (zero IV) and HMAC.
struct PinHost {
  uint8_t priv[32] = {0};
  uint8_t pub[65] = {0};
  uint8_t shared[32] = {0};
  std::vector<uint8_t> out = std::vector<uint8_t>(1024);
  size_t out_length = 0;

  uint8_t call(const std::vector<uint8_t>& request) {
    ctap2_handle(request.data(), request.size(), out.data(), out.size(),
                 &out_length);
    return out[0];
  }
  static void aes(const uint8_t key[32], const uint8_t* in, uint8_t* o,
                  size_t n, bool encrypt) {
    uint8_t iv[16] = {0};
    if (encrypt) {
      aes_encrypt_ctx c;
      aes_encrypt_key256(key, &c);
      aes_cbc_encrypt(in, o, n, iv, &c);
    } else {
      aes_decrypt_ctx c;
      aes_decrypt_key256(key, &c);
      aes_cbc_decrypt(in, o, n, iv, &c);
    }
  }
  // getKeyAgreement, then derive the shared secret the device will use.
  void agree() {
    priv[31] = 7;
    ecdsa_get_public_key65(&nist256p1, priv, pub);
    ASSERT_EQ(call({CTAP2_CMD_CLIENT_PIN, 0xa2, 0x01, 0x01, 0x02, 0x02}),
              CTAP2_OK);
    const uint8_t* key;
    size_t key_length;
    CborValue v, k;
    ASSERT_TRUE(cbor_map_find(out.data() + 1, out_length - 1, NULL, 1, &v, &key,
                              &key_length));
    uint8_t device[65] = {0x04};
    CborDecoder d;
    cbor_decoder_init(&d, key, key_length);
    ASSERT_TRUE(cbor_decode_value(&d, &v));
    const uint64_t pairs = v.value;
    for (uint64_t i = 0; i < pairs; ++i) {
      ASSERT_TRUE(cbor_decode_value(&d, &k));
      ASSERT_TRUE(cbor_decode_value(&d, &v));
      if (k.type == CBOR_TYPE_NEGINT && (k.value == 1 || k.value == 2))
        memcpy(device + 1 + 32 * (k.value - 1), v.data, 32);
    }
    uint8_t point[65];
    ASSERT_EQ(ecdh_multiply(&nist256p1, priv, device, point), 0);
    sha256_Raw(point + 1, 32, shared);
  }
  void cose(CborEncoder* e) {
    cbor_encode_map(e, 5);
    cbor_encode_int(e, 1), cbor_encode_int(e, 2);
    cbor_encode_int(e, 3), cbor_encode_int(e, -25);
    cbor_encode_int(e, -1), cbor_encode_int(e, 1);
    cbor_encode_int(e, -2), cbor_encode_bytes(e, pub + 1, 32);
    cbor_encode_int(e, -3), cbor_encode_bytes(e, pub + 33, 32);
  }
  void pin_hash_enc(const char* pin, uint8_t o[16]) {
    uint8_t h[32];
    sha256_Raw((const uint8_t*)pin, strlen(pin), h);
    aes(shared, h, o, 16, true);
  }
  // subcommand 3 (setPIN) or 4 (changePIN, with current_pin).
  uint8_t set_pin(const char* pin, const char* current_pin = nullptr) {
    agree();
    uint8_t padded[64] = {0}, enc[64], hash_enc[16], mac[32];
    memcpy(padded, pin, strlen(pin));
    aes(shared, padded, enc, 64, true);
    std::vector<uint8_t> authed(enc, enc + 64);
    if (current_pin) {
      pin_hash_enc(current_pin, hash_enc);
      authed.insert(authed.end(), hash_enc, hash_enc + 16);
    }
    hmac_sha256(shared, 32, authed.data(), authed.size(), mac);
    std::vector<uint8_t> r(1 + 512);
    r[0] = CTAP2_CMD_CLIENT_PIN;
    CborEncoder e;
    cbor_encoder_init(&e, r.data() + 1, r.size() - 1);
    cbor_encode_map(&e, current_pin ? 6 : 5);
    cbor_encode_uint(&e, 1), cbor_encode_uint(&e, 1);
    cbor_encode_uint(&e, 2), cbor_encode_uint(&e, current_pin ? 4 : 3);
    cbor_encode_uint(&e, 3), cose(&e);
    cbor_encode_uint(&e, 4), cbor_encode_bytes(&e, mac, 16);
    cbor_encode_uint(&e, 5), cbor_encode_bytes(&e, enc, 64);
    if (current_pin)
      cbor_encode_uint(&e, 6), cbor_encode_bytes(&e, hash_enc, 16);
    r.resize(1 + cbor_encoder_size(&e));
    return call(r);
  }
  uint8_t get_token(const char* pin, uint8_t token[32]) {
    agree();
    uint8_t hash_enc[16];
    pin_hash_enc(pin, hash_enc);
    std::vector<uint8_t> r(1 + 256);
    r[0] = CTAP2_CMD_CLIENT_PIN;
    CborEncoder e;
    cbor_encoder_init(&e, r.data() + 1, r.size() - 1);
    cbor_encode_map(&e, 4);
    cbor_encode_uint(&e, 1), cbor_encode_uint(&e, 1);
    cbor_encode_uint(&e, 2), cbor_encode_uint(&e, 5);
    cbor_encode_uint(&e, 3), cose(&e);
    cbor_encode_uint(&e, 6), cbor_encode_bytes(&e, hash_enc, 16);
    r.resize(1 + cbor_encoder_size(&e));
    const uint8_t status = call(r);
    CborValue v;
    if (status == CTAP2_OK &&
        cbor_map_find(out.data() + 1, out_length - 1, NULL, 2, &v, NULL,
                      NULL) &&
        v.length == 32)
      aes(shared, v.data, token, 32, false);
    return status;
  }
  // getAssertion {rp, cdh, up:false, pinAuth, pinProtocol 1}.
  uint8_t assert_with(const uint8_t token[32]) {
    uint8_t cdh[32], mac[32];
    memset(cdh, 0x22, sizeof(cdh));
    hmac_sha256(token, 32, cdh, 32, mac);
    std::vector<uint8_t> r = {CTAP2_CMD_GET_ASSERTION,
                              0xa5,
                              0x01,
                              0x64,
                              'a',
                              '.',
                              'c',
                              'o',
                              0x02,
                              0x58,
                              0x20};
    r.insert(r.end(), cdh, cdh + 32);
    r.insert(r.end(), {0x05, 0xa1, 0x62, 'u', 'p', 0xf4, 0x06, 0x50});
    r.insert(r.end(), mac, mac + 16);
    r.insert(r.end(), {0x07, 0x01});
    return call(r);
  }
};
}  // namespace

TEST(Fsm, Ctap2ClientPinExchangesEndToEnd) {
  ScopedFlash flash;
  rng_health_force_verdict(true);
  ctap2_init();
  ctap2_set_transport_channel(1);
  PinHost host;
  uint8_t token[32] = {0}, wrong[32] = {0};

  // Control: before any PIN, a token is refused and getPINToken has no PIN.
  EXPECT_EQ(host.assert_with(wrong), CTAP2_ERR_PIN_AUTH_INVALID);
  EXPECT_EQ(host.set_pin("12\xc3"), CTAP2_ERR_PIN_POLICY_VIOLATION);
  EXPECT_EQ(host.set_pin("\xc3\xa9\xc3\xa9"), CTAP2_ERR_PIN_POLICY_VIOLATION);

  ASSERT_EQ(host.set_pin("1234"), CTAP2_OK);
  PasskeyStorage stored;
  EXPECT_EQ(host.get_token("9999", token), CTAP2_ERR_PIN_INVALID);
  storage_getPasskeyData(&stored);
  EXPECT_EQ(stored.pin_retries, PASSKEY_PIN_RETRIES - 1);  // spent, persisted
  ASSERT_EQ(host.get_token("1234", token), CTAP2_OK);
  storage_getPasskeyData(&stored);
  EXPECT_EQ(stored.pin_retries, PASSKEY_PIN_RETRIES);            // restored
  EXPECT_EQ(host.assert_with(token), CTAP2_ERR_NO_CREDENTIALS);  // auth ok
  EXPECT_EQ(host.assert_with(wrong), CTAP2_ERR_PIN_AUTH_INVALID);

  EXPECT_EQ(host.set_pin("5678", "0000"), CTAP2_ERR_PIN_INVALID);
  ASSERT_EQ(host.set_pin("5678", "1234"), CTAP2_OK);
  EXPECT_EQ(host.assert_with(token), CTAP2_ERR_PIN_AUTH_INVALID);  // revoked
  ASSERT_EQ(host.get_token("5678", token), CTAP2_OK);
  EXPECT_EQ(host.assert_with(token), CTAP2_ERR_NO_CREDENTIALS);

  // A resident account is never revealed to a silent, unverified probe.
  storage_getPasskeyData(&stored);
  stored.credentials[0].occupied = 1;
  sha256_Raw((const uint8_t*)"a.co", 4, stored.credentials[0].rp_id_hash);
  stored.credentials[0].credential_id[0] = 0x42;
  stored.credentials[0].user_id_length = 1;
  stored.credentials[1] = stored.credentials[0];  // a second account
  stored.credentials[1].credential_id[0] = 0x43;
  storage_setPasskeyData(&stored);
  const std::vector<uint8_t> next = {CTAP2_CMD_GET_NEXT_ASSERTION};
  EXPECT_EQ(host.assert_with(wrong), CTAP2_ERR_PIN_AUTH_INVALID);
  std::vector<uint8_t> silent = {CTAP2_CMD_GET_ASSERTION,
                                 0xa3,
                                 0x01,
                                 0x64,
                                 'a',
                                 '.',
                                 'c',
                                 'o',
                                 0x02,
                                 0x58,
                                 0x20};
  silent.insert(silent.end(), 32, 0x22);
  silent.insert(silent.end(), {0x05, 0xa1, 0x62, 'u', 'p', 0xf4});
  EXPECT_EQ(host.call(silent), CTAP2_ERR_NO_CREDENTIALS);
  EXPECT_EQ(host.call(next), CTAP2_ERR_NOT_ALLOWED);  // nothing was looked up
  // Control: the verified lookup finds both accounts and arms the sequence.
  host.assert_with(token);
  EXPECT_NE(host.call(next), CTAP2_ERR_NOT_ALLOWED);

  // A wallet wipe must not leave a usable token behind.
  storage_wipe();
  storage_init();
  EXPECT_EQ(host.assert_with(token), CTAP2_ERR_PIN_AUTH_INVALID);
}
