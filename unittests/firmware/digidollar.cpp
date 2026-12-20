extern "C" {
#include "keepkey/board/memory.h"
#include "keepkey/board/usb.h"
#include "keepkey/firmware/digidollar.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/signing.h"
#include "keepkey/firmware/storage.h"
#include "pb_encode.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/bip39.h"
#include "trezor/crypto/curves.h"
}

#include "gtest/gtest.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

void kk_test_board_init(void);
void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);
bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);

namespace {

constexpr uint32_t H = 0x80000000u;

// m/86'/20'/0'/0/0 on "all" x12: the BIP-86 output key (the dgb1p witness
// program), its DigiDollar address, and the encoding of the internal key,
// which is NOT the address. Recomputed from the mnemonic by a stdlib-only
// script (BIP-39/32/86, bech32m, Base58Check); DigiByte Core v9.26.5 encodes
// DD addresses as Base58Check(52 85 || key) (src/base58.cpp).
const uint8_t kOutputKey[32] = {0xa1, 0xc4, 0xd0, 0x74, 0x62, 0x03, 0x9f, 0xfd,
                                0x49, 0x89, 0x0a, 0xa8, 0x83, 0x36, 0x14, 0x6e,
                                0x2a, 0x07, 0x6a, 0xeb, 0x59, 0xe2, 0x58, 0x32,
                                0x55, 0x64, 0xb9, 0x5e, 0xa8, 0xa4, 0x8d, 0x3b};
const uint8_t kInternalKey[32] = {
    0xde, 0x09, 0xdc, 0xd4, 0x16, 0x5b, 0xee, 0x47, 0x1e, 0xb0, 0xbc,
    0xdb, 0xb0, 0xeb, 0x0d, 0x16, 0xe7, 0xef, 0x86, 0x51, 0xe7, 0x50,
    0xc7, 0xde, 0x61, 0xc8, 0x64, 0xc2, 0x72, 0x48, 0x25, 0x48};
const char kAddress[] = "DD2U8s5LVSRvkrvtwhDknHnSEYdrYYGfdc1CKG2w6Lwk1f69rU1P";
const char kInternalAddress[] =
    "DD2vgNbyejJpZBpbxufJtuj6nHpFPMfTwwp9o4AhabEAkcjsfaEo";
const char kTaprootAddress[] =
    "dgb1p58zdqarzqw0l6jvfp25gxds5dc4qw6htt839svj4vju4a29y35ashaquhf";
const char kMnemonic[] = "all all all all all all all all all all all all";

void receiveMessage(MessageType type, const pb_field_t* fields,
                    const void* msg) {
  uint8_t encoded[4096] = {};
  pb_ostream_t stream = pb_ostream_from_buffer(encoded, sizeof(encoded));
  ASSERT_TRUE(pb_encode(&stream, fields, msg));
  uint8_t frame[64] = {'?', '#', '#'};
  frame[3] = type >> 8;
  frame[4] = type & 0xff;
  const size_t size = stream.bytes_written;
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

class DigiDollar : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = emulator_flash_base;
  std::vector<MessageType> replies;
  std::string address;

  void SetUp() override {
    kk_test_board_init();
    fsm_init();
    emulator_flash_base = flash.data();
    storage_init();
    signing_abort();
    storage_reset();
    storage_setMnemonic(kMnemonic);
    ASSERT_TRUE(storage_isInitialized());
    kk_test_set_message_hook([this](MessageType id, const void* msg) {
      if (id == MessageType_MessageType_ButtonRequest) return;
      replies.push_back(id);
      if (id == MessageType_MessageType_Address)
        address = static_cast<const Address*>(msg)->address;
    });
  }
  void TearDown() override {
    kk_test_set_message_hook({});
    signing_abort();
    storage_reset();
    emulator_flash_base = previous;
  }

  /* Sends `msg` and returns the messages the device answered with. */
  template <typename T>
  std::vector<MessageType> send(MessageType type, const pb_field_t* fields,
                                const T& msg) {
    replies.clear();
    address.clear();
    fsm_test_clearLastFailure();
    receiveMessage(type, fields, &msg);
    return replies;
  }

  static GetAddress request(
      std::vector<uint32_t> path, const char* coin = "DigiByte",
      InputScriptType script = InputScriptType_SPENDTAPROOT,
      bool digidollar = true) {
    GetAddress msg = {};
    msg.has_coin_name = true;
    std::strcpy(msg.coin_name, coin);
    msg.address_n_count = path.size();
    std::copy(path.begin(), path.end(), msg.address_n);
    msg.has_script_type = true;
    msg.script_type = script;
    msg.has_digidollar = digidollar;
    msg.digidollar = digidollar;
    return msg;
  }

  std::vector<MessageType> getAddress(const GetAddress& msg) {
    return send(MessageType_MessageType_GetAddress, GetAddress_fields, msg);
  }

  std::vector<MessageType> signTx(const char* coin, uint32_t version) {
    SignTx msg = {};
    msg.has_coin_name = true;
    std::strcpy(msg.coin_name, coin);
    msg.inputs_count = 1;
    msg.outputs_count = 1;
    msg.has_version = true;
    msg.version = version;
    return send(MessageType_MessageType_SignTx, SignTx_fields, msg);
  }

  std::vector<MessageType> taprootInput(uint32_t coin_type, uint64_t amount) {
    TxAck ack = {};
    ack.has_tx = true;
    ack.tx.inputs_count = 1;
    TxInputType& in = ack.tx.inputs[0];
    in.prev_hash.size = 32;
    std::memset(in.prev_hash.bytes, 0x11, 32);
    in.has_script_type = true;
    in.script_type = InputScriptType_SPENDTAPROOT;
    in.has_amount = true;
    in.amount = amount;
    const uint32_t path[] = {H | 86, H | coin_type, H, 0, 0};
    in.address_n_count = 5;
    std::copy(path, path + 5, in.address_n);
    return send(MessageType_MessageType_TxAck, TxAck_fields, ack);
  }

  /* The refused signer is gone: a further TxAck is not a continuation. */
  void expectNotSigning() {
    TxAck ack = {};
    ack.has_tx = true;
    ack.tx.inputs_count = 1;
    ack.tx.inputs[0].prev_hash.size = 32;
    EXPECT_EQ(std::vector<MessageType>{MessageType_MessageType_Failure},
              send(MessageType_MessageType_TxAck, TxAck_fields, ack));
    EXPECT_STREQ("Signing not in progress", fsm_test_lastFailureMessage());
    EXPECT_FALSE(signing_is_active());
  }
};

const std::vector<MessageType> kFailure = {MessageType_MessageType_Failure};
const std::vector<MessageType> kAddressReply = {
    MessageType_MessageType_Address};
const std::vector<MessageType> kTxRequest = {MessageType_MessageType_TxRequest};

}  // namespace

TEST(DigiDollarAddress, EncodesTheOutputKeyNotTheInternalKey) {
  char out[MAX_ADDR_SIZE];
  ASSERT_TRUE(dd_encode_address(kOutputKey, out, sizeof(out)));
  EXPECT_STREQ(kAddress, out);
  EXPECT_EQ(52u, std::strlen(out));
  ASSERT_TRUE(dd_encode_address(kInternalKey, out, sizeof(out)));
  EXPECT_STREQ(kInternalAddress, out);
  EXPECT_STRNE(kAddress, out);
  // 52 characters and the terminator do not fit in 52 bytes.
  EXPECT_FALSE(dd_encode_address(kOutputKey, out, 52));
}

TEST(DigiDollarAddress, DerivesFromTheAllSeed) {
  uint8_t seed[64];
  mnemonic_to_seed(kMnemonic, "", seed, nullptr);
  HDNode node;
  ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &node));
  for (uint32_t i : {H | 86, H | 20, H, 0u, 0u})
    ASSERT_EQ(1, hdnode_private_ckd(&node, i));
  hdnode_fill_public_key(&node);
  EXPECT_EQ(0, std::memcmp(kInternalKey, node.public_key + 1, 32));
  char out[MAX_ADDR_SIZE];
  ASSERT_TRUE(dd_address_from_node(&node, out));
  EXPECT_STREQ(kAddress, out);
}

TEST_F(DigiDollar, GetAddressReturnsTheDigiDollarEncoding) {
  const std::vector<uint32_t> path = {H | 86, H | 20, H, 0, 0};
  EXPECT_EQ(kAddressReply, getAddress(request(path)));
  EXPECT_EQ(kAddress, address);
  EXPECT_TRUE(fsm_test_derivedNodeIsZero());

  // The same request without the flag is the ordinary taproot address of the
  // same output key.
  EXPECT_EQ(kAddressReply,
            getAddress(request(path, "DigiByte", InputScriptType_SPENDTAPROOT,
                               /*digidollar=*/false)));
  EXPECT_EQ(kTaprootAddress, address);

  // Change chain and a later account are DigiDollar addresses too.
  for (const auto& other : std::vector<std::vector<uint32_t>>{
           {H | 86, H | 20, H, 1, 0}, {H | 86, H | 20, H | 7, 0, 9}}) {
    EXPECT_EQ(kAddressReply, getAddress(request(other)));
    EXPECT_EQ(0u, address.find("DD"));
    EXPECT_EQ(52u, address.size());
    EXPECT_NE(kAddress, address);
  }
}

TEST_F(DigiDollar, GetAddressShowsTheWholeAddressUnderItsPath) {
  GetAddress msg = request({H | 86, H | 20, H, 0, 0});
  msg.has_show_display = msg.show_display = true;
  ASSERT_TRUE(kkconfirm_preload(3, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(kAddressReply, getAddress(msg));
  const auto titles = kkconfirm_captured_titles();
  const auto bodies = kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_EQ(kAddress, address);
  EXPECT_EQ((std::vector<std::string>{"Derivation", "Address", "Address QR"}),
            titles);
  EXPECT_EQ((std::vector<std::string>{"DigiDollar m/86'/20'/0'/0/0", kAddress,
                                      kAddress}),
            bodies);
}

TEST_F(DigiDollar, GetAddressRefusesEveryOtherRequest) {
  struct Case {
    const char* name;
    GetAddress msg;
  };
  std::vector<Case> cases = {
      {"Bitcoin", request({H | 86, H, H, 0, 0}, "Bitcoin")},
      {"Bitcoin, DigiByte path", request({H | 86, H | 20, H, 0, 0}, "Bitcoin")},
      {"Litecoin", request({H | 86, H | 2, H, 0, 0}, "Litecoin")},
      {"SPENDWITNESS", request({H | 84, H | 20, H, 0, 0}, "DigiByte",
                               InputScriptType_SPENDWITNESS)},
      {"SPENDWITNESS at 86'", request({H | 86, H | 20, H, 0, 0}, "DigiByte",
                                      InputScriptType_SPENDWITNESS)},
      {"SPENDADDRESS", request({H | 44, H | 20, H, 0, 0}, "DigiByte",
                               InputScriptType_SPENDADDRESS)},
      {"84' taproot", request({H | 84, H | 20, H, 0, 0})},
      {"chain 2", request({H | 86, H | 20, H, 2, 0})},
      {"hardened chain", request({H | 86, H | 20, H, H, 0})},
      {"hardened index", request({H | 86, H | 20, H, 0, H})},
      {"unhardened account", request({H | 86, H | 20, 0, 0, 0})},
      {"coin type 0'", request({H | 86, H, H, 0, 0})},
      {"unhardened coin type", request({H | 86, 20, H, 0, 0})},
      {"4 levels", request({H | 86, H | 20, H, 0})},
      {"6 levels", request({H | 86, H | 20, H, 0, 0, 0})},
      {"no path", request({})},
  };
  GetAddress multisig = request({H | 86, H | 20, H, 0, 0});
  multisig.has_multisig = true;
  multisig.multisig.m = 1;
  cases.push_back({"multisig", multisig});

  for (auto& c : cases) {
    SCOPED_TRACE(c.name);
    c.msg.has_show_display = c.msg.show_display = true;
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    kkconfirm_capture_start();
    EXPECT_EQ(kFailure, getAddress(c.msg));
    EXPECT_TRUE(kkconfirm_capture_finish().empty());
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
    EXPECT_STREQ("Invalid DigiDollar address request",
                 fsm_test_lastFailureMessage());
    EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  }
}

// A DigiDollar-marked version (low 16 bits 0x0770) is refused before the
// signer starts, under any coin name: Failure, home, and no TxRequest.
TEST_F(DigiDollar, SignTxRefusesDigiDollarVersions) {
  for (const char* coin : {"DigiByte", "Bitcoin", "Litecoin"}) {
    for (uint32_t version :
         {0x02000770u, 0x01000770u, 0x03000770u, 0x02010770u, 0x00000770u}) {
      SCOPED_TRACE(std::string(coin) + " " + std::to_string(version));
      EXPECT_EQ(kFailure, signTx(coin, version));
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_STREQ("DigiDollar transactions are not supported",
                   fsm_test_lastFailureMessage());
      EXPECT_FALSE(signing_is_active());
      expectNotSigning();
    }
  }
  // Control: other versions start the signer.
  for (uint32_t version : {1u, 2u, 0x02000771u, 0x07700000u}) {
    SCOPED_TRACE(version);
    EXPECT_EQ(kTxRequest, signTx("DigiByte", version));
    EXPECT_TRUE(signing_is_active());
    signing_abort();
  }
}

// Spending a zero-value taproot output in a plain transaction burns any
// DigiDollar it carries; the signer refuses it under any coin name.
TEST_F(DigiDollar, SignTxRefusesZeroValueTaprootInputs) {
  for (const auto& coin : std::vector<std::pair<const char*, uint32_t>>{
           {"DigiByte", 20}, {"Bitcoin", 0}, {"Bitcoin", 20}}) {
    SCOPED_TRACE(std::string(coin.first) + " " + std::to_string(coin.second));
    ASSERT_EQ(kTxRequest, signTx(coin.first, 2));
    EXPECT_EQ(kFailure, taprootInput(coin.second, 0));
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ("Zero-value input may hold DigiDollar",
                 fsm_test_lastFailureMessage());
    EXPECT_FALSE(signing_is_active());
    expectNotSigning();

    // Control: one satoshi is an ordinary input and the signer asks on.
    ASSERT_EQ(kTxRequest, signTx(coin.first, 2));
    EXPECT_EQ(kTxRequest, taprootInput(coin.second, 1));
    EXPECT_TRUE(signing_is_active());
    signing_abort();
  }
}
