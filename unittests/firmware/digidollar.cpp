extern "C" {
#include "keepkey/board/memory.h"
#include "keepkey/board/usb.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/digidollar.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/signing.h"
#include "keepkey/firmware/storage.h"
#include "keepkey/firmware/transaction.h"
#include "keepkey/firmware/txin_check.h"
#include "pb_encode.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/bip39.h"
#include "trezor/crypto/curves.h"
}

#include "gtest/gtest.h"
#include "kkconfirm_driver.h"
#include "test_board.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <utility>
#include <vector>

void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);
bool kkconfirm_sendTiny(uint16_t msgId, const uint8_t* payload, uint8_t len);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);

namespace {

constexpr uint32_t H = 0x80000000u;

// Copies test data into a fixed wire field. Too long stops the run.
template <typename T, size_t N, typename C>
void fill(T (&to)[N], const C& from) {
  GTEST_CHECK_(from.size() <= N) << from.size() << " > " << N;
  std::copy(from.begin(), from.end(), to);
}
template <size_t N>
void fill(char (&to)[N], const char* from) {
  GTEST_CHECK_(std::strlen(from) < N) << from;
  std::strcpy(to, from);
}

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
      bool digidollar = true, bool explicit_false = false) {
    GetAddress msg = {};
    msg.has_coin_name = true;
    fill(msg.coin_name, coin);
    msg.address_n_count = path.size();
    fill(msg.address_n, path);
    msg.has_script_type = true;
    msg.script_type = script;
    msg.has_digidollar = digidollar || explicit_false;
    msg.digidollar = digidollar;
    return msg;
  }

  std::vector<MessageType> getAddress(const GetAddress& msg) {
    return send(MessageType_MessageType_GetAddress, GetAddress_fields, msg);
  }

  std::vector<MessageType> signTx(const char* coin, uint32_t version,
                                  bool overwintered = false,
                                  bool explicit_false = false) {
    SignTx msg = {};
    msg.has_coin_name = true;
    fill(msg.coin_name, coin);
    msg.inputs_count = 1;
    msg.outputs_count = 1;
    msg.has_version = true;
    msg.version = version;
    msg.has_overwintered = overwintered || explicit_false;
    msg.overwintered = overwintered;
    return send(MessageType_MessageType_SignTx, SignTx_fields, msg);
  }

  std::vector<MessageType> taprootInput(uint32_t coin_type, uint64_t amount) {
    return taprootInput({H | 86, H | coin_type, H, 0, 0}, amount);
  }
  std::vector<MessageType> taprootInput(const std::vector<uint32_t>& path,
                                        uint64_t amount) {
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
    in.address_n_count = path.size();
    fill(in.address_n, path);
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
  // So is the request with the flag sent as false.
  EXPECT_EQ(kAddressReply,
            getAddress(request(path, "DigiByte", InputScriptType_SPENDTAPROOT,
                               /*digidollar=*/false, /*explicit_false=*/true)));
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

// Declining any page returns no address. The dispatcher leaves the key wiped.
TEST_F(DigiDollar, DecliningAnyAddressPageReturnsNothing) {
  GetAddress msg = request({H | 86, H | 20, H, 0, 0});
  msg.has_show_display = msg.show_display = true;
  for (int declined = 0; declined < 3; declined++) {
    SCOPED_TRACE(declined);
    ASSERT_TRUE(kkconfirm_preload(declined, 1));
    kkconfirm_capture_start();
    EXPECT_EQ(kFailure, getAddress(msg));
    EXPECT_EQ(declined + 1u, kkconfirm_captured_titles().size());
    kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_STREQ("Show address cancelled", fsm_test_lastFailureMessage());
    EXPECT_TRUE(fsm_test_derivedNodeIsZero());
  }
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

  // With an uncached passphrase any derivation asks for it first, so a reply
  // of only the Failure proves the refusal came before derivation.
  storage_setPassphraseProtected(true);
  // Control: a valid request does ask (and the host cancels).
  ASSERT_TRUE(kkconfirm_preload_no_sentinel(0, 0));
  ASSERT_TRUE(kkconfirm_sendTiny(MessageType_MessageType_Cancel, nullptr, 0));
  EXPECT_EQ((std::vector<MessageType>{MessageType_MessageType_PassphraseRequest,
                                      MessageType_MessageType_Failure}),
            getAddress(request({H | 86, H | 20, H, 0, 0})));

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
// signer starts, under any coin name: Failure, home, and no TxRequest. The
// one exception is a DigiByte transfer, 0x02000770 exactly.
TEST_F(DigiDollar, SignTxRefusesDigiDollarVersions) {
  for (const char* coin : {"DigiByte", "Bitcoin", "Litecoin"}) {
    for (uint32_t version :
         {0x02000770u, 0x01000770u, 0x03000770u, 0x02010770u, 0x00000770u}) {
      if (std::string(coin) == "DigiByte" && version == 0x02000770u) continue;
      SCOPED_TRACE(std::string(coin) + " " + std::to_string(version));
      EXPECT_EQ(kFailure, signTx(coin, version));
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_STREQ("DigiDollar transactions are not supported",
                   fsm_test_lastFailureMessage());
      EXPECT_FALSE(signing_is_active());
      expectNotSigning();
    }
  }
  // A transfer is never Zcash-serialized: overwintered would give it a
  // header its signatures do not commit to.
  EXPECT_EQ(kFailure, signTx("DigiByte", 0x02000770u, /*overwintered=*/true));
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_STREQ("DigiDollar transactions are not supported",
               fsm_test_lastFailureMessage());
  EXPECT_FALSE(signing_is_active());
  expectNotSigning();
  // Control: other versions start the signer, and only the DigiByte
  // transfer starts it in DigiDollar mode.
  for (uint32_t version : {1u, 2u, 0x02000771u, 0x07700000u, 0x02000770u}) {
    SCOPED_TRACE(version);
    EXPECT_EQ(kTxRequest, signTx("DigiByte", version));
    EXPECT_TRUE(signing_is_active());
    EXPECT_EQ(version == 0x02000770u, dd_sign_active());
    signing_abort();
    EXPECT_FALSE(dd_sign_active());
  }
  // Control: overwintered sent as false is a transfer like its absence.
  EXPECT_EQ(kTxRequest, signTx("DigiByte", 0x02000770u, /*overwintered=*/false,
                               /*explicit_false=*/true));
  EXPECT_TRUE(dd_sign_active());
  signing_abort();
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

namespace {

/* A fixture typo must fail the test, not decode to other bytes. */
std::vector<uint8_t> unhex(const std::string& hex) {
  std::vector<uint8_t> out;
  EXPECT_EQ(0u, hex.size() % 2) << hex;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    if (!std::isxdigit((unsigned char)hex[i]) ||
        !std::isxdigit((unsigned char)hex[i + 1])) {
      ADD_FAILURE() << "not hex: " << hex;
      return {};
    }
    out.push_back(std::stoul(hex.substr(i, 2), nullptr, 16));
  }
  return out;
}

struct PrevOut {
  uint64_t amount;
  std::string script;
};

// The outputs of T1, df1f1187eb512d32ab7de905b4e9fd33d00c752e87dc1b2e0b6ccdd1
// 8b288432, a transfer DigiByte Core v9.26.5 built on regtest (senddigidollar
// of $10.00 to the "all" seed's m/86'/20'/0'/0/0): $10.00 carrier, $40.00
// change carrier, DGB change, then the record 2 1000 4000.
const std::vector<PrevOut> kT1 = {
    {0, "5120a1c4d07462039ffd49890aa88336146e2a076aeb59e258325564b95ea8a48d3b"},
    {0, "5120479719a95c9e6e62f216c97390b161c9275b6a9cd403d2d2f423362b922dae5f"},
    {107839010000ull, "001479b034d7c1e691836db3608102855b0982b682a9"},
    {0, "6a024444010202e80302a00f"},
};

// T1 with its DGB change and a valued taproot output (KeepKey's T3 DGB
// change) before its carriers: the carriers are outputs 2 and 3 and still
// the record's amounts 0 and 1, 1000 and 4000, since Core's
// ExtractDDAmountFromTxRef skips valued outputs when it counts carriers
// (src/digidollar/validation.cpp:396-412).
const std::vector<PrevOut> kDgbFirst = {
    kT1[2],
    {490000000u,
     "5120f3cce28a6a3aa84369a51dcae430b3c36737b325fdc7500554b16572cd8921b8"},
    kT1[0],
    kT1[1],
    kT1[3],
};

// Encodings of the vector key with other version bytes, and keys that are
// not one: an x that is not on secp256k1 and payloads one byte short or
// long (Base58Check computed by a stdlib-only script).
const char kTestnetAddress[] =
    "TD2XxxyWBeKmVciQbVPVV5GYdaEAnVFCYBP4ZyAeGMFk5hpCtywM";
const char kRegtestAddress[] =
    "RD2oXQT7fJq2hxS8bwALExPUQ8SnRb4fxnGwycjvevJbqmWn6rxF";
const char kOffCurveAddress[] =
    "DD2U8s5LVSRvkrvtwhDknHnSEYdrYYGfdc1CKG2w6Lwk1YojeAeR";
const char kShortAddress[] =
    "3mQtuz7RMVRE5xGPC2s1rgbmEVTvpUUZmYVbHNXoEu6c7zhZnZt";
const char kLongAddress[] =
    "vt5Umi292XF2GbNtGQXJEu5YNndfgD29WZVrwbMXkb2cqtsL1goMv";
// The vector key under version bytes that differ in one byte only.
const char kFirstByteAddress[] =
    "DMc6i2SEfbM4jNwfVmceaTsvUyqWNxYPo3dKsiP2aphTHzJvRVxe";
const char kSecondByteAddress[] =
    "DD4Qt3JnXHrbyzkUeboNnF731TkUGByWWPeGRWBczLbkQ9gaQTFS";
// The vector address with its last character changed: same length and
// payload, a checksum that does not match.
const char kBadChecksumAddress[] =
    "DD2U8s5LVSRvkrvtwhDknHnSEYdrYYGfdc1CKG2w6Lwk1f69rU1Q";

// The record body (after OP_RETURN) for these amounts, CScriptNum pushes.
std::vector<uint8_t> recordBody(const std::vector<uint64_t>& cents) {
  std::vector<uint8_t> out = {0x02, 'D', 'D', 0x01, 0x02};
  for (uint64_t c : cents) {
    std::vector<uint8_t> n;
    for (; c; c >>= 8) n.push_back(c & 0xff);
    if (!n.empty() && (n.back() & 0x80)) n.push_back(0);
    out.push_back(n.size());
    out.insert(out.end(), n.begin(), n.end());
  }
  return out;
}

class DigiDollarTransfer : public DigiDollar {
 protected:
  const CoinInfo* dgb = coinByName("DigiByte");
  HDNode root = {};
  TxOutputBinType bin = {};
  // The output prove() was refused at, or -1 if not at an output.
  int refused_at = -1;

  void SetUp() override {
    DigiDollar::SetUp();
    uint8_t seed[64];
    mnemonic_to_seed(kMnemonic, "", seed, nullptr);
    ASSERT_EQ(1, hdnode_from_seed(seed, sizeof(seed), SECP256K1_NAME, &root));
    dd_sign_init(dgb, 0x02000770);
    ASSERT_TRUE(dd_sign_active());
  }

  /* Streams a previous transaction of a carrier input to the hooks. */
  bool prove(uint32_t version, const std::vector<PrevOut>& outs, uint32_t spent,
             uint64_t input_amount = 0) {
    fsm_test_clearLastFailure();
    refused_at = -1;
    TxInputType in = {};
    in.has_amount = true;
    in.amount = input_amount;
    if (!dd_prev_meta(&in, version)) return false;
    for (uint32_t i = 0; i < outs.size(); i++) {
      TxOutputBinType out = {};
      out.amount = outs[i].amount;
      const auto script = unhex(outs[i].script);
      out.script_pubkey.size = script.size();
      fill(out.script_pubkey.bytes, script);
      if (!dd_prev_output(i, spent, &out)) {
        refused_at = i;
        return false;
      }
    }
    return dd_prev_done();
  }

  static TxOutputType payee(const char* address, uint64_t amount = 0) {
    TxOutputType out = {};
    out.has_address = true;
    fill(out.address, address);
    out.amount = amount;
    out.script_type = OutputScriptType_PAYTOADDRESS;
    return out;
  }
  static TxOutputType change(
      uint32_t index, uint64_t amount,
      OutputScriptType script = OutputScriptType_PAYTOTAPROOT) {
    TxOutputType out = {};
    const uint32_t path[] = {H | 86, H | 20, H, 1, index};
    out.address_n_count = 5;
    std::copy(path, path + 5, out.address_n);
    out.amount = amount;
    out.script_type = script;
    return out;
  }
  static TxOutputType record(const std::vector<uint8_t>& body) {
    TxOutputType out = {};
    out.script_type = OutputScriptType_PAYTOOPRETURN;
    out.has_op_return_data = true;
    out.op_return_data.size = body.size();
    fill(out.op_return_data.bytes, body);
    return out;
  }

  bool output(TxOutputType out, bool is_change = false, bool last = false) {
    fsm_test_clearLastFailure();
    return dd_sign_output(dgb, &root, &out, &bin, is_change, last);
  }

  /* Whether outputs paying `cents` to the vector key balance the inputs
   * proven so far: if not, the review refuses with the imbalance before any
   * screen; if so, the payee screen comes and is declined here. */
  bool balances(uint64_t cents) {
    EXPECT_TRUE(output(payee(kAddress)));
    EXPECT_TRUE(output(record(recordBody({cents})), false, true));
    EXPECT_TRUE(kkconfirm_preload(0, 1));
    fsm_test_clearLastFailure();
    kkconfirm_capture_start();
    EXPECT_FALSE(dd_sign_review(dgb, &bin));
    const auto bodies = kkconfirm_capture_finish();
    const std::string message = fsm_test_lastFailureMessage();
    if (message == "DigiDollar amounts do not balance") {
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_TRUE(bodies.empty());
      EXPECT_GT(kkconfirm_drain(), 0);  // the decline was never used
      return false;
    }
    EXPECT_EQ("Signing cancelled by user.", message);
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_EQ((std::vector<std::string>{"Send " + dollars(cents) + " to\n" +
                                        kAddress}),
              bodies);
    EXPECT_EQ(0, kkconfirm_drain());
    return true;
  }

  static std::string dollars(uint64_t cents) {
    char cents_str[3];
    std::snprintf(cents_str, sizeof(cents_str), "%02u",
                  (unsigned)(cents % 100));
    return "$" + std::to_string(cents / 100) + "." + cents_str;
  }

  void expectRefused(const char* message) {
    EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
    EXPECT_STREQ(message, fsm_test_lastFailureMessage());
  }
};

}  // namespace

// Frozen expected results for this parser; the comment gives what DigiByte
// Core v9.26.5's ExtractDDAmountFromTxRef reads from the same record
// (src/digidollar/validation.cpp:312-413, read by hand). The parser refuses
// some records Core reads, never reads one differently.
TEST(DigiDollarRecord, MatchesFrozenFirmwareVectors) {
  struct Case {
    const char* name;
    const char* script;
    uint32_t count;
    std::vector<uint64_t> values;
  };
  const std::vector<Case> cases = {
      {"Core T1 record", "6a024444010202e80302a00f", 2, {1000u, 4000u}},
      {"one amount, 100", "6a02444401020164", 1, {100u}},          // [100]
      {"128 needs a sign byte", "6a0244440102028000", 1, {128u}},  // [128]
      {"255", "6a024444010202ff00", 1, {255u}},                    // [255]
      {"10,000,000", "6a02444401020480969800", 1, {10000000u}},
      {"eight bytes",
       "6a024444010208ffffffffffffff7f",
       1,
       {9223372036854775807ull}},
      {"three amounts",
       "6a024444010201640280000480969800",
       3,
       {100u, 128u, 10000000u}},
      {"no amounts", "6a0244440102", 0, {}},  // Core: none
      {"nine-byte push", "6a024444010209010101010101010101", 0, {}},  // none
      {"PUSHDATA1 DD", "6a4c02444401020164", 0, {}},       // Core: 100
      {"PUSHDATA1 amount", "6a02444401024c0164", 0, {}},   // Core: 100
      {"OP_0 inserted", "6a0244440102000164", 0, {}},      // Core: 100
      {"OP_1 after amount", "6a0244440102016451", 0, {}},  // Core: 100
      {"non-minimal 100", "6a0244440102026400", 0, {}},    // Core: none
      {"non-minimal zero", "6a02444401020100", 0, {}},     // Core: none
      {"negative", "6a02444401020181", 0, {}},             // Core: none
      {"negative zero", "6a02444401020180", 0, {}},        // Core: none
      {"negative 128", "6a0244440102028080", 0, {}},       // Core: none
      {"truncated push", "6a02444401020264", 0, {}},       // Core: none
      {"type 1", "6a02444401010164", 0, {}},               // Core: none
      {"type 3", "6a02444401030164", 0, {}},               // Core: none
      {"type as OP_2", "6a024444520164", 0, {}},           // Core: none
      {"not DD", "6a02444501020164", 0, {}},               // Core: none
      {"no OP_RETURN", "0002444401020164", 0, {}},         // Core: none
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    const auto s = unhex(c.script);
    ASSERT_EQ(c.count, c.values.size());
    for (uint32_t want = 0; want < 4; want++) {
      uint64_t value = 0;
      EXPECT_EQ(c.count, dd_record(s.data(), s.size(), want, &value));
      // A refused record's amounts mean nothing; callers check the count.
      if (want < c.count) EXPECT_EQ(c.values[want], value);
    }
  }
}

// The script ends where its size says: bytes after it, left from an earlier
// output, are never read as the rest of an amount.
TEST(DigiDollarRecord, StopsAtTheEndOfTheScript) {
  const auto s = unhex("6a024444010202e80302a00f");
  uint64_t value = 0;
  EXPECT_EQ(2u, dd_record(s.data(), s.size(), 1, &value));
  EXPECT_EQ(4000u, value);
  for (uint32_t size : {7u, 8u, 10u, 11u}) {
    SCOPED_TRACE(size);
    EXPECT_EQ(0u, dd_record(s.data(), size, 0, &value));
  }
}

// T1's carriers prove their cents: $10.00 at output 0 (k = 0) and $40.00 at
// output 1 (k = 1), and together $50.00.
TEST_F(DigiDollarTransfer, ProvesTheRegtestTransferCarriers) {
  ASSERT_TRUE(prove(0x02000770, kT1, 0));
  EXPECT_TRUE(balances(1000));
  dd_sign_init(dgb, 0x02000770);
  ASSERT_TRUE(prove(0x02000770, kT1, 1));
  EXPECT_FALSE(balances(1000));
  dd_sign_init(dgb, 0x02000770);
  ASSERT_TRUE(prove(0x02000770, kT1, 1));
  EXPECT_TRUE(balances(4000));
  dd_sign_init(dgb, 0x02000770);
  ASSERT_TRUE(prove(0x02000770, kT1, 0));
  ASSERT_TRUE(prove(0x02000770, kT1, 1));
  EXPECT_TRUE(balances(5000));
}

// The ordinal counts only zero-value 51 20 outputs before the spent carrier
// (src/digidollar/validation.cpp:396-412), not every output.
TEST_F(DigiDollarTransfer, CountsOnlyCarriersBeforeTheSpentOne) {
  ASSERT_TRUE(prove(0x02000770, kDgbFirst, 2));
  EXPECT_TRUE(balances(1000));
  dd_sign_init(dgb, 0x02000770);
  ASSERT_TRUE(prove(0x02000770, kDgbFirst, 3));
  EXPECT_TRUE(balances(4000));
}

// The count starts again for each input: a later input that spends an earlier
// carrier still gets its own amount.
TEST_F(DigiDollarTransfer, CountsCarriersAfreshForEachInput) {
  ASSERT_TRUE(prove(0x02000770, kT1, 1));
  ASSERT_TRUE(prove(0x02000770, kT1, 0));
  EXPECT_TRUE(balances(5000));
}

// Only 51 20 <32> is a carrier. Other zero-value scripts before the carriers
// take no amount (src/digidollar/validation.cpp:396-412).
TEST_F(DigiDollarTransfer, OtherZeroValueOutputsAreNotCarriers) {
  const std::string key(64, '1');
  for (const std::string& script :
       {"0020" + key, "5220" + key, "511f" + key, "5120" + key + "11",
        "5120" + key.substr(2), std::string("51024e73")}) {
    SCOPED_TRACE(script);
    std::vector<PrevOut> outs = kT1;
    outs.insert(outs.begin(), {0, script});
    dd_sign_init(dgb, 0x02000770);
    ASSERT_TRUE(prove(0x02000770, outs, 2));
    EXPECT_TRUE(balances(4000));
    dd_sign_init(dgb, 0x02000770);
    EXPECT_FALSE(prove(0x02000770, outs, 0));
    expectRefused("DigiDollar input not proven");
  }
}

// Consensus ignores the flags byte, and so does the proof.
TEST_F(DigiDollarTransfer, FlagsByteIsIgnoredInThePreviousTransaction) {
  ASSERT_TRUE(prove(0x02010770, kT1, 0));
  ASSERT_TRUE(prove(0x02ff0770, kT1, 1));
  EXPECT_TRUE(balances(5000));
}

// The parse runs for carrier inputs only: a DigiByte input's previous
// transaction is any transaction, and outside a transfer nothing is parsed.
TEST_F(DigiDollarTransfer, OnlyCarrierInputsAreParsed) {
  const std::vector<PrevOut> plain = {{500000000u, kT1[2].script}};
  EXPECT_TRUE(prove(2, plain, 0, 500000000u));
  EXPECT_FALSE(balances(100));
  dd_sign_init(dgb, 2);
  EXPECT_FALSE(dd_sign_active());
  EXPECT_TRUE(prove(2, plain, 0));
}

TEST_F(DigiDollarTransfer, RefusesUnprovenCarriers) {
  auto mutate = [](std::vector<PrevOut> outs, size_t i, const char* script) {
    outs[i].script = script;
    return outs;
  };
  std::vector<PrevOut> early = {kT1[3], kT1[0], kT1[1], kT1[2]};
  // A second valid record: only the one-record rule refuses it.
  std::vector<PrevOut> second = kT1;
  second.push_back(kT1[3]);
  std::vector<PrevOut> other = kT1;
  other.push_back({0, "6a0164"});
  struct Case {
    const char* name;
    uint32_t version;
    std::vector<PrevOut> outs;
    uint32_t spent;
  };
  const std::vector<Case> cases = {
      {"mint source", 0x01000770, kT1, 0},
      {"redeem source", 0x03000770, kT1, 0},
      {"no marker", 0x02000771, kT1, 0},
      {"plain version", 2, kT1, 0},
      {"record before the carrier", 0x02000770, early, 1},
      {"second record", 0x02000770, second, 0},
      {"second OP_RETURN that is no record", 0x02000770, other, 0},
      {"spent output is DGB", 0x02000770, kT1, 2},
      {"spent output is the record", 0x02000770, kT1, 3},
      {"spent output is valued taproot", 0x02000770, kDgbFirst, 1},
      {"no amount for the second carrier", 0x02000770,
       mutate(kDgbFirst, 4, "6a024444010202e803"), 3},
      {"no record", 0x02000770, {kT1[0], kT1[1], kT1[2]}, 0},
      {"no amount for the carrier", 0x02000770,
       mutate(kT1, 3, "6a024444010202e803"), 1},
      {"PUSHDATA DD", 0x02000770, mutate(kT1, 3, "6a4c024444010202e80302a00f"),
       0},
      {"OP_0 inserted", 0x02000770,
       mutate(kT1, 3, "6a02444401020002e80302a00f"), 0},
      {"non-minimal amount", 0x02000770,
       mutate(kT1, 3, "6a024444010203e8030002a00f"), 0},
      {"nine-byte push", 0x02000770,
       mutate(kT1, 3, "6a024444010209e8030000000000000002a00f"), 0},
      {"negative amount", 0x02000770,
       mutate(kT1, 3, "6a024444010202e88302a00f"), 0},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    dd_sign_init(dgb, 0x02000770);
    EXPECT_FALSE(prove(c.version, c.outs, c.spent));
    expectRefused("DigiDollar input not proven");
  }
  // A spent output that is not a carrier is refused at that output, not
  // later for want of a carrier before the record.
  for (const auto& c : std::vector<std::pair<std::vector<PrevOut>, uint32_t>>{
           {kT1, 2}, {kDgbFirst, 1}}) {
    SCOPED_TRACE(c.second);
    dd_sign_init(dgb, 0x02000770);
    EXPECT_FALSE(prove(0x02000770, c.first, c.second));
    EXPECT_EQ((int)c.second, refused_at);
    expectRefused("DigiDollar input not proven");
  }
}

// The proven total cannot wrap: two carriers of INT64_MAX cents fit in the
// 64-bit total, a third carrier of 2 cents would wrap it.
TEST_F(DigiDollarTransfer, RefusesAnOverflowingInputTotal) {
  const std::vector<PrevOut> max = {kT1[0],
                                    {0, "6a024444010208ffffffffffffff7f"}};
  const std::vector<PrevOut> two = {kT1[0], {0, "6a02444401020102"}};
  const std::vector<PrevOut> one = {kT1[0], {0, "6a02444401020101"}};
  for (bool wraps : {true, false}) {
    SCOPED_TRACE(wraps);
    dd_sign_init(dgb, 0x02000770);
    ASSERT_TRUE(prove(0x02000770, max, 0));
    ASSERT_TRUE(prove(0x02000770, max, 0));
    if (wraps) {
      EXPECT_FALSE(prove(0x02000770, two, 0));
      expectRefused("DigiDollar input not proven");
    } else {
      // Control: 2^64 - 1 cents in all still fits.
      EXPECT_TRUE(prove(0x02000770, one, 0));
    }
  }
}

TEST_F(DigiDollarTransfer, RefusesOtherPayees) {
  struct Case {
    const char* name;
    TxOutputType out;
    const char* message;
  };
  TxOutputType taproot_script = payee(kAddress);
  taproot_script.script_type = OutputScriptType_PAYTOTAPROOT;
  // An external payee is a spend, as compile_output requires of any output
  // without a path.
  TxOutputType as_change = payee(kAddress);
  as_change.has_address_type = true;
  as_change.address_type = OutputAddressType_CHANGE;
  TxOutputType as_transfer = as_change;
  as_transfer.address_type = OutputAddressType_TRANSFER;
  const std::vector<Case> cases = {
      {"testnet prefix", payee(kTestnetAddress), "Invalid DigiDollar address"},
      {"regtest prefix", payee(kRegtestAddress), "Invalid DigiDollar address"},
      {"version 53 85", payee(kFirstByteAddress), "Invalid DigiDollar address"},
      {"version 52 86", payee(kSecondByteAddress),
       "Invalid DigiDollar address"},
      {"off the curve", payee(kOffCurveAddress), "Invalid DigiDollar address"},
      {"bad checksum", payee(kBadChecksumAddress),
       "Invalid DigiDollar address"},
      {"31-byte key", payee(kShortAddress), "Invalid DigiDollar address"},
      {"33-byte key", payee(kLongAddress), "Invalid DigiDollar address"},
      {"dgb1p address", payee(kTaprootAddress), "Invalid DigiDollar address"},
      {"DigiByte to a DD address", payee(kAddress, 1),
       "Invalid DigiDollar transfer"},
      {"DigiByte payee", payee(kTaprootAddress, 100000),
       "Invalid DigiDollar transfer"},
      {"taproot script type", taproot_script, "Invalid DigiDollar transfer"},
      {"address type change", as_change, "Invalid DigiDollar transfer"},
      {"address type transfer", as_transfer, "Invalid DigiDollar transfer"},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    dd_sign_init(dgb, 0x02000770);
    EXPECT_FALSE(output(c.out));
    expectRefused(c.message);
  }
  // Control: the vector address is a payee, once.
  dd_sign_init(dgb, 0x02000770);
  EXPECT_TRUE(output(payee(kAddress)));
  EXPECT_EQ(34u, bin.script_pubkey.size);
  EXPECT_EQ(0, std::memcmp(bin.script_pubkey.bytes, "\x51\x20", 2));
  EXPECT_EQ(0, std::memcmp(bin.script_pubkey.bytes + 2, kOutputKey, 32));
  EXPECT_FALSE(output(payee(kAddress)));
  expectRefused("Invalid DigiDollar transfer");
  // Control: an explicit spend is a payee.
  TxOutputType as_spend = payee(kAddress);
  as_spend.has_address_type = true;
  as_spend.address_type = OutputAddressType_SPEND;
  dd_sign_init(dgb, 0x02000770);
  EXPECT_TRUE(output(as_spend));
}

TEST_F(DigiDollarTransfer, RefusesOtherOutputs) {
  using Outs = std::vector<std::pair<TxOutputType, bool>>;  // output, change
  struct Case {
    const char* name;
    Outs outs;
    size_t refused;  // every output before this one is accepted
  };
  const auto rec = [](std::vector<uint64_t> cents) {
    return record(recordBody(cents));
  };
  const auto p = payee(kAddress);
  // Own change that DigiDollar accepts but compile_output does not: a spend
  // needs a literal address.
  TxOutputType spend_change = change(0, 0);
  spend_change.has_address_type = true;
  spend_change.address_type = OutputAddressType_SPEND;
  const std::vector<Case> cases = {
      {"record not last", {{rec({300}), false}, {p, false}}, 0},
      {"last is not a record", {{p, false}, {change(1, 1000), true}}, 1},
      {"no payee", {{change(0, 0), true}, {rec({300}), false}}, 1},
      {"fewer amounts",
       {{p, false}, {change(0, 0), true}, {rec({300}), false}},
       2},
      {"more amounts", {{p, false}, {rec({300, 700}), false}}, 1},
      {"zero cents", {{p, false}, {rec({0}), false}}, 1},
      {"99 cents", {{p, false}, {rec({99}), false}}, 1},
      {"10,000,001 cents", {{p, false}, {rec({10000001}), false}}, 1},
      {"type 1 record",
       {{p, false},
        {record({0x02, 'D', 'D', 0x01, 0x01, 0x02, 0x2c, 0x01}), false}},
       1},
      {"change that is not ours",
       {{p, false}, {change(0, 0), false}, {rec({300, 300}), false}},
       1},
      {"second DD change",
       {{p, false},
        {change(0, 0), true},
        {change(2, 0), true},
        {rec({300, 300, 300}), false}},
       2},
      {"change that does not compile",
       {{p, false}, {spend_change, true}, {rec({300, 300}), false}},
       1},
      {"DD change not taproot",
       {{p, false},
        {change(0, 0, OutputScriptType_PAYTOWITNESS), true},
        {rec({300, 300}), false}},
       1},
      {"second DGB change",
       {{p, false},
        {change(1, 5), true},
        {change(2, 5), true},
        {rec({300}), false}},
       2},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.name);
    ASSERT_LT(c.refused, c.outs.size());
    dd_sign_init(dgb, 0x02000770);
    for (size_t i = 0; i < c.refused; i++)
      ASSERT_TRUE(
          output(c.outs[i].first, c.outs[i].second, i + 1 == c.outs.size()))
          << i;
    EXPECT_FALSE(output(c.outs[c.refused].first, c.outs[c.refused].second,
                        c.refused + 1 == c.outs.size()));
    expectRefused("Invalid DigiDollar transfer");
  }
  // Control: payee, DD change, DGB change, then the record.
  dd_sign_init(dgb, 0x02000770);
  EXPECT_TRUE(output(payee(kAddress)));
  EXPECT_TRUE(output(change(0, 0), true));
  EXPECT_TRUE(output(change(1, 490000000), true));
  EXPECT_TRUE(output(rec({300, 700}), false, true));
  EXPECT_EQ(
      unhex("6a0244440102022c0102bc02"),
      std::vector<uint8_t>(bin.script_pubkey.bytes,
                           bin.script_pubkey.bytes + bin.script_pubkey.size));
}

// Every screen shows dollars and cents, the record's bounds included.
TEST_F(DigiDollarTransfer, ShowsDollarsAndCents) {
  struct Case {
    uint64_t sent, kept;
    const char* source;  // a previous transfer's record paying both
    std::string sent_str, kept_str;
  };
  const std::vector<Case> cases = {
      {305, 100, "6a02444401020231010164", "$3.05", "$1.00"},
      {10000000, 695, "6a0244440102048096980002b702", "$100000.00", "$6.95"},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.sent_str);
    dd_sign_init(dgb, 0x02000770);
    const std::vector<PrevOut> prev = {kT1[0], kT1[1], {0, c.source}};
    ASSERT_TRUE(prove(0x02000770, prev, 0));
    ASSERT_TRUE(prove(0x02000770, prev, 1));
    ASSERT_TRUE(output(payee(kAddress)));
    ASSERT_TRUE(output(change(0, 0), true));
    ASSERT_TRUE(output(record(recordBody({c.sent, c.kept})), false, true));
    ASSERT_TRUE(kkconfirm_preload(3, 0));
    kkconfirm_capture_start();
    EXPECT_TRUE(dd_sign_review(dgb, &bin));
    EXPECT_TRUE(dd_sign_confirm("0.1 DGB"));
    const auto titles = kkconfirm_captured_titles();
    const auto bodies = kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ((std::vector<std::string>{"DigiDollar", "DigiDollar change",
                                        "DigiDollar"}),
              titles);
    EXPECT_EQ((std::vector<std::string>{
                  "Send " + c.sent_str + " to\n" + kAddress,
                  c.kept_str + " stays in this wallet",
                  "Send " + c.sent_str + "? DigiByte network fee 0.1 DGB"}),
              bodies);
  }
}

// Declining any screen cancels: the payee, the DigiDollar change, the
// DigiByte change and the last screen. Nothing after the declined screen is
// asked, and the same transfer is then approved in full.
TEST_F(DigiDollarTransfer, DecliningAnyScreenCancels) {
  const std::vector<PrevOut> prev = {kT1[0], kT1[1], kT1[3]};
  const auto ready = [&] {
    dd_sign_init(dgb, 0x02000770);
    ASSERT_TRUE(prove(0x02000770, prev, 0));
    ASSERT_TRUE(output(payee(kAddress)));
    ASSERT_TRUE(output(change(0, 0), true));
    ASSERT_TRUE(output(change(1, 490000000), true));
    ASSERT_TRUE(output(record(recordBody({300, 700})), false, true));
  };
  const std::vector<std::string> all = {"DigiDollar", "DigiDollar change",
                                        "DigiByte change", "DigiDollar"};
  for (int declined = 0; declined < 4; declined++) {
    SCOPED_TRACE(all[declined] + " " + std::to_string(declined));
    ASSERT_NO_FATAL_FAILURE(ready());
    ASSERT_TRUE(kkconfirm_preload(declined, 1));
    fsm_test_clearLastFailure();
    kkconfirm_capture_start();
    const bool reviewed = dd_sign_review(dgb, &bin);
    EXPECT_EQ(declined == 3, reviewed);
    if (reviewed) {
      EXPECT_FALSE(dd_sign_confirm("0.1 DGB"));
    } else {
      EXPECT_EQ(FailureType_Failure_ActionCancelled,
                fsm_test_lastFailureCode());
      EXPECT_STREQ("Signing cancelled by user.", fsm_test_lastFailureMessage());
    }
    const auto titles = kkconfirm_captured_titles();
    kkconfirm_capture_finish();
    EXPECT_EQ(0, kkconfirm_drain());
    EXPECT_EQ(std::vector<std::string>(all.begin(), all.begin() + declined + 1),
              titles);
  }
  // Retry: every screen approved.
  ASSERT_NO_FATAL_FAILURE(ready());
  ASSERT_TRUE(kkconfirm_preload(4, 0));
  EXPECT_TRUE(dd_sign_review(dgb, &bin));
  EXPECT_TRUE(dd_sign_confirm("0.1 DGB"));
  EXPECT_EQ(0, kkconfirm_drain());
}

// The duplicate-payment check keys DigiDollar payments apart from DigiByte
// ones: the same number and script from other inputs warns only in the same
// currency.
TEST(DigiDollarDuplicate, KeyedByCurrency) {
  // Initialize the FSM before seeding its transaction-history state: the
  // first preload runs fsm_init(), which clears it.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  const CoinInfo* dgb = coinByName("DigiByte");
  TxOutputBinType out = {};
  out.amount = 300;
  out.script_pubkey.bytes[0] = 0x51;
  out.script_pubkey.bytes[1] = 0x20;
  std::memcpy(out.script_pubkey.bytes + 2, kOutputKey, 32);
  out.script_pubkey.size = 34;
  const auto from = [](uint8_t inputs) {
    txin_dgst_reset_current();
    txin_dgst_addto(&inputs, 1);
    txin_dgst_final();
  };
  txin_dgst_initialize();
  from(1);
  ASSERT_EQ(34, reviewed_payment(nullptr, &out, false));
  txin_dgst_commit();
  // DigiByte, other inputs: a different payment.
  from(2);
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_EQ(34, reviewed_payment(dgb, &out, false));
  EXPECT_EQ(0, kkconfirm_drain());
  // DigiDollar again, other inputs: the duplicate warning.
  from(3);
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(TXOUT_CANCEL, reviewed_payment(nullptr, &out, false));
  EXPECT_EQ((std::vector<std::string>{"Possible duplicate payment"}),
            kkconfirm_captured_titles());
  kkconfirm_capture_finish();
  EXPECT_EQ(0, kkconfirm_drain());
  txin_dgst_initialize();
}

// The review asks the duplicate check about this payment: its cents, its payee
// and its currency. Only the same three from other inputs warn.
TEST_F(DigiDollarTransfer, DuplicateWarningNeedsTheSamePayment) {
  const std::vector<PrevOut> prev = {kT1[0], kT1[1], kT1[3]};
  const auto from = [](uint8_t inputs) {
    txin_dgst_reset_current();
    txin_dgst_addto(&inputs, 1);
    txin_dgst_final();
  };
  const auto pay = [&](uint8_t inputs, const char* to, uint32_t carrier,
                       uint64_t cents, int yes) {
    from(inputs);
    dd_sign_init(dgb, 0x02000770);
    EXPECT_TRUE(prove(0x02000770, prev, carrier));
    EXPECT_TRUE(output(payee(to)));
    EXPECT_TRUE(output(record(recordBody({cents})), false, true));
    EXPECT_TRUE(kkconfirm_preload(yes, 0));
    const bool reviewed = dd_sign_review(dgb, &bin);
    EXPECT_EQ(0, kkconfirm_drain());
    return reviewed;
  };
  txin_dgst_initialize();
  ASSERT_TRUE(pay(1, kAddress, 0, 1000, 1));
  txin_dgst_commit();
  EXPECT_TRUE(pay(2, kInternalAddress, 0, 1000, 1));
  EXPECT_TRUE(pay(3, kAddress, 1, 4000, 1));
  from(4);
  ASSERT_EQ(34, bin.script_pubkey.size);
  std::memcpy(bin.script_pubkey.bytes + 2, kOutputKey, 32);
  bin.amount = 1000;
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  EXPECT_EQ(34, reviewed_payment(dgb, &bin, false));
  EXPECT_EQ(0, kkconfirm_drain());
  EXPECT_FALSE(pay(5, kAddress, 0, 1000, 2));
  EXPECT_STREQ("Transaction cancelled", fsm_test_lastFailureMessage());
  txin_dgst_initialize();
}

// A fee as DigiByte Core's own builder pays it never warns, whatever the number
// of inputs; outside a transfer the coin's usual rate stays.
TEST_F(DigiDollarTransfer, CoreFeesNeverWarn) {
  const uint64_t rate = dd_sign_maxfee_kb(dgb);
  EXPECT_EQ(60000000u, rate);
  for (uint64_t inputs = 2; inputs <= 400; inputs++) {
    for (uint64_t carriers : {1, 2}) {
      SCOPED_TRACE(std::to_string(inputs) + " " + std::to_string(carriers));
      // Core: 41 bytes and a 110-byte witness per input, 43 bytes per carrier,
      // plus 35%, before the record and the DigiByte change are added
      // (src/digidollar/txbuilder.cpp:768-769, 1469-1491).
      const uint64_t base =
          (inputs < 253 ? 10 : 12) + 41 * inputs + 43 * carriers;
      const uint64_t vsize = (base * 4 + 110 * inputs) / 4;
      const uint64_t padded = vsize + vsize * 35 / 100;
      const uint64_t core = std::max<uint64_t>(padded * 35000, 10000000);
      // Here: no DigiByte change and the shortest record, the smallest size
      // this transfer can have.
      const uint64_t record_size = 9 + 6 + 2 * carriers;
      const uint64_t weight =
          4 * (10 + 41 * inputs + 43 * carriers + record_size) + 66 * inputs;
      EXPECT_LE(core, weight * rate / 4000);
    }
  }
  dd_sign_init(dgb, 2);
  EXPECT_EQ(dgb->network->maxfee_kb, dd_sign_maxfee_kb(dgb));
  const CoinInfo* btc = coinByName("Bitcoin");
  dd_sign_init(btc, 0x02000770);
  EXPECT_EQ(btc->network->maxfee_kb, dd_sign_maxfee_kb(btc));
}

// In a transfer only taproot inputs with amounts are signed, and a
// zero-value one is a carrier, not a refusal.
TEST_F(DigiDollar, TransferInputs) {
  ASSERT_EQ(kTxRequest, signTx("DigiByte", 0x02000770));
  EXPECT_EQ(kTxRequest, taprootInput(20, 0));
  signing_abort();

  ASSERT_EQ(kTxRequest, signTx("DigiByte", 0x02000770));
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.inputs_count = 1;
  TxInputType& in = ack.tx.inputs[0];
  in.prev_hash.size = 32;
  in.has_script_type = true;
  in.script_type = InputScriptType_SPENDWITNESS;
  in.has_amount = true;
  in.amount = 1000;
  // A taproot path, so only the script type is wrong (the 84' purpose is a
  // path case below).
  const uint32_t path[] = {H | 86, H | 20, H, 0, 0};
  in.address_n_count = 5;
  std::copy(path, path + 5, in.address_n);
  EXPECT_EQ(kFailure, send(MessageType_MessageType_TxAck, TxAck_fields, ack));
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_STREQ("Invalid DigiDollar transfer", fsm_test_lastFailureMessage());
  expectNotSigning();

  ASSERT_EQ(kTxRequest, signTx("DigiByte", 0x02000770));
  in.script_type = InputScriptType_SPENDTAPROOT;
  in.has_amount = false;
  EXPECT_EQ(kFailure, send(MessageType_MessageType_TxAck, TxAck_fields, ack));
  EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
  EXPECT_STREQ("Invalid DigiDollar transfer", fsm_test_lastFailureMessage());
  expectNotSigning();

  // Carriers and the fee input alike come from DigiByte m/86'/20'/account'
  // receive or change keys, the keys DigiDollar addresses are made from.
  const std::vector<std::vector<uint32_t>> paths = {
      {H | 86, H, H, 0, 0},      {H | 86, H | 20, 0, 0, 0},
      {H | 84, H | 20, H, 0, 0}, {H | 86, H | 20, H, 2, 0},
      {H | 86, H | 20, H, H, 0}, {H | 86, H | 20, H, 0, H},
      {H | 86, H | 20, H, 0},    {H | 86, H | 20, H, 0, 0, 0},
  };
  for (const auto& path : paths) {
    for (uint64_t amount : {0u, 1000u}) {
      SCOPED_TRACE(std::to_string(path.size()) + " " + std::to_string(path[0]) +
                   " " + std::to_string(path[1]) + " " +
                   std::to_string(path[2]) + " " + std::to_string(path[3]) +
                   " amount " + std::to_string(amount));
      ASSERT_EQ(kTxRequest, signTx("DigiByte", 0x02000770));
      EXPECT_EQ(kFailure, taprootInput(path, amount));
      EXPECT_EQ(FailureType_Failure_Other, fsm_test_lastFailureCode());
      EXPECT_STREQ("Invalid DigiDollar transfer",
                   fsm_test_lastFailureMessage());
      expectNotSigning();
    }
  }
  // Control: another account, the change chain and a later index.
  for (uint64_t amount : {0u, 1000u}) {
    ASSERT_EQ(kTxRequest, signTx("DigiByte", 0x02000770));
    EXPECT_EQ(kTxRequest, taprootInput({H | 86, H | 20, H | 7, 1, 3}, amount));
    signing_abort();
  }
}

// One input streams no previous transaction, so it proves no cents: the
// transfer is refused at the balance, before any screen.
TEST_F(DigiDollar, SingleInputTransferDoesNotBalance) {
  SignTx msg = {};
  msg.has_coin_name = true;
  std::strcpy(msg.coin_name, "DigiByte");
  msg.inputs_count = 1;
  msg.outputs_count = 2;
  msg.has_version = true;
  msg.version = 0x02000770;
  ASSERT_EQ(kTxRequest,
            send(MessageType_MessageType_SignTx, SignTx_fields, msg));
  ASSERT_EQ(kTxRequest, taprootInput(20, 0));
  TxAck ack = {};
  ack.has_tx = true;
  ack.tx.outputs_count = 1;
  TxOutputType& out = ack.tx.outputs[0];
  out.has_address = true;
  std::strcpy(out.address, kAddress);
  out.script_type = OutputScriptType_PAYTOADDRESS;
  ASSERT_EQ(kTxRequest, send(MessageType_MessageType_TxAck, TxAck_fields, ack));
  out = {};
  out.script_type = OutputScriptType_PAYTOOPRETURN;
  const auto body = recordBody({300});
  out.has_op_return_data = true;
  out.op_return_data.size = body.size();
  std::copy(body.begin(), body.end(), out.op_return_data.bytes);
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(kFailure, send(MessageType_MessageType_TxAck, TxAck_fields, ack));
  EXPECT_TRUE(kkconfirm_capture_finish().empty());
  EXPECT_STREQ("DigiDollar amounts do not balance",
               fsm_test_lastFailureMessage());
  // The refusal itself cleared everything, before anything else aborts.
  EXPECT_TRUE(signing_test_state_is_cleared());
  EXPECT_EQ(0, kkconfirm_drain());
  expectNotSigning();
}
