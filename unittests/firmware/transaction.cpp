#include "gtest/gtest.h"

#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "keepkey/board/confirm_sm.h"
#include "keepkey/firmware/app_confirm.h"
#include "keepkey/firmware/transaction.h"
#include "keepkey/firmware/coins.h"
#include "keepkey/firmware/txin_check.h"
}

bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_captured_titles(void);
std::vector<std::string> kkconfirm_capture_finish(void);

TEST(Transaction, TaprootInputWeightIncludesWitness) {
  CoinInfo coin = {};
  TxInputType input = TxInputType_init_zero;
  input.script_type = InputScriptType_SPENDTAPROOT;

  // 41 non-witness bytes * 4 plus a one-item witness containing the fixed
  // 64-byte SIGHASH_DEFAULT Schnorr signature.
  ASSERT_EQ(230U, tx_input_weight(&coin, &input));
}

TEST(Transaction, MultisigQuorumRejectsUnsatisfiableScripts) {
  MultisigRedeemScriptType multisig = MultisigRedeemScriptType_init_zero;
  CoinInfo coin = {};
  uint8_t output[512] = {0};
  uint8_t hash[32] = {0};

  multisig.has_m = true;
  multisig.m = 2;
  multisig.pubkeys_count = 1;
  EXPECT_FALSE(transaction_multisig_quorum_is_valid(&multisig));
  EXPECT_EQ(compile_script_multisig(&coin, &multisig, output), 0U);
  EXPECT_EQ(compile_script_multisig_hash(&coin, &multisig, hash), 0U);

  multisig.m = 0;
  EXPECT_FALSE(transaction_multisig_quorum_is_valid(&multisig));
  multisig.m = 16;
  multisig.pubkeys_count = 16;
  EXPECT_FALSE(transaction_multisig_quorum_is_valid(&multisig));

  multisig.m = 2;
  multisig.pubkeys_count = 3;
  EXPECT_TRUE(transaction_multisig_quorum_is_valid(&multisig));
}

TEST(Transaction, MultisigCompilersRejectUnsatisfiableQuorums) {
  MultisigRedeemScriptType multisig = MultisigRedeemScriptType_init_zero;
  uint8_t output[256] = {0};
  uint8_t hash[32] = {0};

  struct InvalidQuorum {
    bool has_m;
    uint32_t m;
    pb_size_t n;
  };
  const InvalidQuorum invalid[] = {
      {false, 1, 1}, {true, 0, 1},  {true, 1, 0},
      {true, 2, 1},  {true, 1, 16}, {true, 16, 16},
  };

  for (const auto& test : invalid) {
    multisig.has_m = test.has_m;
    multisig.m = test.m;
    multisig.pubkeys_count = test.n;
    EXPECT_FALSE(transaction_multisig_quorum_is_valid(&multisig));
    EXPECT_EQ(0u, compile_script_multisig(nullptr, &multisig, output));
    EXPECT_EQ(0u, compile_script_multisig_hash(nullptr, &multisig, hash));
  }
}

TEST(Transaction, AbortedReviewDoesNotReplacePaymentHistory) {
  const uint8_t key[32] = {1};
  txin_dgst_initialize();
  txin_dgst_final();
  txin_dgst_save(key, false);
  txin_dgst_reset_current();
  txin_dgst_addto(key, 1);
  txin_dgst_final();
  txin_dgst_commit();
  txin_dgst_addto(key, 1);
  txin_dgst_final();
  EXPECT_FALSE(txin_dgst_compare(key));
  txin_dgst_save(key, false);
  txin_dgst_commit();
  txin_dgst_reset_current();
  txin_dgst_final();
  EXPECT_TRUE(txin_dgst_compare(key));
  txin_dgst_initialize();
}

TEST(Transaction, InternalTransferKeepsPendingExternalPayment) {
  const uint8_t external[32] = {1}, internal[32] = {2};
  for (int position : {0, 1, 2}) {
    txin_dgst_initialize();
    txin_dgst_final();
    if (position == 0) txin_dgst_save(external, false);
    txin_dgst_save(internal, true);
    if (position == 1) txin_dgst_save(external, false);
    txin_dgst_commit();
    txin_dgst_reset_current();
    txin_dgst_addto(internal, 1);
    txin_dgst_final();
    EXPECT_TRUE(txin_dgst_compare(position == 2 ? internal : external))
        << position;
  }
  txin_dgst_initialize();
}

TEST(Transaction, ChangedInputsTriggerDuplicateOutputRefusal) {
  // Initialize the FSM before seeding its transaction-history state.
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  struct ClearHistory {
    ~ClearHistory() { txin_dgst_initialize(); }
  } clear_history;
  txin_dgst_initialize();
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  HDNode root = {};
  TxOutputType output = {};
  const uint8_t seed[32] = {1};
  ASSERT_TRUE(hdnode_from_seed(seed, sizeof(seed), "secp256k1", &root));
  output.address_n_count = 5;
  output.address_n[0] = 0x8000002c;
  output.address_n[1] = output.address_n[2] = 0x80000000;
  output.amount = 380000;
  output.script_type = OutputScriptType_PAYTOADDRESS;
  TxOutputBinType compiled = {};

  const uint8_t first_input[] = {1, 2, 3};
  txin_dgst_addto(first_input, sizeof(first_input));
  txin_dgst_final();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ASSERT_GT(compile_output(coin, &root, &output, &compiled, true), 0);
  ASSERT_EQ(0, kkconfirm_drain());

  txin_dgst_commit();
  // Signing initialization starts the next transaction's input hash.
  // Identical inputs and outputs remain a permitted repeat.
  txin_dgst_reset_current();
  txin_dgst_addto(first_input, sizeof(first_input));
  txin_dgst_final();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  ASSERT_GT(compile_output(coin, &root, &output, &compiled, true), 0);
  ASSERT_EQ(0, kkconfirm_drain());

  TxOutputType internal = output;
  // Pay the derived destination explicitly on the next attempt.
  output.address_n_count = 0;
  output.has_address = true;
  // A different input digest with the same output reaches the real warning
  // and refuses compilation even when the user acknowledges both screens.
  const uint8_t changed_input[] = {4, 5, 6};
  txin_dgst_reset_current();
  txin_dgst_addto(changed_input, sizeof(changed_input));
  txin_dgst_final();
  ASSERT_TRUE(kkconfirm_preload(2, 0));
  kkconfirm_capture_start();
  EXPECT_EQ(-1, compile_output(coin, &root, &output, &compiled, true));
  const auto bodies = kkconfirm_capture_finish();
  EXPECT_EQ("Possible duplicate payment", kkconfirm_captured_titles().at(1));
  EXPECT_EQ("Same amount and destination as before.\n"
            "To try again, unplug/replug KeepKey.", bodies.at(1));
  EXPECT_EQ(0, kkconfirm_drain());

  // Refusing an output must not bless the rejected input set for a retry.
  for (int retry = 0; retry < 3; ++retry) {
    txin_dgst_reset_current();
    txin_dgst_addto(changed_input, sizeof(changed_input));
    txin_dgst_final();
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    EXPECT_EQ(-1, compile_output(coin, &root, &output, &compiled, true));
    EXPECT_EQ(0, kkconfirm_drain());
  }
  // The original accepted transaction can still be retried afterward.
  txin_dgst_reset_current();
  txin_dgst_addto(first_input, sizeof(first_input));
  txin_dgst_final();
  ASSERT_TRUE(kkconfirm_preload(1, 0));
  EXPECT_GT(compile_output(coin, &root, &output, &compiled, true), 0);
  EXPECT_EQ(0, kkconfirm_drain());

  // A mixed transfer must remember the external payment in either order.
  std::strcpy(output.address, "1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1");
  for (bool external_first : {true, false}) {
    txin_dgst_initialize();
    txin_dgst_addto(first_input, sizeof(first_input));
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    for (bool external : {external_first, !external_first}) {
      txin_dgst_final();
      auto* payment = external ? &output : &internal;
      ASSERT_GT(compile_output(coin, &root, payment, &compiled, true), 0);
    }
    ASSERT_EQ(0, kkconfirm_drain());
    txin_dgst_commit();
    txin_dgst_reset_current();
    txin_dgst_addto(changed_input, sizeof(changed_input));
    txin_dgst_final();
    ASSERT_TRUE(kkconfirm_preload(2, 0));
    EXPECT_EQ(-1, compile_output(coin, &root, &output, &compiled, true));
    EXPECT_EQ(0, kkconfirm_drain());
  }
}
TEST(Transaction, IdenticalOutputsWithinOneTransactionKeepInputHistory) {
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  ASSERT_EQ(0, kkconfirm_drain());
  struct ClearHistory {
    ~ClearHistory() { txin_dgst_initialize(); }
  } clear_history;
  txin_dgst_initialize();
  const CoinInfo* coin = coinByName("Bitcoin");
  ASSERT_NE(nullptr, coin);
  HDNode root = {};
  TxOutputType output = {};
  output.has_address = true;
  std::strcpy(output.address, "1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1");
  output.amount = 380000;
  output.script_type = OutputScriptType_PAYTOADDRESS;
  TxOutputBinType compiled = {};
  const uint8_t input[] = {1, 2, 3};
  txin_dgst_addto(input, sizeof(input));
  // Mirror STAGE_REQUEST_3_OUTPUT: finalize before each output, without
  // feeding inputs again or starting a new signing request between outputs.
  for (int i = 0; i < 3; ++i) {
    if (i == 2) {
      TxOutputType memo = {};
      memo.script_type = OutputScriptType_PAYTOOPRETURN;
      memo.has_op_return_data = true;
      memo.op_return_data.size = 1;
      memo.op_return_data.bytes[0] = 'x';
      txin_dgst_final();
      ASSERT_TRUE(kkconfirm_preload(1, 0));
      ASSERT_GT(compile_output(coin, &root, &memo, &compiled, true), 0);
      ASSERT_EQ(0, kkconfirm_drain());
    }
    txin_dgst_final();
    ASSERT_TRUE(kkconfirm_preload(1, 0));
    EXPECT_GT(compile_output(coin, &root, &output, &compiled, true), 0);
    EXPECT_EQ(0, kkconfirm_drain());
  }
}

static void ExpectRawOmni(size_t size) {
  std::vector<uint8_t> payload(size);
  memcpy(payload.data(), "omni", 4);
  payload[7] = size == 20 ? 1 : 0;  // Unsupported type or oversized Simple Send.
  payload[11] = 31;                  // Known property so a misdecode shows USDT.
  for (size_t i = 12; i < size; ++i) payload[i] = uint8_t(i);

  size_t pages = 0;
  size_t offset = 0;
  while (offset < payload.size()) {
    char page[BODY_CHAR_MAX];
    const size_t take = confirm_bytes_format_page(
        payload.data() + offset, payload.size() - offset, page, sizeof(page));
    ASSERT_GT(take, 0u);
    offset += take;
    pages++;
  }
  if (size > 20) ASSERT_GT(pages, 1u);

  ASSERT_TRUE(kkconfirm_preload(static_cast<int>(pages), 0));
  kkconfirm_capture_start();
  EXPECT_TRUE(confirm_omni(ButtonRequestType_ButtonRequest_ConfirmOutput,
                           "Confirm OMNI", payload.data(), payload.size()));
  EXPECT_EQ(0, kkconfirm_drain());
  std::string shown;
  for (const auto& page : kkconfirm_capture_finish()) shown += page;
  std::vector<char> expected(4 * size + 1);
  ASSERT_TRUE(confirm_bytes_escape(payload.data(), size, expected.data(),
                                   expected.size()));
  EXPECT_EQ(shown, expected.data());
}

TEST(Transaction, UnsupportedOmniDisclosesTheCompleteRawPayload) {
  ExpectRawOmni(20);
  ExpectRawOmni(220);
}
