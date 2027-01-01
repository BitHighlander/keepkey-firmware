extern "C" {
#include "keepkey/board/font.h"
#include "keepkey/board/layout.h"
#include "keepkey/board/memory.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/hive.h"
#include "keepkey/firmware/storage.h"
#include "trezor/crypto/curves.h"
#include "trezor/crypto/memzero.h"
#include "trezor/crypto/secp256k1.h"
}

#include "gtest/gtest.h"

#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace {

void append_varint(std::vector<uint8_t>& out, uint32_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value != 0) byte |= 0x80;
    out.push_back(byte);
  } while (value != 0);
}

void append_u16_le(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
}

void append_u32_le(std::vector<uint8_t>& out, uint32_t value) {
  for (int i = 0; i < 4; i++) {
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }
}

void append_string(std::vector<uint8_t>& out, const std::string& value) {
  append_varint(out, static_cast<uint32_t>(value.size()));
  out.insert(out.end(), value.begin(), value.end());
}

std::string slice(const uint8_t* value, uint16_t len) {
  return std::string(reinterpret_cast<const char*>(value), len);
}

std::vector<uint8_t> comment_tx(const std::string& parent_author,
                                const std::string& parent_permlink,
                                const std::string& author,
                                const std::string& permlink,
                                const std::string& title,
                                const std::string& body,
                                const std::string& json_metadata) {
  std::vector<uint8_t> tx;
  append_u16_le(tx, 12345);
  append_u32_le(tx, 67890);
  append_u32_le(tx, 1700000000);
  append_varint(tx, 1);
  append_varint(tx, HIVE_OP_COMMENT);
  append_string(tx, parent_author);
  append_string(tx, parent_permlink);
  append_string(tx, author);
  append_string(tx, permlink);
  append_string(tx, title);
  append_string(tx, body);
  append_string(tx, json_metadata);
  append_varint(tx, 0);
  return tx;
}

// Call sites pass DISPLAY symbols ("HIVE"/"HBD") because that is what the test
// is about; this helper writes what the chain actually serializes. Verified
// against hived itself via condenser_api.get_transaction_hex — see
// Hive.SerializationMatchesHived.
std::string wire_symbol(const std::string& display) {
  if (display == "HIVE") return "STEEM";
  if (display == "HBD") return "SBD";
  return display;
}

void append_asset(std::vector<uint8_t>& out, int64_t amount, uint8_t precision,
                  const std::string& symbol) {
  const std::string wire = wire_symbol(symbol);
  uint64_t raw = static_cast<uint64_t>(amount);
  for (int i = 0; i < 8; i++) {
    out.push_back(static_cast<uint8_t>(raw >> (8 * i)));
  }
  out.push_back(precision);
  for (size_t i = 0; i < 7; i++) {
    out.push_back(i < wire.size() ? static_cast<uint8_t>(wire[i]) : 0);
  }
}

// Wrap already-serialized ops in the 10-byte TaPoS header, op count and the
// empty extensions varint that hive_parseOperations expects.
std::vector<uint8_t> wrap_ops(const std::vector<std::vector<uint8_t>>& ops) {
  std::vector<uint8_t> tx;
  append_u16_le(tx, 12345);
  append_u32_le(tx, 67890);
  append_u32_le(tx, 1700000000);
  append_varint(tx, static_cast<uint32_t>(ops.size()));
  for (const std::vector<uint8_t>& op : ops) {
    tx.insert(tx.end(), op.begin(), op.end());
  }
  append_varint(tx, 0);
  return tx;
}

std::vector<uint8_t> limit_order_create_op(
    const std::string& owner, uint32_t orderid, int64_t sell,
    const std::string& sell_symbol, int64_t receive,
    const std::string& receive_symbol, bool fill_or_kill, uint32_t expiration) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_LIMIT_ORDER_CREATE);
  append_string(op, owner);
  append_u32_le(op, orderid);
  append_asset(op, sell, 3, sell_symbol);
  append_asset(op, receive, 3, receive_symbol);
  op.push_back(fill_or_kill ? 1 : 0);
  append_u32_le(op, expiration);
  return op;
}

// A limit order priced in VESTS at its CORRECT precision (6), so the
// rejection comes from the symbol whitelist rather than the precision check.
std::vector<uint8_t> limit_order_vests_op() {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_LIMIT_ORDER_CREATE);
  append_string(op, "alice");
  append_u32_le(op, 1);
  append_asset(op, 100, 6, "VESTS");
  append_asset(op, 100, 3, "HBD");
  op.push_back(0);
  append_u32_le(op, 1);
  return op;
}

// transfer_to_vesting with a caller-chosen symbol/precision, so the asset
// validator can be probed with values a correct host would never send.
std::vector<uint8_t> power_up_op(int64_t amount, uint8_t precision,
                                 const std::string& symbol) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_TRANSFER_TO_VESTING);
  append_string(op, "alice");
  append_string(op, "bob");
  append_asset(op, amount, precision, symbol);
  return op;
}

std::vector<uint8_t> comment_op(const std::string& author,
                                const std::string& permlink) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_COMMENT);
  append_string(op, "");
  append_string(op, "hive-100");
  append_string(op, author);
  append_string(op, permlink);
  append_string(op, "Title");
  append_string(op, "Body");
  append_string(op, "{}");
  return op;
}

// beneficiaries: (account, basis-point weight) pairs; empty = no extension.
std::vector<uint8_t> comment_options_op(
    const std::string& author, const std::string& permlink,
    const std::vector<std::pair<std::string, uint16_t>>& beneficiaries) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_COMMENT_OPTIONS);
  append_string(op, author);
  append_string(op, permlink);
  append_asset(op, 1000000, 3, "HBD");
  append_u16_le(op, 10000);
  op.push_back(0);  // allow_votes
  op.push_back(1);
  if (beneficiaries.empty()) {
    append_varint(op, 0);
  } else {
    append_varint(op, 1);
    append_varint(op, 0);
    append_varint(op, static_cast<uint32_t>(beneficiaries.size()));
    for (const auto& b : beneficiaries) {
      append_string(op, b.first);
      append_u16_le(op, b.second);
    }
  }
  return op;
}

std::vector<uint8_t> account_update2_op(const std::string& json_metadata,
                                        const std::string& posting_metadata,
                                        bool authority_present) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_ACCOUNT_UPDATE2);
  append_string(op, "alice");
  op.push_back(authority_present ? 1 : 0);
  op.push_back(0);
  op.push_back(0);
  op.push_back(0);
  append_string(op, json_metadata);
  append_string(op, posting_metadata);
  append_varint(op, 0);
  return op;
}

std::vector<uint8_t> custom_json_op(
    const std::vector<std::string>& active_auths,
    const std::vector<std::string>& posting_auths, const std::string& id,
    const std::string& json) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_CUSTOM_JSON);
  append_varint(op, static_cast<uint32_t>(active_auths.size()));
  for (const std::string& auth : active_auths) append_string(op, auth);
  append_varint(op, static_cast<uint32_t>(posting_auths.size()));
  for (const std::string& auth : posting_auths) append_string(op, auth);
  append_string(op, id);
  append_string(op, json);
  return op;
}

}  // namespace

TEST(Hive, Slip48PathValidation) {
  uint32_t path[5] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK,
                      HIVE_ROLE_ACTIVE, 0x80000007u, 0x80000000u};

  EXPECT_TRUE(hive_slip48_path_valid(path, 5));
  EXPECT_TRUE(hive_slip48_path_valid_for_role(path, 5, HIVE_ROLE_ACTIVE));
  EXPECT_FALSE(hive_slip48_path_valid_for_role(path, 5, HIVE_ROLE_OWNER));
  EXPECT_FALSE(hive_slip48_path_valid(path, 4));

  path[0] = 0x8000002cu;
  EXPECT_FALSE(hive_slip48_path_valid(path, 5));
  path[0] = HIVE_SLIP48_PURPOSE;
  path[1] = 0x8000003cu;
  EXPECT_FALSE(hive_slip48_path_valid(path, 5));
  path[1] = HIVE_SLIP48_NETWORK;
  path[2] = 0x80000002u;
  EXPECT_FALSE(hive_slip48_path_valid(path, 5));
  path[2] = HIVE_ROLE_ACTIVE;
  path[3] = 7;
  EXPECT_FALSE(hive_slip48_path_valid(path, 5));
  path[3] = 0x80000007u;
  path[4] = 0;
  EXPECT_FALSE(hive_slip48_path_valid(path, 5));
}

TEST(Hive, CommentParserRetainsEveryDisplayedField) {
  std::vector<uint8_t> tx = comment_tx(
      "parent-author", "parent-permlink", "reply-author", "reply-permlink",
      "Reply title", "Complete reply body", "{\"tags\":[\"keepkey\"]}");

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  ASSERT_EQ(1, parsed.num_ops);
  const HiveTxOp& op = parsed.ops[0];
  EXPECT_FALSE(op.is_top_level);
  EXPECT_EQ("reply-author", slice(op.acct, op.acct_len));
  EXPECT_EQ("parent-author", slice(op.parent_author, op.parent_author_len));
  EXPECT_EQ("parent-permlink",
            slice(op.parent_permlink, op.parent_permlink_len));
  EXPECT_EQ("reply-permlink", slice(op.permlink, op.permlink_len));
  EXPECT_EQ("Reply title", slice(op.target, op.target_len));
  EXPECT_EQ("Complete reply body", slice(op.detail, op.detail_len));
  EXPECT_EQ("{\"tags\":[\"keepkey\"]}",
            slice(op.json_metadata, op.json_metadata_len));
}

// Message signing is restricted to printable ASCII so a message can never be a
// binary transaction preimage (chain_id || serialized_tx) on any chain id.
TEST(Hive, MessagePrintableAcceptsAsciiRejectsBinary) {
  const char* login = "keepkey-login-challenge:1700000000";
  EXPECT_TRUE(hive_message_is_printable(reinterpret_cast<const uint8_t*>(login),
                                        strlen(login)));

  // Empty message is trivially printable.
  EXPECT_TRUE(
      hive_message_is_printable(reinterpret_cast<const uint8_t*>(""), 0));

  // Any non-printable byte (control char / high bit) is refused.
  const uint8_t withNul[] = {'h', 'i', 0x00, 'x'};
  EXPECT_FALSE(hive_message_is_printable(withNul, sizeof(withNul)));
  const uint8_t highBit[] = {'o', 'k', 0x80};
  EXPECT_FALSE(hive_message_is_printable(highBit, sizeof(highBit)));

  // The oracle vector: a "message" that begins with the binary mainnet chain id
  // (beeab0de00...) followed by a serialized tx. The leading 0xbe/0xea/0x00
  // bytes are non-printable, so this can never be signed as a message.
  const uint8_t chainIdPrefixed[] = {0xbe, 0xea, 0xb0, 0xde, 0x00,
                                     0x00, 0x00, 't',  'x'};
  EXPECT_FALSE(
      hive_message_is_printable(chainIdPrefixed, sizeof(chainIdPrefixed)));
}

TEST(Hive, TopLevelCommentRetainsCategoryAndEmptyTitle) {
  std::vector<uint8_t> tx = comment_tx("", "hive-123456", "post-author",
                                       "post-permlink", "", "Post body", "{}");

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  const HiveTxOp& op = parsed.ops[0];
  EXPECT_TRUE(op.is_top_level);
  EXPECT_EQ(0, op.parent_author_len);
  EXPECT_EQ("hive-123456", slice(op.parent_permlink, op.parent_permlink_len));
  EXPECT_EQ("post-permlink", slice(op.permlink, op.permlink_len));
  EXPECT_EQ(0, op.target_len);
  EXPECT_EQ("{}", slice(op.json_metadata, op.json_metadata_len));
}

TEST(Hive, RejectsNonCanonicalVarints) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_VOTE);
  append_string(op, "alice");
  append_string(op, "bob");
  append_string(op, "post");
  append_u16_le(op, 10000);

  HiveParsedTx parsed;

  // Operation count 1 encoded as 0x81 0x00 instead of canonical 0x01.
  std::vector<uint8_t> overlong_count = wrap_ops({op});
  overlong_count[10] = 0x81;
  overlong_count.insert(overlong_count.begin() + 11, 0x00);
  EXPECT_NE(nullptr, hive_parseOperations(overlong_count.data(),
                                          overlong_count.size(), &parsed));

  // The voter string length 5 encoded as 0x85 0x00.
  std::vector<uint8_t> overlong_string = wrap_ops({op});
  overlong_string[12] = 0x85;
  overlong_string.insert(overlong_string.begin() + 13, 0x00);
  EXPECT_NE(nullptr, hive_parseOperations(overlong_string.data(),
                                          overlong_string.size(), &parsed));
}

TEST(Hive, RejectsAccountNamesThatCanSpoofTheDisplay) {
  HiveParsedTx parsed;
  const std::vector<std::string> invalid = {
      "al\nice", std::string("ali\0ce", 6), "Alice", "alice-", ".alice", "a"};
  for (const std::string& account : invalid) {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_TRANSFER_TO_SAVINGS);
    append_string(op, account);
    append_string(op, "bob");
    append_asset(op, 1000, 3, "HIVE");
    append_string(op, "");
    std::vector<uint8_t> tx = wrap_ops({op});
    EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  }
}

TEST(Hive, CustomJsonRetainsAndBoundsEveryAuthorization) {
  HiveParsedTx parsed;
  std::vector<uint8_t> tx =
      wrap_ops({custom_json_op({}, {"alice", "bob", "carol"}, "follow", "[]")});
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  const HiveTxOp& op = parsed.ops[0];
  ASSERT_EQ(3, op.n_auths);
  EXPECT_EQ("alice", slice(op.auth_acct[0], op.auth_acct_len[0]));
  EXPECT_EQ("bob", slice(op.auth_acct[1], op.auth_acct_len[1]));
  EXPECT_EQ("carol", slice(op.auth_acct[2], op.auth_acct_len[2]));
  EXPECT_FALSE(parsed.needs_active);

  std::vector<uint8_t> too_many = wrap_ops({custom_json_op(
      {}, {"alice", "bob", "carol", "dave", "erin"}, "follow", "[]")});
  EXPECT_NE(nullptr,
            hive_parseOperations(too_many.data(), too_many.size(), &parsed));

  std::vector<uint8_t> unsorted =
      wrap_ops({custom_json_op({}, {"bob", "alice"}, "follow", "[]")});
  EXPECT_NE(nullptr,
            hive_parseOperations(unsorted.data(), unsorted.size(), &parsed));

  std::vector<uint8_t> duplicate =
      wrap_ops({custom_json_op({}, {"alice", "alice"}, "follow", "[]")});
  EXPECT_NE(nullptr,
            hive_parseOperations(duplicate.data(), duplicate.size(), &parsed));
}

// Magi router swap, shaped exactly like the custom_json crosschain-core emits
// (and like the vsc.call transactions on the Hive chain). `extra` is the
// optional payload fields, e.g. ,\"destination_chain\":\"HIVE\".
namespace {

std::string vsc_json(const std::string& caller, const std::string& ain,
                     const std::string& aout, const std::string& amount_in,
                     const std::string& min_out, const std::string& recipient,
                     const std::string& extra, const std::string& limit,
                     const std::string& token) {
  return "{\"net_id\":\"vsc-mainnet\",\"caller\":\"hive:" + caller +
         "\",\"contract_id\":\"vsc1Brvi4YZHLkocYNAFd7Gf1JpsPjzNnv4i45\","
         "\"action\":\"execute\",\"payload\":\"{\\\"type\\\":\\\"swap\\\","
         "\\\"version\\\":\\\"1.0.0\\\",\\\"asset_in\\\":\\\"" +
         ain + "\\\",\\\"asset_out\\\":\\\"" + aout +
         "\\\",\\\"amount_in\\\":\\\"" + amount_in +
         "\\\",\\\"min_amount_out\\\":\\\"" + min_out +
         "\\\",\\\"recipient\\\":\\\"" + recipient + "\\\"" + extra +
         "}\",\"rc_limit\":1400,\"intents\":[{\"type\":\"transfer.allow\","
         "\"args\":{\"limit\":\"" +
         limit + "\",\"token\":\"" + token + "\"}}]}";
}

bool vsc_decode(const std::string& json, const std::string& auth,
                HiveVscSwap* out) {
  return hive_vsc_swap_decode(
      reinterpret_cast<const uint8_t*>(json.data()), json.size(),
      reinterpret_cast<const uint8_t*>(auth.data()), auth.size(), out);
}

std::string vsc_slice(const HiveSlice& s) {
  return std::string(reinterpret_cast<const char*>(s.p), s.n);
}

const char* const kDestHive = ",\\\"destination_chain\\\":\\\"HIVE\\\"";
const char* const kBtc = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

}  // namespace

// Verbatim shape of Hive block 112352217 (trx d8bc64ef...), a real vsc.call.
TEST(Hive, VscSwapDecodesTheOnChainShape) {
  HiveVscSwap sw;
  const std::string onchain =
      vsc_json("kkplayer", "HBD", "HIVE", "10000", "276198", "hive:kkplayer",
               kDestHive, "10.000", "hbd");
  ASSERT_TRUE(vsc_decode(onchain, "kkplayer", &sw));
  EXPECT_EQ("HBD", vsc_slice(sw.asset_in));
  EXPECT_EQ("HIVE", vsc_slice(sw.asset_out));
  EXPECT_EQ("10000", vsc_slice(sw.amount_in));
  EXPECT_EQ("276198", vsc_slice(sw.min_out));
  EXPECT_EQ("hive:kkplayer", vsc_slice(sw.recipient));
  EXPECT_EQ("HIVE", vsc_slice(sw.dest_chain));
  EXPECT_EQ(0, sw.beneficiary.n);

  // The same swap with no destination_chain (also on chain, block 112363341).
  ASSERT_TRUE(vsc_decode(vsc_json("kkplayer", "HBD", "HIVE", "6000", "165405",
                                  "hive:kkplayer", "", "6.000", "hbd"),
                         "kkplayer", &sw));
  EXPECT_EQ(0, sw.dest_chain.n);
  EXPECT_EQ(nullptr, sw.dest_chain.p);
}

TEST(Hive, VscSwapDecodesBtcAndReferralInAnyOrder) {
  HiveVscSwap sw;
  const char* referral =
      ",\\\"beneficiary\\\":\\\"hive:sopadevs\\\",\\\"ref_bps\\\":100";
  const std::string json = vsc_json("vladtest", "hive", "btc", "100000", "6096",
                                    kBtc, referral, "100.000", "hive");
  ASSERT_TRUE(vsc_decode(json, "vladtest", &sw));
  EXPECT_EQ(kBtc, vsc_slice(sw.recipient));
  EXPECT_EQ("hive:sopadevs", vsc_slice(sw.beneficiary));
  EXPECT_EQ("100", vsc_slice(sw.ref_bps));
  // The reverse order also decodes.
  ASSERT_TRUE(
      vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096", kBtc,
                          ",\\\"ref_bps\\\":100,\\\"beneficiary\\\":\\\"x\\\"",
                          "100.000", "hive"),
                 "vladtest", &sw));
}

// Cases the differential fuzz found (round 2, fuzz_vsc_router.py) where the
// device decoded a payload the Magi router reads differently or refuses. The
// router (vsc-eco/dex-contracts, tinyjson) matches keys case-sensitively,
// reads ref_bps only as a JSON number, and its pool refuses more than 10000
// bps; it lowercases asset names. Emitters write no leading zeros.
TEST(Hive, VscSwapMatchesTheRoutersParsing) {
  HiveVscSwap sw;
  auto swap = [](const std::string& ain, const std::string& aout,
                 const std::string& amount, const std::string& min_out,
                 const std::string& extra, const std::string& limit,
                 const std::string& token) {
    return vsc_json("vladtest", ain, aout, amount, min_out, kBtc, extra, limit,
                    token);
  };
  auto ok = [&](const std::string& json) {
    return vsc_decode(json, "vladtest", &sw);
  };
  auto referral = [](const std::string& bps) {
    return ",\\\"beneficiary\\\":\\\"sopadevs\\\",\\\"ref_bps\\\":" + bps;
  };
  const std::string good =
      swap("hive", "btc", "100000", "6096", referral("100"), "100.000", "hive");
  ASSERT_TRUE(ok(good));

  // Keys: the router ignores a key that differs in case, so the device must
  // not show it either.
  EXPECT_FALSE(ok(swap("hive", "btc", "100000", "6096",
                       ",\\\"beneFiciary\\\":\\\"carol\\\",\\\"ref_bps\\\":100",
                       "100.000", "hive")));
  EXPECT_FALSE(ok(swap("hive", "btc", "100000", "6096",
                       ",\\\"beneficiary\\\":\\\"carol\\\",\\\"Ref_bps\\\":100",
                       "100.000", "hive")));
  EXPECT_FALSE(
      ok(swap("hive", "btc", "100000", "6096",
              ",\\\"destination_cHain\\\":\\\"BTC\\\"", "100.000", "hive")));

  // Asset names: all lower or all upper (the on-chain spelling), never mixed.
  EXPECT_TRUE(ok(swap("HIVE", "BTC", "100000", "6096", "", "100.000", "hive")));
  EXPECT_FALSE(
      ok(swap("hIve", "btc", "100000", "6096", "", "100.000", "hive")));
  EXPECT_FALSE(
      ok(swap("hive", "bTc", "100000", "6096", "", "100.000", "hive")));
  EXPECT_FALSE(ok(swap("Hbd", "hive", "100000", "6096", "", "100.000", "hbd")));
  // The intent token is lower case, whatever the payload's spelling.
  EXPECT_FALSE(
      ok(swap("HIVE", "btc", "100000", "6096", "", "100.000", "HIVE")));
  EXPECT_FALSE(
      ok(swap("hive", "btc", "100000", "6096", "", "100.000", "hivE")));

  // ref_bps: a JSON number from 0 to 10000.
  EXPECT_TRUE(ok(
      swap("hive", "btc", "100000", "6096", referral("0"), "100.000", "hive")));
  const std::string max_fee = swap("hive", "btc", "100000", "6096",
                                   referral("10000"), "100.000", "hive");
  EXPECT_TRUE(ok(max_fee));
  EXPECT_EQ("10000", vsc_slice(sw.ref_bps));
  for (const char* bad :
       {"10001", "99999", "100000", "0100", "00", "\\\"100\\\"", "-1", "1e2"})
    EXPECT_FALSE(ok(swap("hive", "btc", "100000", "6096", referral(bad),
                         "100.000", "hive")))
        << bad;

  // No leading zeros in amounts, the limit or rc_limit; a zero minimum is
  // allowed (crosschain-core writes "0" when the caller gives none).
  EXPECT_TRUE(ok(swap("hive", "btc", "100000", "0", "", "100.000", "hive")));
  EXPECT_TRUE(ok(swap("hive", "btc", "500", "6096", "", "0.500", "hive")));
  EXPECT_FALSE(
      ok(swap("hive", "btc", "0100000", "6096", "", "100.000", "hive")));
  EXPECT_FALSE(
      ok(swap("hive", "btc", "100000", "06096", "", "100.000", "hive")));
  EXPECT_FALSE(ok(swap("hive", "btc", "100000", "00", "", "100.000", "hive")));
  EXPECT_FALSE(
      ok(swap("hive", "btc", "100000", "6096", "", "0100.000", "hive")));
  std::string rc = good;
  rc.replace(rc.find("\"rc_limit\":1400"), 15, "\"rc_limit\":01400");
  EXPECT_FALSE(ok(rc));
}

TEST(Hive, VscSwapRejectsAnythingOffTemplate) {
  HiveVscSwap sw;
  const std::string good = vsc_json("vladtest", "hive", "btc", "100000", "6096",
                                    kBtc, "", "100.000", "hive");
  ASSERT_TRUE(vsc_decode(good, "vladtest", &sw));

  // Not the signing account, or a longer/shorter name.
  EXPECT_FALSE(vsc_decode(good, "vladtes", &sw));
  EXPECT_FALSE(vsc_decode(good, "vladtestt", &sw));
  EXPECT_FALSE(vsc_decode(good, "mallory", &sw));

  // The intent must be the same asset and the same amount the screens show.
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096",
                                   kBtc, "", "100.000", "hbd"),
                          "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096",
                                   kBtc, "", "1000.000", "hive"),
                          "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096",
                                   kBtc, "", "100.00", "hive"),
                          "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "hive", "btc", "0", "6096", kBtc,
                                   "", "0.000", "hive"),
                          "vladtest", &sw));

  // Unknown assets fall back to the raw JSON screens.
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "btc", "hive", "100000", "6096",
                                   kBtc, "", "100.000", "btc"),
                          "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(vsc_json("vladtest", "hive", "eth", "100000", "6096",
                                   kBtc, "", "100.000", "hive"),
                          "vladtest", &sw));

  // Unknown, repeated, or half a referral.
  EXPECT_FALSE(
      vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096", kBtc,
                          ",\\\"fee_to\\\":\\\"x\\\"", "100.000", "hive"),
                 "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(
      vsc_json("vladtest", "hive", "btc", "100000", "6096", kBtc,
               ",\\\"beneficiary\\\":\\\"a\\\",\\\"beneficiary\\\":\\\"b\\\"",
               "100.000", "hive"),
      "vladtest", &sw));
  EXPECT_FALSE(
      vsc_decode(vsc_json("vladtest", "hive", "btc", "100000", "6096", kBtc,
                          ",\\\"beneficiary\\\":\\\"a\\\"", "100.000", "hive"),
                 "vladtest", &sw));

  // Another contract, another network, another action, a second intent, a
  // renamed key, trailing bytes, or a smuggled quote: none is the template.
  auto replaced = [&](const std::string& from, const std::string& to) {
    std::string j = good;
    size_t at = j.find(from);
    EXPECT_NE(std::string::npos, at) << from;
    return j.replace(at, from.size(), to);
  };
  EXPECT_FALSE(vsc_decode(replaced("Brvi4YZ", "Brvi4YA"), "vladtest", &sw));
  EXPECT_FALSE(
      vsc_decode(replaced("vsc-mainnet", "vsc-testnet"), "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(replaced("execute", "withdraw"), "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(replaced("\"intents\":[{", "\"intents\":[{},{"),
                          "vladtest", &sw));
  EXPECT_FALSE(
      vsc_decode(replaced("\"rc_limit\"", "\"rc_limitx\""), "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(good + " ", "vladtest", &sw));
  EXPECT_FALSE(vsc_decode(replaced(kBtc, "bc1q\\\\\\\"x"), "vladtest", &sw));

  // Every truncation fails closed without reading past the buffer.
  for (size_t n = 0; n < good.size(); n++) {
    std::string cut = good.substr(0, n);
    EXPECT_FALSE(vsc_decode(cut, "vladtest", &sw)) << n;
  }
}

TEST(Hive, VscUnitsFormatWithTheAssetsOwnDecimals) {
  auto fmt = [](const std::string& d, uint8_t dec) {
    HiveSlice s = {reinterpret_cast<const uint8_t*>(d.data()),
                   static_cast<uint16_t>(d.size())};
    char out[32];
    hive_vsc_format_units(&s, dec, out, sizeof(out));
    return std::string(out);
  };
  EXPECT_EQ("100.000", fmt("100000", 3));
  EXPECT_EQ("0.006", fmt("6", 3));
  EXPECT_EQ("0.000", fmt("0", 3));
  EXPECT_EQ("0.00006096", fmt("6096", 8));
  EXPECT_EQ("1.00000000", fmt("100000000", 8));
  EXPECT_EQ("276.198", fmt("276198", 3));
}

TEST(Hive, DisplayPaginationUsesRenderedBodyRows) {
  const std::string payload =
      "%%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%% %%%%%%%%%%%%%%%%";
  ASSERT_GT(calc_str_line(get_body_font(), payload.c_str(), BODY_WIDTH),
            BODY_ROWS);

  std::string reconstructed;
  size_t offset = 0;
  unsigned pages = 0;
  while (offset < payload.size()) {
    size_t take = calc_str_page(get_body_font(), payload.data() + offset,
                                payload.size() - offset, BODY_WIDTH, BODY_ROWS);
    ASSERT_GT(take, 0u);
    const std::string page = payload.substr(offset, take);
    EXPECT_LE(calc_str_line(get_body_font(), page.c_str(), BODY_WIDTH),
              BODY_ROWS);
    reconstructed += page;
    offset += take;
    pages++;
  }

  EXPECT_GT(pages, 1u);
  EXPECT_EQ(payload, reconstructed);
}

// ── Phase-3 op table ────────────────────────────────────────────────────────

// The op that started this: a HIVE->HBD internal-market swap. Every field the
// approval screen shows must survive the parse.
TEST(Hive, LimitOrderCreateRetainsEveryDisplayedField) {
  std::vector<uint8_t> tx = wrap_ops({limit_order_create_op(
      "alice", 42, 1500, "HIVE", 400, "HBD", true, 1700003600)});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  ASSERT_EQ(1, parsed.num_ops);
  const HiveTxOp& op = parsed.ops[0];
  EXPECT_EQ(HIVE_OP_LIMIT_ORDER_CREATE, op.op_type);
  EXPECT_EQ("alice", slice(op.acct, op.acct_len));
  EXPECT_EQ(42u, op.req_id);
  EXPECT_EQ(1700003600u, op.expiration);
  EXPECT_TRUE(op.flag);  // fill_or_kill
  ASSERT_EQ(2, op.n_assets);
  EXPECT_EQ(1500u, hive_assetAmount(op.assets[0]));
  EXPECT_STREQ("HIVE", hive_assetSymbol(op.assets[0]));
  EXPECT_EQ(3, hive_assetPrecision(op.assets[0]));
  EXPECT_EQ(400u, hive_assetAmount(op.assets[1]));
  EXPECT_STREQ("HBD", hive_assetSymbol(op.assets[1]));
  // Trading needs the active key.
  EXPECT_TRUE(parsed.needs_active);
}

TEST(Hive, LimitOrderRejectsDegenerateOrders) {
  HiveParsedTx parsed;

  // A same-symbol pair is a no-op trade on screen but still burns the fill.
  std::vector<uint8_t> same = wrap_ops(
      {limit_order_create_op("alice", 1, 100, "HIVE", 100, "HIVE", false, 1)});
  EXPECT_NE(nullptr, hive_parseOperations(same.data(), same.size(), &parsed));

  std::vector<uint8_t> zero_sell = wrap_ops(
      {limit_order_create_op("alice", 1, 0, "HIVE", 100, "HBD", false, 1)});
  EXPECT_NE(nullptr,
            hive_parseOperations(zero_sell.data(), zero_sell.size(), &parsed));

  std::vector<uint8_t> zero_recv = wrap_ops(
      {limit_order_create_op("alice", 1, 100, "HIVE", 0, "HBD", false, 1)});
  EXPECT_NE(nullptr,
            hive_parseOperations(zero_recv.data(), zero_recv.size(), &parsed));

  // VESTS never trades on the internal market.
  std::vector<uint8_t> vests = wrap_ops({limit_order_vests_op()});
  EXPECT_NE(nullptr, hive_parseOperations(vests.data(), vests.size(), &parsed));
}

TEST(Hive, LimitOrderCancelParses) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_LIMIT_ORDER_CANCEL);
  append_string(op, "alice");
  append_u32_le(op, 42);
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  EXPECT_EQ("alice", slice(parsed.ops[0].acct, parsed.ops[0].acct_len));
  EXPECT_EQ(42u, parsed.ops[0].req_id);
  EXPECT_TRUE(parsed.needs_active);
}

// The asset validator is what stops a host from moving the decimal point or
// swapping a ~2000x-more-valuable symbol behind an identical-looking number.
TEST(Hive, AssetValidatorPinsSymbolAndPrecision) {
  HiveParsedTx parsed;

  std::vector<uint8_t> ok = wrap_ops({power_up_op(1000, 3, "HIVE")});
  EXPECT_EQ(nullptr, hive_parseOperations(ok.data(), ok.size(), &parsed));

  // transfer_to_vesting is HIVE-only; HBD and VESTS are out of the whitelist.
  std::vector<uint8_t> hbd = wrap_ops({power_up_op(1000, 3, "HBD")});
  EXPECT_NE(nullptr, hive_parseOperations(hbd.data(), hbd.size(), &parsed));
  std::vector<uint8_t> vests = wrap_ops({power_up_op(1000, 6, "VESTS")});
  EXPECT_NE(nullptr, hive_parseOperations(vests.data(), vests.size(), &parsed));

  // Right symbol, wrong precision: 1000 would render as 0.001 vs 1.000.
  std::vector<uint8_t> prec = wrap_ops({power_up_op(1000, 6, "HIVE")});
  EXPECT_NE(nullptr, hive_parseOperations(prec.data(), prec.size(), &parsed));

  // A negative int64 would print as an enormous positive number.
  std::vector<uint8_t> negative = wrap_ops({power_up_op(-1000, 3, "HIVE")});
  EXPECT_NE(nullptr,
            hive_parseOperations(negative.data(), negative.size(), &parsed));

  // Unknown symbol, and a longer symbol sharing an accepted prefix.
  std::vector<uint8_t> unknown = wrap_ops({power_up_op(1000, 3, "SBD")});
  EXPECT_NE(nullptr,
            hive_parseOperations(unknown.data(), unknown.size(), &parsed));
  std::vector<uint8_t> prefixed = wrap_ops({power_up_op(1000, 3, "HIVEX")});
  EXPECT_NE(nullptr,
            hive_parseOperations(prefixed.data(), prefixed.size(), &parsed));
}

// Zero is a real instruction for some ops and nonsense for others; the parser
// must not apply one blanket rule.
TEST(Hive, ZeroAmountSemanticsDifferPerOp) {
  HiveParsedTx parsed;

  // Zero HIVE power-up: nothing to do, reject.
  std::vector<uint8_t> power_up = wrap_ops({power_up_op(0, 3, "HIVE")});
  EXPECT_NE(nullptr,
            hive_parseOperations(power_up.data(), power_up.size(), &parsed));

  // Zero VESTS withdraw_vesting: cancels an in-progress power-down, accept.
  std::vector<uint8_t> stop_pd;
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_WITHDRAW_VESTING);
    append_string(op, "alice");
    append_asset(op, 0, 6, "VESTS");
    stop_pd = wrap_ops({op});
  }
  EXPECT_EQ(nullptr,
            hive_parseOperations(stop_pd.data(), stop_pd.size(), &parsed));

  // Zero VESTS delegation: removes an existing delegation, accept.
  std::vector<uint8_t> undelegate;
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_DELEGATE_VESTING_SHARES);
    append_string(op, "alice");
    append_string(op, "bob");
    append_asset(op, 0, 6, "VESTS");
    undelegate = wrap_ops({op});
  }
  EXPECT_EQ(nullptr, hive_parseOperations(undelegate.data(), undelegate.size(),
                                          &parsed));

  // claim_reward_balance with all three at zero: nothing to claim, reject.
  std::vector<uint8_t> empty_claim;
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_CLAIM_REWARD_BALANCE);
    append_string(op, "alice");
    append_asset(op, 0, 3, "HIVE");
    append_asset(op, 0, 3, "HBD");
    append_asset(op, 0, 6, "VESTS");
    empty_claim = wrap_ops({op});
  }
  EXPECT_NE(nullptr, hive_parseOperations(empty_claim.data(),
                                          empty_claim.size(), &parsed));
}

TEST(Hive, ClaimRewardBalanceKeepsAssetOrder) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_CLAIM_REWARD_BALANCE);
  append_string(op, "alice");
  append_asset(op, 1234, 3, "HIVE");
  append_asset(op, 5678, 3, "HBD");
  append_asset(op, 90123456, 6, "VESTS");
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  ASSERT_EQ(3, parsed.ops[0].n_assets);
  EXPECT_EQ(1234u, hive_assetAmount(parsed.ops[0].assets[0]));
  EXPECT_STREQ("HIVE", hive_assetSymbol(parsed.ops[0].assets[0]));
  EXPECT_EQ(5678u, hive_assetAmount(parsed.ops[0].assets[1]));
  EXPECT_STREQ("HBD", hive_assetSymbol(parsed.ops[0].assets[1]));
  EXPECT_EQ(90123456u, hive_assetAmount(parsed.ops[0].assets[2]));
  EXPECT_STREQ("VESTS", hive_assetSymbol(parsed.ops[0].assets[2]));
  // Claiming rewards is a posting-tier action.
  EXPECT_FALSE(parsed.needs_active);
}

// SECURITY: comment_options redirects a post's payout. Detached from its
// comment it could retarget a post the user published earlier and is not
// reviewing on screen.
TEST(Hive, CommentOptionsMustBindToItsComment) {
  HiveParsedTx parsed;

  std::vector<uint8_t> alone =
      wrap_ops({comment_options_op("alice", "my-post", {})});
  EXPECT_NE(nullptr, hive_parseOperations(alone.data(), alone.size(), &parsed));

  std::vector<uint8_t> wrong_permlink =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "other-post", {})});
  EXPECT_NE(nullptr, hive_parseOperations(wrong_permlink.data(),
                                          wrong_permlink.size(), &parsed));

  std::vector<uint8_t> wrong_author =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("mallory", "my-post", {})});
  EXPECT_NE(nullptr, hive_parseOperations(wrong_author.data(),
                                          wrong_author.size(), &parsed));

  std::vector<uint8_t> ok =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "my-post", {})});
  ASSERT_EQ(nullptr, hive_parseOperations(ok.data(), ok.size(), &parsed));
  EXPECT_EQ(2, parsed.num_ops);
  EXPECT_EQ(10000, parsed.ops[1].weight);  // percent_hbd
  EXPECT_FALSE(parsed.needs_active);
}

TEST(Hive, CommentOptionsBeneficiaryRules) {
  HiveParsedTx parsed;

  std::vector<uint8_t> ok =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "my-post",
                                   {{"aaron", 1000}, {"zoe", 500}})});
  ASSERT_EQ(nullptr, hive_parseOperations(ok.data(), ok.size(), &parsed));
  ASSERT_EQ(2, parsed.ops[1].n_benef);
  EXPECT_EQ("aaron", slice(parsed.ops[1].benef_acct[0],
                           parsed.ops[1].benef_acct_len[0]));
  EXPECT_EQ(1000, parsed.ops[1].benef_weight[0]);
  EXPECT_EQ("zoe", slice(parsed.ops[1].benef_acct[1],
                         parsed.ops[1].benef_acct_len[1]));

  // hived requires strictly ascending names; unsorted is rejected on-chain.
  std::vector<uint8_t> unsorted =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "my-post",
                                   {{"zoe", 500}, {"aaron", 1000}})});
  EXPECT_NE(nullptr,
            hive_parseOperations(unsorted.data(), unsorted.size(), &parsed));

  // Duplicates are the same violation.
  std::vector<uint8_t> duped =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "my-post",
                                   {{"aaron", 500}, {"aaron", 500}})});
  EXPECT_NE(nullptr, hive_parseOperations(duped.data(), duped.size(), &parsed));

  // Weights may not add up to more than 100%.
  std::vector<uint8_t> overweight =
      wrap_ops({comment_op("alice", "my-post"),
                comment_options_op("alice", "my-post",
                                   {{"aaron", 6000}, {"zoe", 5000}})});
  EXPECT_NE(nullptr, hive_parseOperations(overweight.data(), overweight.size(),
                                          &parsed));
}

// SECURITY: account_update2 can rotate account keys. Only the profile-metadata
// form is in the table — the op-9/10 exclusion applied field-level.
TEST(Hive, AccountUpdate2RejectsAuthorityChanges) {
  HiveParsedTx parsed;

  std::vector<uint8_t> authority =
      wrap_ops({account_update2_op("{\"profile\":{}}", "", true)});
  EXPECT_NE(nullptr,
            hive_parseOperations(authority.data(), authority.size(), &parsed));

  std::vector<uint8_t> empty = wrap_ops({account_update2_op("", "", false)});
  EXPECT_NE(nullptr, hive_parseOperations(empty.data(), empty.size(), &parsed));

  // json_metadata is an active-key field.
  std::vector<uint8_t> active =
      wrap_ops({account_update2_op("{\"profile\":{}}", "", false)});
  ASSERT_EQ(nullptr,
            hive_parseOperations(active.data(), active.size(), &parsed));
  EXPECT_TRUE(parsed.needs_active);

  // posting_json_metadata alone stays on the posting tier.
  std::vector<uint8_t> posting =
      wrap_ops({account_update2_op("", "{\"profile\":{}}", false)});
  ASSERT_EQ(nullptr,
            hive_parseOperations(posting.data(), posting.size(), &parsed));
  EXPECT_FALSE(parsed.needs_active);
}

TEST(Hive, SavingsWithdrawRetainsDisplayedFields) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_TRANSFER_FROM_SAVINGS);
  append_string(op, "alice");
  append_u32_le(op, 7);
  append_string(op, "bob");
  append_asset(op, 2500, 3, "HBD");
  append_string(op, "rent");
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  // request_id sits BETWEEN from and to on the wire — the easiest field-order
  // bug to make in this op, and the one that would swap displayed accounts.
  EXPECT_EQ("alice", slice(parsed.ops[0].acct, parsed.ops[0].acct_len));
  EXPECT_EQ(7u, parsed.ops[0].req_id);
  EXPECT_EQ("bob", slice(parsed.ops[0].target, parsed.ops[0].target_len));
  EXPECT_EQ("rent", slice(parsed.ops[0].detail, parsed.ops[0].detail_len));
  EXPECT_EQ(2500u, hive_assetAmount(parsed.ops[0].assets[0]));
  EXPECT_TRUE(parsed.needs_active);
}

TEST(Hive, SavingsDepositRetainsDisplayedFields) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_TRANSFER_TO_SAVINGS);
  append_string(op, "alice");
  append_string(op, "bob");
  append_asset(op, 1500, 3, "HIVE");
  append_string(op, "");
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  EXPECT_EQ("alice", slice(parsed.ops[0].acct, parsed.ops[0].acct_len));
  EXPECT_EQ("bob", slice(parsed.ops[0].target, parsed.ops[0].target_len));
  EXPECT_EQ(0, parsed.ops[0].detail_len);  // empty memo is legal
  EXPECT_EQ(1500u, hive_assetAmount(parsed.ops[0].assets[0]));
}

// An empty `to` means "power up to self" on Hive, not a malformed field.
TEST(Hive, PowerUpAcceptsEmptyDestination) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_TRANSFER_TO_VESTING);
  append_string(op, "alice");
  append_string(op, "");
  append_asset(op, 1000, 3, "HIVE");
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  EXPECT_EQ(0, parsed.ops[0].target_len);
}

// Truncating any op body by one byte must be refused, never partially parsed:
// the signature covers the whole buffer, so a short read would mean signing
// bytes the device never looked at.
TEST(Hive, TruncatedOpBodiesRejected) {
  std::vector<std::vector<uint8_t>> bodies;
  bodies.push_back(
      limit_order_create_op("alice", 1, 100, "HIVE", 50, "HBD", false, 9));
  bodies.push_back(power_up_op(1000, 3, "HIVE"));
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_CLAIM_REWARD_BALANCE);
    append_string(op, "alice");
    append_asset(op, 1, 3, "HIVE");
    append_asset(op, 1, 3, "HBD");
    append_asset(op, 1, 6, "VESTS");
    bodies.push_back(op);
  }
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_TRANSFER_FROM_SAVINGS);
    append_string(op, "alice");
    append_u32_le(op, 7);
    append_string(op, "bob");
    append_asset(op, 2500, 3, "HBD");
    append_string(op, "memo");
    bodies.push_back(op);
  }

  HiveParsedTx parsed;
  for (const std::vector<uint8_t>& body : bodies) {
    ASSERT_EQ(nullptr, hive_parseOperations(wrap_ops({body}).data(),
                                            wrap_ops({body}).size(), &parsed));
    for (size_t cut = 1; cut < body.size(); cut++) {
      std::vector<uint8_t> truncated(body.begin(), body.end() - cut);
      std::vector<uint8_t> tx = wrap_ops({truncated});
      EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed))
          << "op type " << (unsigned)body[0] << " truncated by " << cut;
    }
  }
}

TEST(Hive, CommentOptionsExtensionShapeRejected) {
  HiveParsedTx parsed;
  const std::vector<uint8_t> comment = comment_op("alice", "my-post");

  // More than one extension could split beneficiaries past a per-extension cap.
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_COMMENT_OPTIONS);
    append_string(op, "alice");
    append_string(op, "my-post");
    append_asset(op, 1000000, 3, "HBD");
    append_u16_le(op, 10000);
    op.push_back(1);
    op.push_back(1);
    append_varint(op, 2);
    std::vector<uint8_t> tx = wrap_ops({comment, op});
    EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  }
  // Only comment_payout_beneficiaries (tag 0) is in the table.
  {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_COMMENT_OPTIONS);
    append_string(op, "alice");
    append_string(op, "my-post");
    append_asset(op, 1000000, 3, "HBD");
    append_u16_le(op, 10000);
    op.push_back(1);
    op.push_back(1);
    append_varint(op, 1);
    append_varint(op, 1);  // tag != 0
    std::vector<uint8_t> tx = wrap_ops({comment, op});
    EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  }
  // Zero beneficiaries in a present extension is malformed, not "none".
  {
    std::vector<uint8_t> tx =
        wrap_ops({comment, comment_options_op("alice", "my-post", {})});
    ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_COMMENT_OPTIONS);
    append_string(op, "alice");
    append_string(op, "my-post");
    append_asset(op, 1000000, 3, "HBD");
    append_u16_le(op, 10000);
    op.push_back(1);
    op.push_back(1);
    append_varint(op, 1);
    append_varint(op, 0);
    append_varint(op, 0);  // n_benef = 0
    std::vector<uint8_t> bad = wrap_ops({comment, op});
    EXPECT_NE(nullptr, hive_parseOperations(bad.data(), bad.size(), &parsed));
  }
}

TEST(Hive, AccountUpdate2RejectsNonEmptyExtensions) {
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_ACCOUNT_UPDATE2);
  append_string(op, "alice");
  for (int i = 0; i < 4; i++) op.push_back(0);
  append_string(op, "{\"profile\":{}}");
  append_string(op, "");
  append_varint(op, 1);  // extensions must be empty
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
}

// Graphene bools are one byte; anything but 0/1 is a host serializer bug.
TEST(Hive, RejectsNonCanonicalBool) {
  // limit_order_create's fill_or_kill byte, set to 2.
  std::vector<uint8_t> op;
  append_varint(op, HIVE_OP_LIMIT_ORDER_CREATE);
  append_string(op, "alice");
  append_u32_le(op, 1);
  append_asset(op, 100, 3, "HIVE");
  append_asset(op, 50, 3, "HBD");
  op.push_back(2);
  append_u32_le(op, 9);
  std::vector<uint8_t> tx = wrap_ops({op});

  HiveParsedTx parsed;
  EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
}

TEST(Hive, MixedTierOpsRejected) {
  // vote is posting-tier, convert is active-tier; one signature cannot
  // satisfy both post-HF28.
  std::vector<uint8_t> vote;
  append_varint(vote, HIVE_OP_VOTE);
  append_string(vote, "alice");
  append_string(vote, "bob");
  append_string(vote, "a-post");
  append_u16_le(vote, 10000);

  std::vector<uint8_t> convert;
  append_varint(convert, HIVE_OP_CONVERT);
  append_string(convert, "alice");
  append_u32_le(convert, 1);
  append_asset(convert, 1000, 3, "HBD");

  std::vector<uint8_t> tx = wrap_ops({vote, convert});
  HiveParsedTx parsed;
  EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
}

TEST(Hive, ExcludedAndUnknownOpsStillRejected) {
  HiveParsedTx parsed;

  // Ops 2/9/10 keep their dedicated message types — never fold them in.
  for (uint32_t excluded : {static_cast<uint32_t>(HIVE_OP_TRANSFER),
                            static_cast<uint32_t>(HIVE_OP_ACCOUNT_CREATE),
                            static_cast<uint32_t>(HIVE_OP_ACCOUNT_UPDATE)}) {
    std::vector<uint8_t> op;
    append_varint(op, excluded);
    append_string(op, "alice");
    std::vector<uint8_t> tx = wrap_ops({op});
    EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  }

  // Anything outside the table is refused; there is no blind-sign fallback.
  // 49 = recurrent_transfer, a real op deliberately not in the table.
  std::vector<uint8_t> unknown;
  append_varint(unknown, 49);
  append_string(unknown, "alice");
  std::vector<uint8_t> tx = wrap_ops({unknown});
  EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
}

// Trailing bytes after a well-formed op must not be silently accepted: the
// signature covers them, so what the device displays would be a subset of
// what it signs.
TEST(Hive, TrailingBytesRejected) {
  std::vector<uint8_t> tx = wrap_ops(
      {limit_order_create_op("alice", 1, 100, "HIVE", 50, "HBD", false, 1)});
  tx.push_back(0xff);

  HiveParsedTx parsed;
  EXPECT_NE(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
}

// ---------------------------------------------------------------------------
// Golden vectors produced by hived itself:
//
//   curl -X POST https://api.hive.blog -H 'Content-Type: application/json' \
//     -d '{"jsonrpc":"2.0","method":"condenser_api.get_transaction_hex",
//          "params":[<tx>],"id":1}'
//
// These exist because our serializer and this parser were byte-exact mirrors
// of EACH OTHER while both disagreed with the chain: we wrote "HIVE"/"HBD"
// where hived writes "STEEM"/"SBD". Two wrongs cancelled and every test
// passed, but the device signed bytes hived could not validate — it reported
// "missing required active authority", because signature recovery over
// different bytes yields a key in no authority. A vector the chain generated
// is the only kind that can catch that class of bug.
// ---------------------------------------------------------------------------

std::vector<uint8_t> from_hex(const std::string& hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(
        static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

// Header shared by both vectors below: ref_block_num 4660 / prefix 0xdeadbeef
// (0/0 for the second) and expiration 2021-01-14T02:19:44.
//
// get_transaction_hex serializes a full transaction, so its output ends with a
// varint count of the `signatures` array. The device is handed the digest
// preimage, which stops after the extensions varint — so the trailing "00"
// from hived's hex is dropped in the goldens below. Everything before it must
// match byte for byte.
TEST(Hive, SerializationMatchesHivedLimitOrderCreate) {
  const std::string golden =
      "3412efbeadde40aaff5f010505616c6963652a000000dc05000000000000035354"
      "45454d00009001000000000000035342440000000001b0f5536500";

  std::vector<uint8_t> tx;
  append_u16_le(tx, 4660);
  append_u32_le(tx, 0xdeadbeef);
  append_u32_le(tx, 0x5fffaa40);
  append_varint(tx, 1);
  std::vector<uint8_t> op = limit_order_create_op("alice", 42, 1500, "HIVE",
                                                  400, "HBD", true, 0x6553f5b0);
  tx.insert(tx.end(), op.begin(), op.end());
  append_varint(tx, 0);  // extensions

  EXPECT_EQ(from_hex(golden), tx);

  // and the parser accepts what the chain produces
  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  EXPECT_STREQ("HIVE", hive_assetSymbol(parsed.ops[0].assets[0]));
  EXPECT_STREQ("HBD", hive_assetSymbol(parsed.ops[0].assets[1]));
}

TEST(Hive, SerializationMatchesHivedClaimRewardBalance) {
  const std::string golden =
      "00000000000040aaff5f012705616c696365e8030000000000000353544545"
      "4d0000d0070000000000000353424400000000c0c62d0000000000065645535453"
      "000000";

  std::vector<uint8_t> tx;
  append_u16_le(tx, 0);
  append_u32_le(tx, 0);
  append_u32_le(tx, 0x5fffaa40);
  append_varint(tx, 1);
  append_varint(tx, HIVE_OP_CLAIM_REWARD_BALANCE);
  append_string(tx, "alice");
  append_asset(tx, 1000, 3, "HIVE");
  append_asset(tx, 2000, 3, "HBD");
  append_asset(tx, 3000000, 6, "VESTS");
  append_varint(tx, 0);  // extensions

  EXPECT_EQ(from_hex(golden), tx);

  HiveParsedTx parsed;
  ASSERT_EQ(nullptr, hive_parseOperations(tx.data(), tx.size(), &parsed));
  EXPECT_STREQ("VESTS", hive_assetSymbol(parsed.ops[0].assets[2]));
}

// ---------------------------------------------------------------------------
// HiveSignTx / HiveSignAccountCreate — the dedicated message paths.
//
// hive_parseOperations() permanently refuses ops 2 and 9, so these messages
// are the ONLY way the device signs a transfer or an account_create, and they
// were the only asset paths with no symbol table: the host's display spelling
// was copied straight into the signed bytes. The expected vectors below are
// built with the same append_asset() the two hived goldens above pin byte for
// byte, so the wire spelling comes from the side the chain agrees with rather
// than from the serializer under test.
// ---------------------------------------------------------------------------

// The transfer serializer is only reachable through hive_signTx(), which
// emits nothing unless the signature succeeds — so the fixture needs a node
// that can actually sign.
HDNode hive_test_node() {
  HDNode node = {};
  node.curve = &secp256k1_info;
  std::memset(node.private_key, 0x11, sizeof(node.private_key));
  hdnode_fill_public_key(&node);
  return node;
}

// 1.000 of the default asset from @alice to @bob, no memo.
HiveSignTx hive_test_transfer() {
  HiveSignTx msg = {};
  msg.has_ref_block_num = true;
  msg.ref_block_num = 4660;
  msg.has_ref_block_prefix = true;
  msg.ref_block_prefix = 0xdeadbeef;
  msg.has_expiration = true;
  msg.expiration = 0x5fffaa40;
  msg.has_from = true;
  std::strcpy(msg.from, "alice");
  msg.has_to = true;
  std::strcpy(msg.to, "bob");
  msg.has_amount = true;
  msg.amount = 1000;
  return msg;
}

TEST(Hive, TransferSignsTheWireAssetSymbol) {
  std::vector<uint8_t> expected;
  append_u16_le(expected, 4660);
  append_u32_le(expected, 0xdeadbeef);
  append_u32_le(expected, 0x5fffaa40);
  append_varint(expected, 1);
  append_varint(expected, HIVE_OP_TRANSFER);
  append_string(expected, "alice");
  append_string(expected, "bob");
  append_asset(expected, 1000, 3, "HIVE");  // hived writes "STEEM"
  append_string(expected, "");              // memo
  append_varint(expected, 0);               // extensions

  HDNode node = hive_test_node();
  HiveSignTx msg = hive_test_transfer();  // asset_symbol absent -> HIVE
  HiveSignedTx resp = {};
  hive_signTx(&node, &msg, &resp);

  ASSERT_TRUE(resp.has_serialized_tx);
  const std::vector<uint8_t> actual(
      resp.serialized_tx.bytes,
      resp.serialized_tx.bytes + resp.serialized_tx.size);
  EXPECT_EQ(expected, actual);

  // Stated separately because this is the failure mode, not a byte diff: a
  // transfer carrying the display spelling recovers a key in no authority and
  // hived rejects the broadcast as "missing required active authority".
  const std::string bytes(actual.begin(), actual.end());
  EXPECT_NE(std::string::npos, bytes.find("STEEM"));
  EXPECT_EQ(std::string::npos, bytes.find("HIVE"));
}

TEST(Hive, TransferAssetMapsBothSpellingsAndPinsPrecision) {
  const char* wire = nullptr;
  const char* display = nullptr;
  uint8_t precision = 0;

  for (const char* spelling : {"HIVE", "STEEM"}) {
    HiveSignTx msg = hive_test_transfer();
    msg.has_asset_symbol = true;
    std::strcpy(msg.asset_symbol, spelling);
    ASSERT_TRUE(hive_transferAsset(&msg, &wire, &display, &precision))
        << spelling;
    EXPECT_STREQ("STEEM", wire);
    EXPECT_STREQ("HIVE", display);
    EXPECT_EQ(HIVE_DECIMALS, precision);
  }

  for (const char* spelling : {"HBD", "SBD"}) {
    HiveSignTx msg = hive_test_transfer();
    msg.has_asset_symbol = true;
    std::strcpy(msg.asset_symbol, spelling);
    ASSERT_TRUE(hive_transferAsset(&msg, &wire, &display, &precision))
        << spelling;
    EXPECT_STREQ("SBD", wire);
    EXPECT_STREQ("HBD", display);
    EXPECT_EQ(HIVE_DECIMALS, precision);
  }
}

TEST(Hive, TransferRejectsUnknownSymbolsAndUnpinnedPrecision) {
  const char* wire = nullptr;
  const char* display = nullptr;
  uint8_t precision = 0;

  // VESTS is a real Hive asset with a real precision that the transfer op
  // still cannot move; the rest are near-misses of the two it can.
  for (const char* spelling : {"VESTS", "HIVEX", "hive", "STEEMX", ""}) {
    HiveSignTx msg = hive_test_transfer();
    msg.has_asset_symbol = true;
    std::strcpy(msg.asset_symbol, spelling);
    EXPECT_FALSE(hive_transferAsset(&msg, &wire, &display, &precision))
        << spelling;
  }

  // Anything but the pinned 3 moves the decimal point on the confirmation
  // screen relative to the one hived applies. 256 is the aliasing case: it
  // narrowed to 0 behind the old `prec > 18` guard and was signed as 0.
  for (uint32_t decimals : {0u, 6u, 19u, 256u}) {
    HiveSignTx msg = hive_test_transfer();
    msg.has_decimals = true;
    msg.decimals = decimals;
    EXPECT_FALSE(hive_transferAsset(&msg, &wire, &display, &precision))
        << decimals;
  }

  // A refused asset must produce NO signature rather than one over fallback
  // bytes the user never saw.
  HDNode node = hive_test_node();
  HiveSignTx msg = hive_test_transfer();
  msg.has_asset_symbol = true;
  std::strcpy(msg.asset_symbol, "VESTS");
  HiveSignedTx resp = {};
  hive_signTx(&node, &msg, &resp);
  EXPECT_FALSE(resp.has_signature);
  EXPECT_FALSE(resp.has_serialized_tx);
}

TEST(Hive, AccountCreateFeeUsesTheWireAssetSymbol) {
  HDNode node = hive_test_node();

  HiveSignAccountCreate msg = {};
  msg.has_ref_block_num = true;
  msg.ref_block_num = 4660;
  msg.has_ref_block_prefix = true;
  msg.ref_block_prefix = 0xdeadbeef;
  msg.has_expiration = true;
  msg.expiration = 0x5fffaa40;
  msg.has_creator = true;
  std::strcpy(msg.creator, "alice");
  msg.has_new_account_name = true;
  std::strcpy(msg.new_account_name, "bob");

  uint8_t role_key[33] = {0};
  role_key[0] = 0x02;
  HiveSignedAccountCreate resp = {};
  hive_signAccountCreate(&node, &msg, role_key, role_key, role_key, role_key,
                         &resp);

  ASSERT_TRUE(resp.has_serialized_tx);
  // The fee is the first field of the op: 2 + 4 + 4 header bytes, then the
  // op-count and op-type varints (op 9 is one byte).
  const size_t fee_offset = 12;
  ASSERT_GE(resp.serialized_tx.size, fee_offset + HIVE_ASSET_LEN);

  std::vector<uint8_t> expected_fee;
  append_asset(expected_fee, 3000, 3, "HIVE");  // default fee, wire "STEEM"
  const std::vector<uint8_t> actual_fee(
      resp.serialized_tx.bytes + fee_offset,
      resp.serialized_tx.bytes + fee_offset + HIVE_ASSET_LEN);
  EXPECT_EQ(expected_fee, actual_fee);
}

// ── Handler screens ─────────────────────────────────────────────────────────
// These drive the real fsm handlers and capture every confirm screen, so the
// wording a user approves (and that Desktop mirrors) is pinned exactly.

bool kkconfirm_preload(int, int);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
std::vector<std::string> kkconfirm_captured_titles(void);
void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);

namespace {

class HiveScreens : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = nullptr;
  std::vector<std::string> screens, titles;

  void SetUp() override {
    previous = emulator_flash_base;
    emulator_flash_base = flash.data();
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    storage_init();
    LoadDevice load = {};
    load.has_mnemonic = true;
    strcpy(load.mnemonic, "all all all all all all all all all all all all");
    storage_loadDevice(&load);
  }
  void TearDown() override {
    kkconfirm_drain();
    storage_wipe();
    storage_reset();
    emulator_flash_base = previous;
  }

  // Approve exactly `n` screens; any other count fails the drain check.
  template <typename Run>
  void approve(int n, Run run) {
    ASSERT_TRUE(kkconfirm_preload(n, 0));
    kkconfirm_capture_start();
    fsm_test_clearLastFailure();
    run();
    screens = kkconfirm_capture_finish();
    titles = kkconfirm_captured_titles();
    EXPECT_EQ(0, fsm_test_lastFailureCode()) << fsm_test_lastFailureMessage();
    EXPECT_EQ(0, kkconfirm_drain()) << "screen count differs from " << n;
  }

  // Accept `yes` screens, then refuse the next one. The handler must stop
  // right there: ActionCancelled, no further screen, and nothing written but
  // ButtonRequests and that Failure (so no signed response).
  template <typename Run>
  void refuse_after(int yes, Run run) {
    ASSERT_TRUE(kkconfirm_preload(yes, 1));
    std::vector<MessageType> written;
    kk_test_set_message_hook(
        [&](MessageType id, const void*) { written.push_back(id); });
    kkconfirm_capture_start();
    fsm_test_clearLastFailure();
    run();
    kk_test_set_message_hook({});
    screens = kkconfirm_capture_finish();
    titles = kkconfirm_captured_titles();
    EXPECT_EQ(FailureType_Failure_ActionCancelled, fsm_test_lastFailureCode());
    EXPECT_EQ((size_t)yes + 1, screens.size()) << "shown after the refusal";
    EXPECT_EQ(0, kkconfirm_drain()) << "screen count differs from " << yes + 1;
    for (MessageType id : written)
      EXPECT_TRUE(id == MessageType_MessageType_ButtonRequest ||
                  id == MessageType_MessageType_Failure)
          << "wrote message type " << id;
  }

  static HiveSignAccountUpdate account_update(uint32_t account) {
    HiveSignAccountUpdate msg = {};
    const uint32_t path[5] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK,
                              HIVE_ROLE_OWNER, 0x80000000u | account,
                              0x80000000u};
    msg.address_n_count = 5;
    memcpy(msg.address_n, path, sizeof(path));
    msg.has_account = true;
    strcpy(msg.account, "alice");
    msg.has_ref_block_num = msg.has_ref_block_prefix = msg.has_expiration =
        true;
    msg.ref_block_num = 1;
    msg.ref_block_prefix = 2;
    msg.expiration = 3;
    return msg;
  }

  void sign_ops(const std::vector<uint8_t>& tx, uint32_t role, uint32_t account,
                const uint8_t* chain_id = nullptr) {
    static HiveSignOperations msg;
    msg = {};
    const uint32_t path[5] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK, role,
                              0x80000000u | account, 0x80000000u};
    msg.address_n_count = 5;
    memcpy(msg.address_n, path, sizeof(path));
    if (chain_id) {
      msg.has_chain_id = true;
      msg.chain_id.size = HIVE_CHAIN_ID_LEN;
      memcpy(msg.chain_id.bytes, chain_id, HIVE_CHAIN_ID_LEN);
    }
    msg.has_serialized_tx = true;
    msg.serialized_tx.size = tx.size();
    memcpy(msg.serialized_tx.bytes, tx.data(), tx.size());
    fsm_msgHiveSignOperations(&msg);
  }

  int count(const std::string& title) const {
    int n = 0;
    for (const auto& t : titles) n += t == title;
    return n;
  }
  std::string body(const std::string& title) const {
    for (size_t i = 0; i < titles.size(); i++)
      if (titles[i] == title) return screens[i];
    return "<no screen titled " + title + ">";
  }
};

std::vector<uint8_t> savings_op(uint32_t type, const std::string& from,
                                const std::string& to) {
  std::vector<uint8_t> op;
  append_varint(op, type);
  append_string(op, from);
  if (type == HIVE_OP_TRANSFER_FROM_SAVINGS) append_u32_le(op, 7);
  append_string(op, to);
  append_asset(op, 1500, 3, "HBD");
  append_string(op, "");
  return op;
}

}  // namespace

// F9-1: account_update installs single-key owner/active/posting authorities
// and a new memo key, dropping every app grant and co-signer. The screens
// must say all of that and name the KeepKey account whose keys go in.
TEST_F(HiveScreens, AccountUpdateSaysEveryKeyAndGrantIsReplaced) {
  HDNode root = {};
  ASSERT_TRUE(storage_getRootNode(SECP256K1_NAME, true, &root));
  char keys[4][64];
  ASSERT_TRUE(hive_getPublicKeys(&root, 3, keys[0], 64, keys[1], 64, keys[2],
                                 64, keys[3], 64));
  memzero(&root, sizeof(root));

  HiveSignAccountUpdate msg = account_update(3);
  approve(3, [&] { fsm_msgHiveSignAccountUpdate(&msg); });
  const std::vector<std::string> expected = {
      "Replace ALL keys of @alice with KeepKey account 3 keys?",
      "Owner, active, posting and memo keys are replaced. All app grants and "
      "other keys are removed.",
      keys[0]};
  EXPECT_EQ(expected, screens);
  const std::vector<std::string> expected_titles = {
      "Update Hive Account", "Update Hive Account", "Owner Key"};
  EXPECT_EQ(expected_titles, titles);
}

// F9-1: each warning screen gates signing. Refusing either one cancels
// before the owner-key screen and nothing is signed.
TEST_F(HiveScreens, AccountUpdateRefusedWarningSignsNothing) {
  for (int yes : {0, 1}) {
    SCOPED_TRACE(yes);
    HiveSignAccountUpdate msg = account_update(3);
    refuse_after(yes, [&] { fsm_msgHiveSignAccountUpdate(&msg); });
    EXPECT_EQ(0, count("Owner Key"));
  }
  // Control: the refused screen is the second warning, not the owner key.
  EXPECT_EQ(
      "Owner, active, posting and memo keys are replaced. All app "
      "grants and other keys are removed.",
      screens.back());
}

// F9-5: a comment op with an existing permlink edits that post, so the
// screen cannot promise a new one.
TEST_F(HiveScreens, TopLevelCommentSaysCreateOrEdit) {
  approve(7, [&] {
    sign_ops(wrap_ops({comment_op("alice", "perm")}), HIVE_ROLE_POSTING, 0);
  });
  EXPECT_EQ("Create or edit post by @alice?", body("Post"));
}

TEST_F(HiveScreens, ConversionShowsAmountAccountAndRequest) {
  std::vector<uint8_t> op{HIVE_OP_CONVERT};
  append_string(op, "alice");
  append_u32_le(op, 42);
  append_asset(op, 1234, 3, "HBD");
  approve(2, [&] { sign_ops(wrap_ops({op}), HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ("Convert 1.234 HBD\nto HIVE for @alice\n(#42)", body("Convert"));
}
TEST_F(HiveScreens, PayoutBeneficiariesShowTheirShares) {
  approve(12, [&] {
    sign_ops(wrap_ops({comment_op("alice", "my-post"),
                       comment_options_op("alice", "my-post",
                                          {{"aaron", 1000}, {"zoe", 500}})}),
             HIVE_ROLE_POSTING, 0);
  });
  EXPECT_EQ("@alice\nMax 1000 HBD\nHBD half kept 100.00%", body("Payout Options"));
  EXPECT_EQ("Upvotes: disabled\nCuration: allowed", screens.at(7));
  ASSERT_EQ(2, count("Payout Beneficiary"));
  EXPECT_EQ("1/2: @aaron\ngets 10.00%", body("Payout Beneficiary"));
  EXPECT_EQ("Payout Beneficiary", titles.at(9));
  EXPECT_EQ("2/2: @zoe\ngets 5.00%", screens.at(9));
}

// F9-6: savings with to != from pays another account. A warning names the
// full recipient; a transfer within one's own savings gets no warning.
TEST_F(HiveScreens, SavingsToAnotherAccountIsWarned) {
  for (uint32_t type : {(uint32_t)HIVE_OP_TRANSFER_TO_SAVINGS,
                        (uint32_t)HIVE_OP_TRANSFER_FROM_SAVINGS}) {
    SCOPED_TRACE(type);
    approve(3, [&] {
      sign_ops(wrap_ops({savings_op(type, "alice", "bobbybobbybobby1")}),
               HIVE_ROLE_ACTIVE, 0);
    });
    EXPECT_EQ("1.5 HBD\nfrom @alice\nto @bobbybobbybobby1",
              body(type == HIVE_OP_TRANSFER_TO_SAVINGS ? "Savings Deposit"
                                                       : "Savings Withdraw"));
    EXPECT_EQ(1, count("To Another Account"));
    EXPECT_EQ("Funds go to @bobbybobbybobby1,\nnot to @alice.",
              body("To Another Account"));

    approve(2, [&] {
      sign_ops(wrap_ops({savings_op(type, "alice", "alice")}), HIVE_ROLE_ACTIVE,
               0);
    });
    EXPECT_EQ(0, count("To Another Account"));

    // A recipient that only shares a prefix is another account.
    approve(3, [&] {
      sign_ops(wrap_ops({savings_op(type, "alice", "alice1")}),
               HIVE_ROLE_ACTIVE, 0);
    });
    EXPECT_EQ("Funds go to @alice1,\nnot to @alice.",
              body("To Another Account"));
  }
}

// F9-6: refusing "To Another Account" cancels; the transaction is never
// offered for signing.
TEST_F(HiveScreens, SavingsToAnotherAccountRefusedSignsNothing) {
  for (uint32_t type : {(uint32_t)HIVE_OP_TRANSFER_TO_SAVINGS,
                        (uint32_t)HIVE_OP_TRANSFER_FROM_SAVINGS}) {
    SCOPED_TRACE(type);
    refuse_after(1, [&] {
      sign_ops(wrap_ops({savings_op(type, "alice", "bob")}), HIVE_ROLE_ACTIVE,
               0);
    });
    EXPECT_EQ("To Another Account", titles.back());
    EXPECT_EQ(0, count("Sign Transaction"));
  }
}

// F9-7: the order expiry is a UTC date/time, not a raw Unix integer, and
// still fits one screen at the latest u32 time.
TEST_F(HiveScreens, LimitOrderExpiryIsUtcDateTime) {
  approve(3, [&] {
    sign_ops(wrap_ops({limit_order_create_op("alice", 42, 1500, "HIVE", 400,
                                             "HBD", true, 1700003600)}),
             HIVE_ROLE_ACTIVE, 0);
  });
  EXPECT_EQ("Order #42\nFill or kill\nExpires 2023-11-14 23:13:20 UTC",
            body("Order Terms"));

  approve(3, [&] {
    sign_ops(wrap_ops({limit_order_create_op("alice", 4294967295u, 1500, "HIVE",
                                             400, "HBD", false, 0xFFFFFFFFu)}),
             HIVE_ROLE_ACTIVE, 0);
  });
  EXPECT_EQ(1, count("Limit Order"));
  EXPECT_EQ("Order #4294967295\nPartial fills\nExpires 2106-02-07 06:28:15 UTC",
            body("Order Terms"));
}

// F9-7: the role screens of message and operation signing name the account
// index of the signing key, not just its role.
TEST_F(HiveScreens, SigningScreensNameTheAccountIndex) {
  HiveSignMessage msg = {};
  const uint32_t path[5] = {HIVE_SLIP48_PURPOSE, HIVE_SLIP48_NETWORK,
                            HIVE_ROLE_POSTING, 0x80000005u, 0x80000000u};
  msg.address_n_count = 5;
  memcpy(msg.address_n, path, sizeof(path));
  msg.has_message = true;
  msg.message.size = 6;
  memcpy(msg.message.bytes, " login", 6);
  approve(2, [&] { fsm_msgHiveSignMessage(&msg); });
  EXPECT_EQ("\\x20login", body("Hive Message"));
  EXPECT_EQ("Signing with posting key of account 5", body("Sign Hive Message"));

  std::vector<uint8_t> claim;
  append_varint(claim, HIVE_OP_CLAIM_REWARD_BALANCE);
  append_string(claim, "alice");
  append_asset(claim, 1234, 3, "HIVE");
  append_asset(claim, 5678, 3, "HBD");
  append_asset(claim, 90123456, 6, "VESTS");
  approve(3, [&] { sign_ops(wrap_ops({claim}), HIVE_ROLE_POSTING, 5); });
  EXPECT_EQ("Sign 1 Hive operation with the posting key of account 5?",
            body("Sign Transaction"));
  EXPECT_EQ(2, count("Claim Rewards"));
  EXPECT_EQ("@alice claims\n1.234 HIVE\n5.678 HBD", body("Claim Rewards"));
  // Claimed VESTS are labelled as VESTS, never converted.
  EXPECT_EQ("@alice claims\n90.123456 VESTS", screens[1]);
}

// F9-7: power-down and delegation amounts are VESTS on the wire and on the
// screen. The device has no trusted VESTS->HP ratio, so it never converts.
TEST_F(HiveScreens, VestingAmountsAreLabelledVests) {
  std::vector<uint8_t> power_down;
  append_varint(power_down, HIVE_OP_WITHDRAW_VESTING);
  append_string(power_down, "alice");
  append_asset(power_down, 5000000, 6, "VESTS");
  approve(2, [&] { sign_ops(wrap_ops({power_down}), HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ("Power down\n5 VESTS\nfrom @alice", body("Power Down"));
  power_down.resize(power_down.size() - HIVE_ASSET_LEN);
  append_asset(power_down, 0, 6, "VESTS");
  approve(2, [&] { sign_ops(wrap_ops({power_down}), HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ("Cancel power down\nfor @alice", body("Stop Power Down"));

  std::vector<uint8_t> delegate;
  append_varint(delegate, HIVE_OP_DELEGATE_VESTING_SHARES);
  append_string(delegate, "alice");
  append_string(delegate, "bob");
  append_asset(delegate, 1000000, 6, "VESTS");
  approve(2, [&] { sign_ops(wrap_ops({delegate}), HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ("@alice delegates\n1 VESTS\nto @bob", body("Delegate"));
  delegate.resize(delegate.size() - HIVE_ASSET_LEN);
  append_asset(delegate, 0, 6, "VESTS");
  approve(2, [&] { sign_ops(wrap_ops({delegate}), HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ("@alice removes its\ndelegation to @bob?", body("Remove Delegation"));
}

// F9-7: a paged field shows "Title k/N" for k = 1..N in order, each page is
// one physical screen (the confirm layer never re-pages it, which would nest
// a second counter), and the pages together are the whole field.
TEST_F(HiveScreens, PagedFieldCountersAreExact) {
  struct Case {
    std::string body;
    std::string title;  // "Post Body" or "Post Body Hex"
  };
  std::string spaced, wide, utf8;
  for (int i = 0; i < 60; i++) spaced += "a  bb   WWW    ";
  for (int i = 0; i < 400; i++) wide += (i % 7 == 6) ? ' ' : 'W';
  for (int i = 0; i < 300; i++) utf8 += "\xc3\xa9";
  for (const Case& c : {Case{spaced, "Post Body"}, Case{wide, "Post Body"},
                        Case{utf8, "Post Body Hex"}}) {
    std::vector<uint8_t> op;
    append_varint(op, HIVE_OP_COMMENT);
    append_string(op, "");
    append_string(op, "hive-100");
    append_string(op, "alice");
    append_string(op, "perm");
    append_string(op, "");
    append_string(op, c.body);
    append_string(op, "");
    const std::vector<uint8_t> tx = wrap_ops({op});

    // First pass learns N from the screens themselves; the exact-count
    // approve() below then proves no extra or missing screen.
    ASSERT_TRUE(kkconfirm_preload(200, 0));
    kkconfirm_capture_start();
    sign_ops(tx, HIVE_ROLE_POSTING, 0);
    kkconfirm_capture_finish();
    const auto first_titles = kkconfirm_captured_titles();
    kkconfirm_drain();

    approve((int)first_titles.size(),
            [&] { sign_ops(tx, HIVE_ROLE_POSTING, 0); });
    std::vector<size_t> pages;
    for (size_t i = 0; i < titles.size(); i++)
      if (titles[i].rfind(c.title + " ", 0) == 0) pages.push_back(i);
    ASSERT_GT(pages.size(), 1u);
    std::string joined;
    for (size_t k = 0; k < pages.size(); k++) {
      EXPECT_EQ(c.title + " " + std::to_string(k + 1) + "/" +
                    std::to_string(pages.size()),
                titles[pages[k]]);
      EXPECT_EQ(pages[0] + k, pages[k]) << "pages are not consecutive";
      joined += screens[pages[k]];
    }
    if (c.title == "Post Body") {
      std::string escaped;
      for (char ch : c.body) escaped += ch == ' ' ? "\\x20" : std::string(1, ch);
      EXPECT_EQ(escaped, joined);
    } else {
      std::string hex;
      char byte[3];
      for (unsigned char ch : c.body) {
        snprintf(byte, sizeof(byte), "%02x", ch);
        hex += byte;
      }
      EXPECT_EQ(hex, joined);
    }
  }
}

// Magi router swap through the real handler: the user approves what is sold,
// the least accepted back, the full recipient and any referral, instead of
// paging escaped JSON. Off-template JSON keeps the raw screens.
TEST_F(HiveScreens, MagiSwapShowsDecodedFieldsAndFullRecipient) {
  const std::string json =
      vsc_json("alice", "HIVE", "btc", "100000", "6096", kBtc,
               ",\\\"beneficiary\\\":\\\"hive:sopadevs\\\",\\\"ref_bps\\\":100",
               "100.000", "hive");
  approve(7, [&] {
    sign_ops(wrap_ops({custom_json_op({"alice"}, {}, "vsc.call", json)}),
             HIVE_ROLE_ACTIVE, 0);
  });
  EXPECT_EQ(1, count("Custom JSON ID"));
  EXPECT_EQ(0, count("Custom JSON"));
  EXPECT_EQ("Sell 100.000 HIVE\nfrom @alice\nRC limit 1400", body("Magi Swap"));
  EXPECT_EQ("Receive at least\n0.00006096 BTC", body("Magi Minimum"));
  // The recipient is shown whole, never shortened (paged if it must be).
  std::string recipient;
  for (size_t i = 0; i < titles.size(); i++)
    if (titles[i].rfind("Magi Recipient", 0) == 0) recipient += screens[i];
  EXPECT_EQ(kBtc, recipient);
  EXPECT_EQ("Referral fee 100 bps\nto hive:sopadevs", body("Magi Referral"));
}

// The router checks the minimum on the swap, then takes bridge fees out of BTC
// it sends to the Bitcoin network. BTC kept on Magi and HIVE pay no such fee.
TEST_F(HiveScreens, MagiMinimumSaysWhenBridgeFeesComeOffLater) {
  const auto minimum = [&](const char* chain) {
    const std::string json = vsc_json(
        "alice", "HIVE", "btc", "100000", "6096", kBtc,
        *chain ? ",\\\"destination_chain\\\":\\\"" + std::string(chain) + "\\\""
               : "",
        "100.000", "hive");
    refuse_after(3, [&] {
      sign_ops(wrap_ops({custom_json_op({"alice"}, {}, "vsc.call", json)}),
               HIVE_ROLE_ACTIVE, 0);
    });
    return body("Magi Minimum");
  };
  EXPECT_EQ("Swap minimum, before bridge fees\n0.00006096 BTC\non BTC",
            minimum("BTC"));
  EXPECT_EQ("Swap minimum, before bridge fees\n0.00006096 BTC\non btc",
            minimum("btc"));
  EXPECT_EQ("Receive at least\n0.00006096 BTC\non MAGI", minimum("MAGI"));
  EXPECT_EQ("Receive at least\n0.00006096 BTC\non magi", minimum("magi"));
  EXPECT_EQ("Receive at least\n0.00006096 BTC", minimum(""));
}

TEST_F(HiveScreens, MagiSwapRefusalStopsBeforeSigning) {
  std::string json = vsc_json("alice", "HBD", "HIVE", "10000", "276198",
                                    "hive:alice", kDestHive, "10.000", "hbd");
  json.replace(json.find("1400"), 4, "2400");
  refuse_after(3, [&] {
    sign_ops(wrap_ops({custom_json_op({"alice"}, {}, "vsc.call", json)}),
             HIVE_ROLE_ACTIVE, 0);
  });
  EXPECT_EQ("Sell 10.000 HBD\nfrom @alice\nRC limit 2400", body("Magi Swap"));
  EXPECT_EQ("Receive at least\n276.198 HIVE\non HIVE", body("Magi Minimum"));
}

TEST_F(HiveScreens, MagiSwapRequiresHiveMainnet) {
  const std::string json = vsc_json("alice", "HBD", "HIVE", "10000", "276198",
                                    "hive:alice", kDestHive, "10.000", "hbd");
  const auto tx = wrap_ops({custom_json_op({"alice"}, {}, "vsc.call", json)});
  uint8_t chain[HIVE_CHAIN_ID_LEN];
  memcpy(chain, HIVE_CHAIN_ID, sizeof(chain));
  auto run = [&] { sign_ops(tx, HIVE_ROLE_ACTIVE, 0, chain); };

  // An explicit mainnet ID gets the same summary as an omitted one.
  refuse_after(2, run);
  ASSERT_EQ(1, count("Magi Swap"));

  // The identical JSON on a different chain must be reviewed in full.
  chain[sizeof(chain) - 1] ^= 1;
  ASSERT_TRUE(kkconfirm_preload(200, 0));
  kkconfirm_capture_start();
  run();
  kkconfirm_capture_finish();
  const int n = (int)kkconfirm_captured_titles().size();
  kkconfirm_drain();
  approve(n, run);
  ASSERT_EQ(static_cast<size_t>(n), titles.size());
  ASSERT_EQ(titles.size(), screens.size());
  ASSERT_GT(titles.size(), 4u);
  EXPECT_EQ(0u, titles.front().find("Custom Hive chain"));
  EXPECT_EQ("Sign Transaction", titles.back());
  std::string raw;
  int first_page = -1;
  for (int i = 0; i < n; ++i) {
    EXPECT_NE(0u, titles[i].find("Magi "));
    if (titles[i].find("Custom JSON 1/") == 0) first_page = i;
    if (first_page >= 0 && i < n - 1) raw += screens[i];
  }
  std::string escaped;
  for (char ch : json) escaped += ch == '\\' ? "\\x5C" : std::string(1, ch);
  EXPECT_EQ(escaped, raw);
  ASSERT_GT(first_page, 0);
  EXPECT_EQ("Custom JSON ID", titles[first_page - 1]);
  refuse_after(first_page, run);
}

TEST_F(HiveScreens, MagiSwapOffTemplateKeepsTheRawJsonScreens) {
  // An intent limit that disagrees with amount_in is not decoded.
  const std::string json = vsc_json("alice", "HIVE", "btc", "100000", "6096",
                                    kBtc, "", "900.000", "hive");
  const std::vector<uint8_t> tx =
      wrap_ops({custom_json_op({"alice"}, {}, "vsc.call", json)});
  ASSERT_TRUE(kkconfirm_preload(200, 0));
  kkconfirm_capture_start();
  sign_ops(tx, HIVE_ROLE_ACTIVE, 0);
  kkconfirm_capture_finish();
  const int n = (int)kkconfirm_captured_titles().size();
  kkconfirm_drain();
  approve(n, [&] { sign_ops(tx, HIVE_ROLE_ACTIVE, 0); });
  EXPECT_EQ(0, count("Magi Swap"));
  EXPECT_EQ("Custom JSON ID", titles[1 + 0]);
  EXPECT_EQ("Custom JSON 1/" + std::to_string(n - 3), titles[2]);
  std::string joined;
  for (int i = 2; i < n - 1; i++) joined += screens[i];
  std::string escaped;
  for (char ch : json) escaped += ch == '\\' ? "\\x5C" : std::string(1, ch);
  EXPECT_EQ(escaped, joined);
}
