#include "gtest/gtest.h"

extern "C" {
#include "keepkey/firmware/uniswap_ur.h"
}

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "uniswap_ur_expected.h"
#include "uniswap_ur_oracle.h"
#include "uniswap_ur_realworld.h"
#include "uniswap_ur_sample.h"
#include "uniswap_ur_v4_routers.h"
#include "uniswap_ur_vectors.h"

namespace {

std::vector<uint8_t> unhex(const std::string& h) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back((uint8_t)std::stoul(h.substr(i, 2), nullptr, 16));
  }
  return out;
}

std::string hex(const uint8_t* p, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += d[p[i] >> 4];
    s += d[p[i] & 15];
  }
  return s;
}

/* UR 2.1.2 on Base, the router the sample calls went to. */
const std::vector<uint8_t>& base_router() {
  static const std::vector<uint8_t> r =
      unhex("d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40");
  return r;
}

/* The listed UR 2.0 routers (V4 swaps without minHopPriceX36). */
bool is_ur20(const std::string& router) {
  return router == "66a9893cc07d91d95644aedd05d03f95e1dba8af" ||
         router == "6ff5693b99212da76ad316178a184ab56d299b43" ||
         router == "a51afafe0263b40edaef0df8781ea9aa03e381a3";
}

/* A listed router with the other V4 layout. */
std::vector<uint8_t> other_layout(const std::string& router) {
  return unhex(is_ur20(router) ? "d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40"
                               : "6ff5693b99212da76ad316178a184ab56d299b43");
}

size_t word(const std::vector<uint8_t>& b, size_t off) {
  if (off > b.size() || b.size() - off < 32) return SIZE_MAX / 2;  // mutants
  size_t v = 0;
  for (size_t i = off + 24; i < off + 32; i++) v = (v << 8) | b[i];
  return v;
}

/* Byte index of command i inside execute() calldata. */
size_t command_index(const std::vector<uint8_t>& cd, size_t i) {
  return 4 + word(cd, 4) + 32 + i;
}

/* Start of input i's data (after its length word). */
size_t input_data(const std::vector<uint8_t>& cd, size_t i) {
  size_t heads = 4 + word(cd, 4 + 32) + 32;
  return heads + word(cd, heads + 32 * i) + 32;
}

const std::vector<uint8_t>& sample(int kind) {
  static std::vector<std::vector<uint8_t>> cache(16);
  if (cache[kind].empty()) {
    for (const auto& v : urv::accepted()) {
      for (const auto& st : v.steps) {
        if (st.kind == kind) {
          cache[kind] = unhex(v.calldata);
          return cache[kind];
        }
      }
    }
  }
  return cache[kind];
}

}  // namespace

TEST(UniswapUr, RealBaseSwapsDecodeAsTheIndependentDecoderSays) {
  ASSERT_GE(urv::accepted().size(), 40u);
  for (const auto& v : urv::accepted()) {
    std::vector<uint8_t> cd = unhex(v.calldata);
    UrPlan plan;
    ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan)) << v.tx;
    ASSERT_EQ(plan.n, v.steps.size()) << v.tx;
    for (size_t i = 0; i < plan.n; i++) {
      const UrStep& got = plan.steps[i];
      const urv::Step& want = v.steps[i];
      EXPECT_EQ((int)got.kind, want.kind) << v.tx << " step " << i;
      if (!want.token_in.empty()) {
        EXPECT_EQ(hex(got.token_in, 20), want.token_in) << v.tx;
      }
      if (!want.token_out.empty()) {
        EXPECT_EQ(hex(got.token_out, 20), want.token_out) << v.tx;
      }
      EXPECT_EQ(hex(got.amount, 32), want.amount) << v.tx << " step " << i;
      if (!want.limit.empty()) {
        EXPECT_EQ(hex(got.limit, 32), want.limit) << v.tx << " step " << i;
      }
    }
  }
}

/* These V4 calls went to older routers (UR 2.0), whose ExactInputParams has
 * no minHopPriceX36: read with the UR 2.1.2 layout they do not parse, and
 * nothing partial is decoded. (UR 2.1.2 V4 calls: UniswapUrModel below.) */
TEST(UniswapUr, OlderRouterV4LayoutIsNotDecoded) {
  ASSERT_FALSE(urv::v4_rejected().empty());
  for (const auto& h : urv::v4_rejected()) {
    std::vector<uint8_t> cd = unhex(h);
    UrPlan plan;
    EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
    EXPECT_EQ(plan.n, 0);  // never a partial plan
  }
}

TEST(UniswapUr, AllowRevertFlagIsNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  ASSERT_FALSE(cd.empty());
  UrPlan plan;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  cd[command_index(cd, 0)] |= 0x80;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUr, UnknownCommandIsNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  cd[command_index(cd, 0)] = 0x10;  // V4_SWAP
  UrPlan plan;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUr, TruncatedCalldataIsNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  UrPlan plan;
  for (size_t cut = 1; cut < cd.size(); cut += 31) {
    EXPECT_FALSE(ur_decode(cd.data(), cd.size() - cut, base_router().data(), &plan)) << cut;
  }
}

TEST(UniswapUr, DirtyRecipientWordIsNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  size_t step = 0;
  UrPlan plan;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  while (plan.steps[step].kind != UR_V3_SWAP_EXACT_IN) step++;
  cd[input_data(cd, step)] = 0x01;  // high byte of the recipient word
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUr, Permit2AmountWiderThanUint160IsNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_PERMIT2_PERMIT);
  ASSERT_FALSE(cd.empty());
  UrPlan plan;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  size_t step = 0;
  while (plan.steps[step].kind != UR_PERMIT2_PERMIT) step++;
  cd[input_data(cd, step) + 32] = 0x01;  // amount word, above 160 bits
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUr, CommandAndInputCountsMustAgree) {
  std::vector<uint8_t> cd = sample(UR_PERMIT2_PERMIT);
  // Shorten the commands string by one: inputs now outnumber commands.
  size_t len_word = 4 + word(cd, 4);
  cd[len_word + 31] -= 1;
  UrPlan plan;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUr, RecipientConstants) {
  uint8_t r[20] = {0};
  r[19] = UR_RECIPIENT_MSG_SENDER;
  EXPECT_TRUE(ur_recipient_is_constant(r, UR_RECIPIENT_MSG_SENDER));
  EXPECT_FALSE(ur_recipient_is_constant(r, UR_RECIPIENT_ADDRESS_THIS));
  r[0] = 1;
  EXPECT_FALSE(ur_recipient_is_constant(r, UR_RECIPIENT_MSG_SENDER));
}

namespace {
bool summarize_vec(const urv::Vec& v, UrSummary* s, UrPlan* plan) {
  std::vector<uint8_t> cd = unhex(v.calldata);
  std::vector<uint8_t> router = unhex(v.router);
  std::vector<uint8_t> value = unhex(v.value);
  return ur_decode(cd.data(), cd.size(), router.data(), plan) &&
         ur_summarize(plan, router.data(), value.data(), s);
}
bool has_kind(const urv::Vec& v, int kind) {
  for (const auto& st : v.steps)
    if (st.kind == kind) return true;
  return false;
}
}  // namespace

/* Sum of two equal-width big-endian hex strings (test-side, independent of
 * the decoder's add32). */
std::string hex_add(const std::string& x, const std::string& y) {
  std::vector<uint8_t> a = unhex(x), b = unhex(y), r(a.size());
  unsigned carry = 0;
  for (size_t i = a.size(); i-- > 0;) {
    carry += (unsigned)a[i] + b[i];
    r[i] = (uint8_t)carry;
    carry >>= 8;
  }
  return hex(r.data(), r.size());
}

bool is_exact_in(int kind) {
  return kind == UR_V3_SWAP_EXACT_IN || kind == UR_V2_SWAP_EXACT_IN;
}

/* Every app-shaped call (permit or wrap first) with one swap, or a split of
 * two exact-in swaps of the same pair, summarizes: totals from the swaps,
 * and the floor raised to a later sweep minimum when there is no fee.
 * Routes through the router (a multi-hop across pool versions) are checked
 * against the Python model (UniswapUrModel). */
TEST(UniswapUr, AppShapedSwapsSummarize) {
  size_t permit_swaps = 0, wrap_swaps = 0, splits = 0, cleanups = 0;
  for (const auto& v : urv::accepted()) {
    UrPlan plan;
    UrSummary s;
    const bool permit = has_kind(v, UR_PERMIT2_PERMIT);
    const bool wrap = has_kind(v, UR_WRAP_ETH);
    if (!permit && !wrap) continue;
    std::vector<const urv::Step*> swaps;
    for (const auto& st : v.steps)
      if (st.kind <= UR_V2_SWAP_EXACT_OUT) swaps.push_back(&st);
    const bool same_pair =
        swaps.size() == 2 && is_exact_in(swaps[0]->kind) &&
        is_exact_in(swaps[1]->kind) &&
        swaps[0]->token_in == swaps[1]->token_in &&
        swaps[0]->token_out == swaps[1]->token_out;
    if (swaps.size() > 2 || (swaps.size() == 2 && !same_pair)) continue;
    ASSERT_TRUE(summarize_vec(v, &s, &plan)) << v.tx;
    const urv::Step* swap = swaps[0];
    std::string amount = swap->amount, limit = swap->limit;
    if (swaps.size() == 2) {
      amount = hex_add(amount, swaps[1]->amount);
      limit = hex_add(limit, swaps[1]->limit);
      splits++;
    }
    EXPECT_EQ(hex(s.token_in, 20), swap->token_in) << v.tx;
    EXPECT_EQ(hex(s.token_out, 20), swap->token_out) << v.tx;
    EXPECT_EQ(s.has_permit, permit) << v.tx;
    EXPECT_EQ(s.in_is_eth, wrap) << v.tx;
    size_t tail = 0;
    std::string floor = limit;
    for (const auto& st : v.steps) {
      if (st.kind != UR_UNWRAP_WETH && st.kind != UR_SWEEP) continue;
      tail++;
      if (!has_kind(v, UR_PAY_PORTION) && st.amount > floor) floor = st.amount;
      /* An unwrap's WETH is not identifiable: only its own minimum counts. */
      if (st.kind == UR_UNWRAP_WETH && !has_kind(v, UR_SWEEP)) floor = st.amount;
    }
    if (tail == 2 || (tail == 1 && !s.out_is_eth && has_kind(v, UR_UNWRAP_WETH)))
      cleanups++;
    if (wrap) {
      EXPECT_EQ(hex(s.amount_in, 32), v.value) << v.tx;  // spends msg.value
      wrap_swaps++;
    } else if (s.exact_in) {
      EXPECT_EQ(hex(s.amount_in, 32), amount) << v.tx;
      EXPECT_EQ(hex(s.amount_out, 32), floor) << v.tx;
    }
    if (permit) permit_swaps++;
  }
  EXPECT_GE(permit_swaps, 30u);
  EXPECT_GE(wrap_swaps, 1u);  // the case is covered; counts vary by sample
  EXPECT_GE(splits, 1u);
  EXPECT_GE(cleanups, 1u);
}

/* A portion fee (PAY_PORTION, V4 TAKE_PORTION) to the MSG_SENDER
 * placeholder goes back to the signer, but the Fee screen would show
 * 0x..01: refused, not misdescribed. */
TEST(UniswapUr, PortionFeeToThePayerIsRefused) {
  std::vector<std::vector<uint8_t>> cds, routers, values;
  for (const auto& v : urv::accepted()) {
    cds.push_back(unhex(v.calldata));
    routers.push_back(unhex(v.router));
    values.push_back(unhex(v.value));
  }
  for (const auto& c : urs::calls()) {
    cds.push_back(c.calldata);
    routers.push_back(base_router());
    values.push_back(c.value);
  }
  size_t pay = 0, take = 0;
  for (size_t k = 0; k < cds.size(); k++) {
    UrPlan plan;
    UrSummary s;
    const uint8_t *r = routers[k].data(), *value = values[k].data();
    if (!ur_decode(cds[k].data(), cds[k].size(), r, &plan) ||
        !ur_summarize(&plan, r, value, &s) || !s.has_fee)
      continue;
    for (size_t i = 0; i < plan.n; i++) {
      const UrKind kind = plan.steps[i].kind;
      if (kind != UR_PAY_PORTION && kind != UR_V4_TAKE_PORTION) continue;
      UrPlan m = plan;
      memset(m.steps[i].recipient, 0, 20);
      m.steps[i].recipient[19] = UR_RECIPIENT_MSG_SENDER;
      EXPECT_FALSE(ur_summarize(&m, r, value, &s)) << k;
      (kind == UR_PAY_PORTION ? pay : take)++;
    }
  }
  EXPECT_GE(pay, 1u);
  EXPECT_GE(take, 1u);
}

/* The clean-up step returns ETH only to the recipient the review names. */
TEST(UniswapUr, CleanupGoesOnlyToTheShownRecipient) {
  const urv::Vec* v = nullptr;
  for (const auto& c : urv::accepted())
    if (c.steps.size() >= 3 && c.steps.back().kind == UR_SWEEP &&
        (has_kind(c, UR_PERMIT2_PERMIT) || has_kind(c, UR_WRAP_ETH)))
      v = &c;
  ASSERT_NE(v, nullptr);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(summarize_vec(*v, &s, &plan)) << v->tx;
  std::vector<uint8_t> router = unhex(v->router);
  std::vector<uint8_t> value = unhex(v->value);
  UrPlan other = plan;
  other.steps[other.n - 1].recipient[0] ^= 1;
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));
  other = plan;
  other.steps[other.n - 1].token_in[19] ^= 1;  // sweeping a token, not ETH
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));
}

/* A split's legs that deliver to the user deliver the same asset to the
 * same recipient. */
TEST(UniswapUr, SplitLegsDeliverOneAssetToOneRecipient) {
  const urv::Vec* v = nullptr;
  UrPlan plan;
  UrSummary s;
  for (const auto& c : urv::accepted()) {
    size_t n = 0;
    for (const auto& st : c.steps) n += st.kind <= UR_V2_SWAP_EXACT_OUT;
    if (n != 2 || !summarize_vec(c, &s, &plan)) continue;
    bool direct = true;
    for (size_t k = 0; k < plan.n; k++)
      if (plan.steps[k].kind <= UR_V2_SWAP_EXACT_OUT &&
          (ur_recipient_is_constant(plan.steps[k].recipient,
                                    UR_RECIPIENT_ADDRESS_THIS) ||
           hex(plan.steps[k].recipient, 20) == c.router))
        direct = false;
    if (direct) {
      v = &c;
      break;
    }
  }
  ASSERT_NE(v, nullptr) << "no same-pair split in the vectors";
  std::vector<uint8_t> router = unhex(v->router);
  std::vector<uint8_t> value = unhex(v->value);
  size_t second = 0;
  for (size_t k = 0; k < plan.n; k++)
    if (plan.steps[k].kind <= UR_V2_SWAP_EXACT_OUT) second = k;
  UrPlan other = plan;
  other.steps[second].token_out[19] ^= 1;
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));
  other = plan;
  other.steps[second].recipient[0] ^= 1;
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));
}

const urv::Vec* first_with(int kind) {
  for (const auto& v : urv::accepted())
    if (has_kind(v, kind)) return &v;
  return nullptr;
}

TEST(UniswapUr, PermitForAnotherSpenderDoesNotSummarize) {
  const urv::Vec* v = first_with(UR_PERMIT2_PERMIT);
  ASSERT_NE(v, nullptr);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(summarize_vec(*v, &s, &plan));  // control
  std::vector<uint8_t> other = unhex(v->router);
  other[19] ^= 1;
  std::vector<uint8_t> value = unhex(v->value);
  EXPECT_FALSE(ur_summarize(&plan, other.data(), value.data(), &s));
}

TEST(UniswapUr, EthWithoutWrapDoesNotSummarize) {
  const urv::Vec* v = first_with(UR_PERMIT2_PERMIT);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(summarize_vec(*v, &s, &plan));
  std::vector<uint8_t> router = unhex(v->router);
  uint8_t value[32] = {0};
  value[31] = 1;  // 1 wei the screens would never mention
  EXPECT_FALSE(ur_summarize(&plan, router.data(), value, &s));
}

/* Exact-out ETH in refunds the unspent ETH: only to the swap's recipient,
 * and the swap may not be allowed to spend more than was sent. */
TEST(UniswapUr, ExactOutEthRefundsOnlyToTheRecipient) {
  const urv::Vec* v = nullptr;
  for (const auto& c : urv::accepted())
    if (c.steps.size() == 3 && c.steps[0].kind == UR_WRAP_ETH &&
        (c.steps[1].kind == UR_V3_SWAP_EXACT_OUT ||
         c.steps[1].kind == UR_V2_SWAP_EXACT_OUT) &&
        c.steps[2].kind == UR_UNWRAP_WETH)
      v = &c;
  ASSERT_NE(v, nullptr);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(summarize_vec(*v, &s, &plan)) << v->tx;
  EXPECT_TRUE(s.in_is_eth);
  EXPECT_FALSE(s.exact_in);
  EXPECT_EQ(hex(s.amount_in, 32), v->value);  // at most what was sent
  std::vector<uint8_t> router = unhex(v->router);
  std::vector<uint8_t> value = unhex(v->value);

  UrPlan other = plan;
  other.steps[2].recipient[0] ^= 1;  // refund elsewhere
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));

  other = plan;
  memset(other.steps[1].limit, 0xff, 32);  // may spend more than was sent
  EXPECT_FALSE(ur_summarize(&other, router.data(), value.data(), &s));
}

TEST(UniswapUr, ExtraStepDoesNotSummarize) {
  const urv::Vec* v = first_with(UR_PERMIT2_PERMIT);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(summarize_vec(*v, &s, &plan));
  std::vector<uint8_t> router = unhex(v->router);
  std::vector<uint8_t> value = unhex(v->value);
  ASSERT_LT(plan.n, UR_MAX_STEPS);
  plan.steps[plan.n] = plan.steps[plan.n - 1];
  plan.steps[plan.n].kind = UR_TRANSFER;  // a step no reviewed shape has
  plan.n++;
  EXPECT_FALSE(ur_summarize(&plan, router.data(), value.data(), &s));
}

/* SWEEP moves only what the router holds when it runs: a swap's output left
 * in the router after the last SWEEP of it (or with none) is anyone's, and
 * its minimum is not "You receive at least". */
TEST(UniswapUr, OutputLeftInTheRouterAfterItsSweepIsRefused) {
  uint8_t router[20], value[32] = {0};
  memset(router, 0xab, 20);
  UrStep swap = {}, sweep = {};
  swap.kind = UR_V3_SWAP_EXACT_IN;  // 200 USDC for at least 195 DAI
  memset(swap.token_in, 0x11, 20);
  memset(swap.token_out, 0x22, 20);
  swap.recipient[19] = UR_RECIPIENT_ADDRESS_THIS;
  swap.amount[31] = 200;
  swap.limit[31] = 195;
  swap.payer_is_user = true;
  sweep.kind = UR_SWEEP;  // all the DAI the router holds, minimum 0
  memset(sweep.token_in, 0x22, 20);
  sweep.recipient[19] = UR_RECIPIENT_MSG_SENDER;
  UrPlan p = {};
  UrSummary s;
  p.n = 2;
  p.steps[0] = swap;  // control: the app's order
  p.steps[1] = sweep;
  ASSERT_TRUE(ur_summarize(&p, router, value, &s));
  EXPECT_EQ(s.amount_out[31], 195);
  p.steps[0] = sweep;  // the sweep runs first and moves nothing
  p.steps[1] = swap;
  EXPECT_FALSE(ur_summarize(&p, router, value, &s));
  UrStep direct = swap;  // no sweep: 1 DAI to the user, 195 stay behind
  direct.recipient[19] = UR_RECIPIENT_MSG_SENDER;
  direct.amount[31] = 1;
  direct.limit[31] = 1;
  swap.amount[31] = 199;
  p.steps[0] = direct;
  p.steps[1] = swap;
  EXPECT_FALSE(ur_summarize(&p, router, value, &s));
  p.n = 3;  // control: swept after, it is the user's
  p.steps[2] = sweep;
  ASSERT_TRUE(ur_summarize(&p, router, value, &s));
  EXPECT_EQ(s.amount_out[31], 196);
}

/* size_t is 32-bit on the device: an offset above 2^32 must be refused, not
 * wrapped to a small one the router never reads. */
TEST(UniswapUr, OffsetsWiderThan32BitsAreNotDecoded) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  UrPlan plan;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  cd[4 + 27] = 0x01;  // commands offset word: 2^32 + original
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

/* ---- Streaming decoder vs the buffered decoder it replaced (D-021) ----
 * uniswap_ur_oracle.c is the 162bc884f ur_decode(), kept as a test oracle.
 * Every real call, cut into chunks the way SignTx delivers them (a first
 * chunk of up to 1,024 B, then data chunks of any size), must give the same
 * plan, byte for byte, or the same refusal. */
namespace {

struct Outcome {
  bool ok;
  UrPlan plan;
};

Outcome stream_decode(const std::vector<uint8_t>& cd,
                      const std::vector<size_t>& chunks,
                      const uint8_t* router = base_router().data()) {
  Outcome o;
  memset(&o.plan, 0xa5, sizeof(o.plan));  // begin must clear it
  UrStream s;
  ur_stream_begin(&s, &o.plan, cd.size(), router);
  size_t off = 0;
  for (size_t c : chunks) {
    c = std::min(c, cd.size() - off);
    if (c == 0) break;
    ur_stream_feed(&s, cd.data() + off, c);  // refusals latch; keep feeding
    off += c;
  }
  o.ok = ur_stream_finish(&s);
  return o;
}

uint32_t xorshift(uint32_t* x) {
  *x ^= *x << 13;
  *x ^= *x >> 17;
  *x ^= *x << 5;
  return *x;
}

/* Single shot; 1024 + 64s; 1024 + 1s; 1024 + random; random first chunk
 * (<= 1024) + random; every byte alone. Seeded: the same cuts every run. */
std::vector<std::vector<size_t>> chunkings(size_t len, uint32_t seed) {
  std::vector<std::vector<size_t>> out;
  out.push_back({len});
  const size_t first = std::min<size_t>(len, 1024);
  std::vector<size_t> c64{first}, c1{first}, crand{first};
  for (size_t at = first; at < len; at += 64) c64.push_back(64);
  for (size_t at = first; at < len; at++) c1.push_back(1);
  uint32_t x = seed * 2654435761u + 1;
  for (size_t at = first; at < len;) {
    size_t c = 1 + xorshift(&x) % 300;
    crand.push_back(c);
    at += c;
  }
  std::vector<size_t> rfirst{1 + xorshift(&x) % first};
  for (size_t at = rfirst[0]; at < len;) {
    size_t c = 1 + xorshift(&x) % 97;
    rfirst.push_back(c);
    at += c;
  }
  out.push_back(c64);
  out.push_back(c1);
  out.push_back(crand);
  out.push_back(rfirst);
  out.push_back(std::vector<size_t>(len, 1));
  return out;
}

/* The 7.16 oracle's plan, field by field (its types are its own). */
bool same_as_oracle(const UrPlan& got, const UroPlan& want) {
  if (got.n != want.n || got.has_deadline != want.has_deadline ||
      got.deadline != want.deadline || got.n_hooks != 0) {
    return false;
  }
  for (size_t i = 0; i < want.n; i++) {
    const UrStep& a = got.steps[i];
    const UroStep& b = want.steps[i];
    if ((int)a.kind != (int)b.kind || memcmp(a.token_in, b.token_in, 20) ||
        memcmp(a.token_out, b.token_out, 20) ||
        memcmp(a.recipient, b.recipient, 20) ||
        memcmp(a.amount, b.amount, 32) || memcmp(a.limit, b.limit, 32) ||
        a.expiration != b.expiration || a.payer_is_user != b.payer_is_user) {
      return false;
    }
  }
  return true;
}

size_t command_count(const std::vector<uint8_t>& cd) {
  return cd.size() < 4 + 64 ? 0 : word(cd, 4 + word(cd, 4));
}

/* What the 7.16 decoder covered: no V4_SWAP, at most 4 commands. There the
 * stream must agree with it exactly; beyond it, with the Python model. */
bool in_oracle_scope(const std::vector<uint8_t>& cd) {
  const size_t n = command_count(cd);
  if (n > 4 && n < SIZE_MAX / 4) return false;
  const size_t at = 4 + word(cd, 4) + 32;
  if (n == 0 || n > 4 || at > cd.size()) return true;  // malformed: both refuse
  for (size_t i = 0; i < n && at + i < cd.size(); i++)
    if (cd[at + i] == 0x10) return false;
  return true;
}

/* Number of chunkings whose result differs from the oracle's (or, outside
 * its scope, from the single-shot decode). */
size_t differs_from_oracle(const std::vector<uint8_t>& cd, uint32_t seed,
                           bool* oracle_ok) {
  UroPlan want;
  UrPlan zero;
  memset(&zero, 0, sizeof(zero));
  const bool scope = in_oracle_scope(cd);
  *oracle_ok = ur_oracle_decode(cd.data(), cd.size(), &want);
  Outcome first = stream_decode(cd, {cd.size()});
  size_t bad = 0;
  for (const auto& ch : chunkings(cd.size(), seed)) {
    Outcome got = stream_decode(cd, ch);
    bad += got.ok != first.ok ||
           memcmp(&got.plan, &first.plan, sizeof(got.plan)) != 0;
    if (!scope) continue;
    if (got.ok != *oracle_ok) {
      bad++;
    } else if (*oracle_ok) {
      bad += !same_as_oracle(got.plan, want);
    }
    /* The oracle can leave has_deadline/deadline behind on a refusal; the
     * stream always clears the plan. Nothing reads a refused plan. */
    if (!got.ok) bad += memcmp(&got.plan, &zero, sizeof(zero)) != 0;
  }
  if (!scope) *oracle_ok = first.ok;
  return bad;
}

}  // namespace

TEST(UniswapUrStream, MatchesTheBufferedDecoderOnEveryVector) {
  size_t calls = 0, decoded = 0;
  uint32_t seed = 1;
  for (const auto& v : urv::accepted()) {
    bool ok;
    EXPECT_EQ(differs_from_oracle(unhex(v.calldata), seed++, &ok), 0u) << v.tx;
    EXPECT_TRUE(ok) << v.tx;
    calls++;
    decoded += ok;
  }
  for (const auto& h : urv::v4_rejected()) {
    bool ok;
    EXPECT_EQ(differs_from_oracle(unhex(h), seed++, &ok), 0u);
    EXPECT_FALSE(ok);
    calls++;
  }
  printf("vectors: %zu calls x 6 chunkings, %zu decoded, all identical\n",
         calls, decoded);
  EXPECT_EQ(calls, urv::accepted().size() + urv::v4_rejected().size());
}

/* The D-021 sample: 1,000 consecutive calls to the app's Base router. */
TEST(UniswapUrStream, MatchesTheBufferedDecoderOnTheD021Sample) {
  const auto& calls = urs::calls();
  ASSERT_EQ(calls.size(), 1000u) << "missing " UR_SAMPLE_PATH;
  size_t decoded = 0, mismatched = 0, long_decoded = 0;
  uint32_t seed = 1000;
  for (const auto& c : calls) {
    bool ok;
    const size_t bad = differs_from_oracle(c.calldata, seed++, &ok);
    EXPECT_EQ(bad, 0u) << c.tx;
    mismatched += bad != 0;
    decoded += ok;
    long_decoded += ok && c.calldata.size() > 1472;
  }
  printf("sample: %zu calls x 6 chunkings, %zu decoded (%zu over 1,472 B), "
         "%zu mismatched\n",
         calls.size(), decoded, long_decoded, mismatched);
  EXPECT_EQ(mismatched, 0u);
  /* 739 V2/V3 calls (D-021's 740 less one with an allow-revert flag) and
   * the V4 calls (UniswapUrModel checks those against the Python model). */
  EXPECT_GE(decoded, 990u);
  /* The 1,472-byte buffer refused these; streaming decodes them. */
  EXPECT_GT(long_decoded, 0u);
}

/* Long calls that decode are not just accepted: their summary is what the
 * buffered decoder would have shown with an unlimited buffer. */
TEST(UniswapUrStream, CallsPastTheOldBufferDecodeInChunks) {
  size_t n = 0;
  for (const auto& c : urs::calls()) {
    if (c.calldata.size() <= 1472) continue;
    UroPlan want;
    if (!in_oracle_scope(c.calldata) ||
        !ur_oracle_decode(c.calldata.data(), c.calldata.size(), &want))
      continue;
    std::vector<size_t> ch{1024};
    for (size_t at = 1024; at < c.calldata.size(); at += 128) ch.push_back(128);
    Outcome got = stream_decode(c.calldata, ch);
    ASSERT_TRUE(got.ok) << c.tx;
    EXPECT_TRUE(same_as_oracle(got.plan, want)) << c.tx;
    EXPECT_GE(got.plan.n, 1u);
    n++;
  }
  printf("calls over 1,472 B decoded: %zu\n", n);
  EXPECT_GT(n, 0u);
}

/* Never looser: whatever the stream accepts, the buffered decoder accepts
 * with the same plan. Random byte changes to real calls; the stream may
 * refuse more (an offset pointing backwards), never less. */
TEST(UniswapUrStream, NeverAcceptsWhatTheBufferedDecoderRefuses) {
  uint32_t x = 0x7730u;
  size_t tried = 0, both = 0, stricter = 0;
  for (const auto& v : urv::accepted()) {
    const std::vector<uint8_t> cd = unhex(v.calldata);
    for (int m = 0; m < 40; m++) {
      std::vector<uint8_t> t = cd;
      /* Mostly the low bytes of words (offsets, lengths, counts). */
      const int edits = 1 + xorshift(&x) % 3;
      for (int e = 0; e < edits; e++) {
        size_t at = 4 + 32 * (xorshift(&x) % ((t.size() - 4) / 32)) + 31;
        if (xorshift(&x) % 4 == 0) at = xorshift(&x) % t.size();
        t[at] = (uint8_t)(xorshift(&x) % 4 == 0 ? xorshift(&x)
                                                 : t[at] + 32 * (int)(xorshift(&x) % 5) - 64);
      }
      UroPlan want;
      const bool oracle = ur_oracle_decode(t.data(), t.size(), &want);
      Outcome got = stream_decode(t, chunkings(t.size(), m)[3]);
      if (!in_oracle_scope(t)) continue;  // V4: UniswapUrModel's mutations
      tried++;
      if (got.ok) {
        ASSERT_TRUE(oracle) << v.tx << " mutation " << m;
        ASSERT_TRUE(same_as_oracle(got.plan, want)) << v.tx;
        both++;
      } else if (oracle) {
        stricter++;
      }
    }
  }
  printf("mutations: %zu tried, %zu accepted by both, %zu refused only by "
         "the stream\n", tried, both, stricter);
}

namespace {
void put_word(std::vector<uint8_t>* b, size_t off, size_t v) {
  for (int i = 31; i >= 0; i--, v >>= 8) (*b)[off + i] = (uint8_t)(i >= 24 ? v : 0);
}

/* The same call with its bytes[] elements laid out in reverse order, heads
 * pointing at them: valid for abi.decode, refused by a forward-only reader. */
std::vector<uint8_t> reverse_inputs(const std::vector<uint8_t>& cd) {
  const size_t arr = 4 + word(cd, 4 + 32);
  const size_t n = word(cd, arr), heads = arr + 32;
  std::vector<std::vector<uint8_t>> el;
  size_t end = heads + 32 * n;
  for (size_t i = 0; i < n; i++) {
    const size_t off = heads + word(cd, heads + 32 * i);
    const size_t size = 32 + (word(cd, off) + 31) / 32 * 32;
    el.emplace_back(cd.begin() + off, cd.begin() + off + size);
    end = std::max(end, off + size);
  }
  std::vector<uint8_t> out(cd.begin(), cd.begin() + heads + 32 * n);
  size_t rel = 32 * n;
  for (size_t i = n; i-- > 0;) {
    put_word(&out, heads + 32 * i, rel);
    out.insert(out.end(), el[i].begin(), el[i].end());
    rel += el[i].size();
  }
  out.insert(out.end(), cd.begin() + end, cd.end());
  return out;
}
}  // namespace

TEST(UniswapUrStream, InputsOutOfOrderAreRefused) {
  const urv::Vec* v = first_with(UR_PERMIT2_PERMIT);
  ASSERT_NE(v, nullptr);
  std::vector<uint8_t> cd = reverse_inputs(unhex(v->calldata));
  UroPlan abi;
  ASSERT_TRUE(ur_oracle_decode(cd.data(), cd.size(), &abi));  // abi-valid
  UrPlan plan;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  EXPECT_EQ(plan.n, 0);
  // The layout as sent decodes.
  std::vector<uint8_t> same = unhex(v->calldata);
  EXPECT_TRUE(ur_decode(same.data(), same.size(), base_router().data(), &plan));
}

TEST(UniswapUrStream, OffsetIntoTheCommandsIsRefused) {
  // The inputs array offset pointing back at the commands' length word: the
  // stream has read past it.
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  put_word(&cd, 4 + 32, word(cd, 4));
  UrPlan plan;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

TEST(UniswapUrStream, MoreBytesThanDeclaredAreRefused) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  UrPlan plan;
  UrStream s;
  ur_stream_begin(&s, &plan, cd.size() - 1, base_router().data());
  EXPECT_FALSE(ur_stream_feed(&s, cd.data(), cd.size()));
  EXPECT_FALSE(ur_stream_finish(&s));
  EXPECT_EQ(plan.n, 0);
  // A refusal is final: the right bytes afterwards do not revive it.
  ur_stream_begin(&s, &plan, cd.size(), base_router().data());
  std::vector<uint8_t> bad = cd;
  bad[0] ^= 1;  // selector
  EXPECT_FALSE(ur_stream_feed(&s, bad.data(), 4));
  EXPECT_FALSE(ur_stream_feed(&s, cd.data() + 4, cd.size() - 4));
  EXPECT_FALSE(ur_stream_finish(&s));
}

TEST(UniswapUrStream, ShortCallIsRefusedAtFinish) {
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  UrPlan plan;
  UrStream s;
  ur_stream_begin(&s, &plan, cd.size(), base_router().data());
  EXPECT_TRUE(ur_stream_feed(&s, cd.data(), cd.size() - 1));
  EXPECT_FALSE(ur_stream_finish(&s));
  EXPECT_EQ(plan.n, 0);
}

/* ---- V4 and the general review, against the independent Python model ----
 * scripts/uniswap/gen_ur_vectors.py (`expect`) reads every call from the
 * router's Solidity source (UR 2.1.2 on Base, v4-periphery as built into
 * it) and writes the plan and review it expects. The C decoder must read
 * each call the same way in every chunking, and the summarizer must say
 * the same thing. */
namespace {

const urs::Call* sample_call(const std::string& tx) {
  static std::map<std::string, const urs::Call*> by_tx;
  if (by_tx.empty())
    for (const auto& c : urs::calls()) by_tx[c.tx] = &c;
  auto it = by_tx.find(tx);
  return it == by_tx.end() ? nullptr : it->second;
}

struct Case {
  std::vector<uint8_t> cd, router, value;
};

bool case_for(const ure::Expect& e, Case* c) {
  c->router = base_router();
  c->value.assign(32, 0);
  const std::string key = e.base.empty() ? e.key : e.base;
  if (key.compare(0, 2, "0x") == 0) {
    const urs::Call* s = sample_call(key);
    if (!s) return false;
    c->cd = s->calldata;
    c->value = s->value;
  } else if (key.compare(0, 3, "acc") == 0) {
    const urv::Vec& v = urv::accepted()[std::stoul(key.substr(3))];
    c->cd = unhex(v.calldata);
    c->router = unhex(v.router);
    c->value = unhex(v.value);
  } else if (key.compare(0, 3, "v4x") == 0 || key.compare(0, 3, "v4y") == 0) {
    const urx::Call& x = urx::calls()[std::stoul(key.substr(3))];
    c->cd = unhex(x.calldata);
    c->router = key[2] == 'x' ? unhex(x.router) : other_layout(x.router);
    c->value = unhex(x.value);
  } else if (key.compare(0, 2, "rw") == 0) {
    const urr::Call& x = urr::calls()[std::stoul(key.substr(2))];
    c->cd = unhex(x.calldata);
    c->router = unhex(x.router);
    c->value = unhex(x.value);
  } else if (key.compare(0, 3, "v4o") == 0) {
    c->cd = unhex(urv::v4_rejected()[std::stoul(key.substr(3))]);
    c->router = unhex("6ff5693b99212da76ad316178a184ab56d299b43");
  } else {
    c->cd = unhex(urv::v4_rejected()[std::stoul(key.substr(3))]);
  }
  for (const auto& ed : e.edits) c->cd[ed.first] = ed.second;
  return true;
}

std::string plan_diff(const UrPlan& p, const ure::Expect& e) {
  if (p.n != e.steps.size()) return "step count";
  for (size_t i = 0; i < p.n; i++) {
    const UrStep& a = p.steps[i];
    const ure::Step& b = e.steps[i];
    if ((int)a.kind != b.kind || hex(a.token_in, 20) != b.tin ||
        hex(a.token_out, 20) != b.tout || hex(a.recipient, 20) != b.rcpt ||
        hex(a.amount, 32) != b.amount || hex(a.limit, 32) != b.limit ||
        (int)a.payer_is_user != b.payer || a.expiration != b.exp) {
      return "step " + std::to_string(i);
    }
  }
  if (p.n_hooks != e.hooks.size()) return "hook count";
  for (size_t i = 0; i < p.n_hooks; i++)
    if (hex(p.hooks[i], 20) != e.hooks[i]) return "hook";
  return "";
}

std::vector<std::string> review_fields(const UrSummary& s) {
  return {std::to_string(s.exact_in), std::to_string(s.in_is_eth),
          std::to_string(s.out_is_eth), hex(s.token_in, 20),
          hex(s.token_out, 20), hex(s.amount_in, 32), hex(s.amount_out, 32),
          hex(s.recipient, 20), std::to_string(s.recipient_is_sender),
          std::to_string(s.has_permit), hex(s.permit_token, 20),
          hex(s.permit_amount, 32), std::to_string(s.permit_expiration),
          std::to_string(s.has_fee), std::to_string(s.fee_bips),
          hex(s.fee_amount, 32), hex(s.fee_recipient, 20)};
}

std::string commands_hex(const std::vector<uint8_t>& cd) {
  const size_t n = command_count(cd), at = 4 + word(cd, 4) + 32;
  return n > 16 ? "?" : hex(cd.data() + at, n);
}

}  // namespace

TEST(UniswapUrModel, EveryCallReadsAsThePythonModelReadsIt) {
  size_t calls = 0, decoded = 0, reviewed = 0, sample_reviewed = 0;
  std::map<std::string, size_t> refused;
  uint32_t seed = 4000;
  for (const auto& e : ure::all()) {
    if (!e.base.empty()) continue;  // mutants: below
    Case c;
    ASSERT_TRUE(case_for(e, &c)) << e.key;
    calls++;
    /* A call read with the other V4 layout is not laid out in order for it:
     * the forward-only decoder may refuse more, never read differently. */
    const bool cross = e.key.compare(0, 3, "v4y") == 0;
    for (const auto& ch : chunkings(c.cd.size(), seed++)) {
      Outcome got = stream_decode(c.cd, ch, c.router.data());
      if (cross && !got.ok) continue;
      ASSERT_EQ(got.ok, e.decoded) << e.key;
      if (!got.ok) continue;
      ASSERT_EQ(plan_diff(got.plan, e), "") << e.key;
      UrSummary s;
      const bool ok = ur_summarize(&got.plan, c.router.data(),
                                   c.value.data(), &s);
      ASSERT_EQ(ok, e.reviewed) << e.key;
      if (ok) {
        ASSERT_EQ(review_fields(s), e.review) << e.key;
        ASSERT_EQ(s.n_hooks, got.plan.n_hooks);
      }
    }
    decoded += e.decoded;
    reviewed += e.reviewed;
    if (e.key.compare(0, 2, "0x") == 0) {
      sample_reviewed += e.reviewed;
      if (!e.reviewed)
        refused[std::string(e.decoded ? "no review " : "refused ") +
                commands_hex(c.cd)]++;
    }
  }
  printf("Python model: %zu calls, %zu decoded, %zu reviewed\n",
         calls, decoded, reviewed);
  printf("D-021 sample: %zu of 1000 reviewed end to end; not reviewed:\n",
         sample_reviewed);
  for (const auto& r : refused) printf("  %zu  %s\n", r.second, r.first.c_str());
  EXPECT_GE(sample_reviewed, 990u);
}

/* Byte edits inside the V4 inputs of real calls. The C decoder reads forward
 * only and may refuse more; whatever it accepts it reads as Python does. */
TEST(UniswapUrModel, MutatedV4CallsNeverReadDifferently) {
  size_t tried = 0, both = 0, stricter = 0;
  for (const auto& e : ure::all()) {
    if (e.base.empty()) continue;
    Case c;
    ASSERT_TRUE(case_for(e, &c)) << e.key;
    tried++;
    Outcome got =
        stream_decode(c.cd, chunkings(c.cd.size(), tried)[3], c.router.data());
    if (!got.ok) {
      stricter += e.decoded;
      continue;
    }
    ASSERT_TRUE(e.decoded) << e.key;
    ASSERT_EQ(plan_diff(got.plan, e), "") << e.key;
    UrSummary s;
    const bool ok = ur_summarize(&got.plan, c.router.data(), c.value.data(),
                                 &s);
    ASSERT_EQ(ok, e.reviewed) << e.key;
    if (ok) ASSERT_EQ(review_fields(s), e.review) << e.key;
    both++;
  }
  printf("V4 mutations: %zu tried, %zu accepted by both, %zu refused only by "
         "the device\n", tried, both, stricter);
  EXPECT_GE(tried, 2000u);
}

/* Where the 7.16 summarizer (162bc884f) produced a review, the general one
 * produces the same review. It also reviews more (routes through the
 * router, V4); those are the model's. */
TEST(UniswapUrModel, SameReviewAsThe716SummarizerWhereItReviewed) {
  size_t same = 0, more = 0;
  auto check = [&](const std::vector<uint8_t>& cd,
                   const std::vector<uint8_t>& router,
                   const std::vector<uint8_t>& value, const std::string& tx) {
    UroPlan op;
    UroSummary os;
    UrPlan plan;
    UrSummary s;
    const bool dec = ur_decode(cd.data(), cd.size(), router.data(), &plan);
    const bool now = dec && ur_summarize(&plan, router.data(), value.data(), &s);
    if (!in_oracle_scope(cd) || !ur_oracle_decode(cd.data(), cd.size(), &op) ||
        !ur_oracle_summarize(&op, router.data(), value.data(), &os)) {
      more += now;
      return;
    }
    ASSERT_TRUE(now) << tx;
    EXPECT_EQ(s.exact_in, os.exact_in) << tx;
    EXPECT_EQ(s.in_is_eth, os.in_is_eth) << tx;
    EXPECT_EQ(s.out_is_eth, os.out_is_eth) << tx;
    EXPECT_EQ(hex(s.token_in, 20), hex(os.token_in, 20)) << tx;
    EXPECT_EQ(hex(s.token_out, 20), hex(os.token_out, 20)) << tx;
    EXPECT_EQ(hex(s.amount_in, 32), hex(os.amount_in, 32)) << tx;
    EXPECT_EQ(hex(s.amount_out, 32), hex(os.amount_out, 32)) << tx;
    EXPECT_EQ(hex(s.recipient, 20), hex(os.recipient, 20)) << tx;
    EXPECT_EQ(s.recipient_is_sender, os.recipient_is_sender) << tx;
    EXPECT_EQ(s.has_permit, os.has_permit) << tx;
    EXPECT_EQ(hex(s.permit_amount, 32), hex(os.permit_amount, 32)) << tx;
    EXPECT_EQ(s.permit_expiration, os.permit_expiration) << tx;
    EXPECT_EQ(s.has_fee, os.has_fee) << tx;
    EXPECT_EQ(s.fee_bips, os.fee_bips) << tx;
    EXPECT_EQ(s.n_hooks, 0);
    same++;
  };
  for (const auto& v : urv::accepted())
    check(unhex(v.calldata), unhex(v.router), unhex(v.value), v.tx);
  for (const auto& c : urs::calls())
    check(c.calldata, base_router(), c.value, c.tx);
  printf("7.16 reviews reproduced: %zu; reviewed now and not by 7.16: %zu\n",
         same, more);
  EXPECT_GT(same, 500u);
}

/* ---- V4 refusals, on a real ETH -> token V4 swap ---- */
namespace {
/* Byte positions inside the first V4_SWAP input of a canonical call. */
struct V4Map {
  size_t in;       // the input's payload
  size_t acts;     // first action byte
  size_t heads;    // params heads
  size_t p[4];     // params' payloads
  size_t sw;       // swap struct
  size_t path;     // PathKey[] length word
  size_t pk0;      // first PathKey
};

bool map_v4(const std::vector<uint8_t>& cd, V4Map* m) {
  const size_t n = command_count(cd), cmds = 4 + word(cd, 4) + 32;
  const size_t io = 4 + word(cd, 4 + 32), h = io + 32;
  for (size_t k = 0; k < n; k++) {
    if (cd[cmds + k] != 0x10) continue;
    m->in = h + word(cd, h + 32 * k) + 32;
    m->acts = m->in + word(cd, m->in) + 32;
    m->heads = m->in + word(cd, m->in + 32) + 32;
    for (size_t a = 0; a < 3; a++) m->p[a] = m->heads + word(cd, m->heads + 32 * a) + 32;
    m->sw = m->p[0] + word(cd, m->p[0]);
    m->path = m->sw + word(cd, m->sw + 32);
    m->pk0 = m->path + 32 + word(cd, m->path + 32);
    return true;
  }
  return false;
}

/* A sample call that is one V4_SWAP of SWAP_EXACT_IN, SETTLE, TAKE. */
const urs::Call* v4_swap_call(bool hooked) {
  for (const auto& c : urs::calls()) {
    V4Map m;
    if (command_count(c.calldata) != 1 || !map_v4(c.calldata, &m)) continue;
    const std::vector<uint8_t>& cd = c.calldata;
    if (cd[m.acts] != 0x07 || cd[m.acts + 1] != 0x0b || cd[m.acts + 2] != 0x0e ||
        word(cd, m.acts - 32) != 3)
      continue;
    bool has_hook = false;
    for (size_t i = 0; i < 20; i++) has_hook = has_hook || cd[m.pk0 + 108 + i];
    if (has_hook != hooked) continue;
    UrPlan plan;
    UrSummary s;
    if (ur_decode(cd.data(), cd.size(), base_router().data(), &plan) &&
        ur_summarize(&plan, base_router().data(), c.value.data(), &s))
      return &c;
  }
  return nullptr;
}

bool decodes(const std::vector<uint8_t>& cd) {
  UrPlan plan;
  return ur_decode(cd.data(), cd.size(), base_router().data(), &plan);
}

bool reviews(const std::vector<uint8_t>& cd, const std::vector<uint8_t>& value,
             UrSummary* s = nullptr) {
  UrPlan plan;
  UrSummary tmp;
  return ur_decode(cd.data(), cd.size(), base_router().data(), &plan) &&
         ur_summarize(&plan, base_router().data(), value.data(), s ? s : &tmp);
}
}  // namespace

TEST(UniswapUrV4, RealSwapReviewsWithItsLimits) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(ur_decode(c->calldata.data(), c->calldata.size(), base_router().data(), &plan));
  ASSERT_EQ(plan.n, 1);
  EXPECT_EQ(plan.steps[0].kind, UR_V4_SWAP_EXACT_IN);
  ASSERT_TRUE(ur_summarize(&plan, base_router().data(), c->value.data(), &s));
  EXPECT_TRUE(s.exact_in);
  EXPECT_EQ(hex(s.amount_out, 32), hex(plan.steps[0].limit, 32));
  EXPECT_EQ(s.n_hooks, 0);
  // Another router's V4 layout is not this one: refused there.
  std::vector<uint8_t> other = base_router();
  other[19] ^= 1;
  EXPECT_FALSE(ur_summarize(&plan, other.data(), c->value.data(), &s));
}

TEST(UniswapUrV4, HooksAreAlwaysInTheReview) {
  const urs::Call* c = v4_swap_call(true);
  ASSERT_NE(c, nullptr);
  UrSummary s;
  ASSERT_TRUE(reviews(c->calldata, c->value, &s));
  ASSERT_EQ(s.n_hooks, 1);
  V4Map m;
  ASSERT_TRUE(map_v4(c->calldata, &m));
  EXPECT_EQ(hex(s.hooks[0], 20), hex(c->calldata.data() + m.pk0 + 108, 20));
  // A hook address wider than 160 bits is refused, not truncated.
  std::vector<uint8_t> cd = c->calldata;
  cd[m.pk0 + 96] = 1;
  EXPECT_FALSE(decodes(cd));
  // hookData is opaque input to the hook: refused.
  cd = c->calldata;
  cd[m.pk0 + word(cd, m.pk0 + 128) + 31] = 1;
  EXPECT_FALSE(decodes(cd));
}

TEST(UniswapUrV4, UnknownOrExtraActionsAreRefused) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  V4Map m;
  ASSERT_TRUE(map_v4(c->calldata, &m));
  std::vector<uint8_t> cd = c->calldata;
  cd[m.acts + 1] = 0x0c;  // SETTLE_ALL
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.acts] = 0x06;  // SWAP_EXACT_IN_SINGLE
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.acts - 1] = 4;  // four actions (the fourth is 0x00), three params
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.heads - 1] = 2;  // two params for three actions
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.heads - 1] = 4;  // four params
  EXPECT_FALSE(decodes(cd));
}

TEST(UniswapUrV4, AmountSentinelsAreNotMisread) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  V4Map m;
  ASSERT_TRUE(map_v4(c->calldata, &m));
  std::vector<uint8_t> cd = c->calldata;
  // SETTLE after the swap pays exactly the debt (OPEN_DELTA), nothing else.
  cd[m.p[1] + 63] = 5;
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.p[1] + 32] = 0x80;  // CONTRACT_BALANCE
  EXPECT_FALSE(decodes(cd));
  // A swap-first exact input names its amount (OPEN_DELTA would spend
  // credit nobody shows).
  cd = c->calldata;
  memset(cd.data() + m.sw + 96, 0, 32);
  EXPECT_FALSE(decodes(cd));
  // amountIn wider than uint128.
  cd = c->calldata;
  cd[m.sw + 96 + 15] = 1;
  EXPECT_FALSE(decodes(cd));
  // TAKE of a fixed amount after an exact-input swap.
  cd = c->calldata;
  cd[m.p[2] + 95] = 1;
  EXPECT_FALSE(decodes(cd));
  // SETTLE or TAKE of another currency than the swap's.
  cd = c->calldata;
  cd[m.p[1] + 31] ^= 1;
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  cd[m.p[2] + 31] ^= 1;
  EXPECT_FALSE(decodes(cd));
}

TEST(UniswapUrV4, OutputLeftInTheRouterIsNotReviewed) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  V4Map m;
  ASSERT_TRUE(map_v4(c->calldata, &m));
  std::vector<uint8_t> cd = c->calldata;
  memset(cd.data() + m.p[2] + 32, 0, 32);
  cd[m.p[2] + 63] = UR_RECIPIENT_ADDRESS_THIS;  // TAKE to the router, then nothing
  ASSERT_TRUE(decodes(cd));
  EXPECT_FALSE(reviews(cd, c->value));
}

TEST(UniswapUrV4, NestedOffsetsMustPointForward) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  V4Map m;
  ASSERT_TRUE(map_v4(c->calldata, &m));
  std::vector<uint8_t> cd = c->calldata;
  put_word(&cd, m.heads + 32, word(cd, m.heads));  // SETTLE reads the swap's bytes
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  put_word(&cd, m.p[0], 0);  // swap struct on top of its own offset word
  EXPECT_FALSE(decodes(cd));
  cd = c->calldata;
  put_word(&cd, m.in + 32, 0);  // params on top of the actions offset
  EXPECT_FALSE(decodes(cd));
  // A PathKey array claiming more keys than are there.
  cd = c->calldata;
  cd[m.path + 31] += 1;
  EXPECT_FALSE(decodes(cd));
  // Truncated inside the V4 input, at every word.
  cd = c->calldata;
  for (size_t cut = m.in; cut < m.pk0 + 160; cut += 32) {
    std::vector<uint8_t> t(cd.begin(), cd.begin() + cut);
    EXPECT_FALSE(decodes(t)) << cut;
  }
}

/* ---- V4 on the other listed routers (uniswap_ur_v4_routers.h) ----
 * Real calls to Ethereum, Base and Arbitrum routers. UniswapUrModel checks
 * every one, in every chunking, field by field against the Python model,
 * read with its own router's layout (v4x) and with the other one (v4y). */
TEST(UniswapUrV4Routers, OnlySwapFirstTokenInputsPayActualDebt) {
  // UR 2.0: Ethereum PERMIT + SWAP/SETTLE/TAKE and Arbitrum SETTLE/SWAP/TAKE.
  size_t covered = 0;
  for (const auto& x : urx::calls()) {
    const bool swap_first = x.tx.rfind("0x2a00d7d0b905", 0) == 0;
    if (!swap_first && x.tx.rfind("0x1029aee33e64", 0) != 0) continue;
    SCOPED_TRACE(x.tx);
    const auto cd = unhex(x.calldata), r = unhex(x.router),
               value = unhex(x.value);
    UrPlan plan;
    UrSummary s;
    ASSERT_TRUE(is_ur20(x.router));
    ASSERT_TRUE(ur_decode(cd.data(), cd.size(), r.data(), &plan));
    ASSERT_EQ(2u, plan.n);
    const UrStep& swap = plan.steps[swap_first ? 1 : 0];
    ASSERT_EQ(UR_V4_SWAP_EXACT_IN, swap.kind);
    ASSERT_TRUE(swap.payer_is_user);
    EXPECT_EQ(swap_first, swap.settle_actual_debt);
    ASSERT_TRUE(ur_summarize(&plan, r.data(), value.data(), &s));
    EXPECT_TRUE(s.exact_in);
    EXPECT_TRUE(s.minimum_out);
    EXPECT_EQ(swap_first, s.maximum_in);
    EXPECT_EQ(hex(swap.amount, 32), hex(s.amount_in, 32));
    ++covered;
  }
  EXPECT_EQ(2u, covered);
}

TEST(UniswapUrV4Routers, EachListedRouterReviewsRealV4Calls) {
  std::map<std::string, size_t> reviewed;
  for (const auto& x : urx::calls()) {
    std::vector<uint8_t> cd = unhex(x.calldata), r = unhex(x.router),
                         value = unhex(x.value);
    UrPlan plan;
    UrSummary s;
    bool v4 = false;
    if (!ur_decode(cd.data(), cd.size(), r.data(), &plan)) continue;
    for (size_t i = 0; i < plan.n; i++)
      v4 = v4 || plan.steps[i].kind == UR_V4_SWAP_EXACT_IN;
    if (v4 && ur_summarize(&plan, r.data(), value.data(), &s))
      reviewed[x.router]++;
  }
  for (const char* r : {"66a9893cc07d91d95644aedd05d03f95e1dba8af",   // ETH 2.0
                        "4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca",   // ETH 2.1.1
                        "23617e59a5925b2a4bf75d73ff6711cd0b29de85",   // ETH 2.1.2
                        "6ff5693b99212da76ad316178a184ab56d299b43",   // Base 2.0
                        "a51afafe0263b40edaef0df8781ea9aa03e381a3",   // Arb 2.0
                        "2d01411773c8c24805306e89a41f7855c3c4fe65"})  // Arb 2.1.2
    EXPECT_GE(reviewed[r], 1u) << r;
}

/* The V4 layout belongs to the router: read with the other one, a real
 * call is refused or reads as another swap (minHopPriceX36's offset taken
 * for the amount). Never the same review, so the table cannot be loosened
 * to "any UR". */
TEST(UniswapUrV4Routers, TheOtherLayoutNeverReadsTheSameSwap) {
  size_t misread = 0, refused = 0;
  for (const auto& x : urx::calls()) {
    std::vector<uint8_t> cd = unhex(x.calldata), r = unhex(x.router),
                         o = other_layout(x.router), value = unhex(x.value);
    UrPlan own, other;
    UrSummary a, b;
    if (!ur_decode(cd.data(), cd.size(), r.data(), &own) ||
        !ur_summarize(&own, r.data(), value.data(), &a))
      continue;
    if (!ur_decode(cd.data(), cd.size(), o.data(), &other) ||
        !ur_summarize(&other, o.data(), value.data(), &b)) {
      refused++;
      continue;
    }
    EXPECT_NE(review_fields(a), review_fields(b)) << x.tx;
    misread++;
  }
  printf("other layout: %zu refused, %zu read as another swap\n", refused,
         misread);
  EXPECT_GT(refused + misread, 0u);
}

/* User-paid exact-output V4 swaps require a router that reverts on any
 * underfill (UR 2.1.2, V4ExactOutputUnfilled). UR 2.1.1 reads the same
 * bytes the same way, but takes what the pool gave. */
TEST(UniswapUrV4Routers, ExactOutputOnlyWhereDeliveredInFull) {
  const std::vector<uint8_t> eth211 =
      unhex("4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca");
  const std::vector<uint8_t> eth212 =
      unhex("23617e59a5925b2a4bf75d73ff6711cd0b29de85");
  size_t n = 0;
  for (const auto& c : urs::calls()) {
    UrPlan plan, same;
    UrSummary s, t;
    if (!ur_decode(c.calldata.data(), c.calldata.size(), base_router().data(),
                   &plan) ||
        !ur_summarize(&plan, base_router().data(), c.value.data(), &s))
      continue;
    bool out = false;
    for (size_t i = 0; i < plan.n; i++)
      out = out || plan.steps[i].kind == UR_V4_SWAP_EXACT_OUT;
    if (!out) continue;
    ASSERT_TRUE(
        ur_decode(c.calldata.data(), c.calldata.size(), eth211.data(), &same))
        << c.tx;
    EXPECT_EQ(memcmp(&plan, &same, sizeof(plan)), 0) << c.tx;
    EXPECT_FALSE(ur_summarize(&same, eth211.data(), c.value.data(), &t))
        << c.tx;
    n++;
  }
  EXPECT_GT(n, 0u);
  /* A built exact-output swap: refused on 2.0 and 2.1.1, reviewed on 2.1.2. */
  UrPlan p = {};
  p.n = 1;
  UrStep& sw = p.steps[0];
  sw.kind = UR_V4_SWAP_EXACT_OUT;
  memset(sw.token_in, 0x11, 20);
  memset(sw.token_out, 0x22, 20);
  sw.recipient[19] = UR_RECIPIENT_MSG_SENDER;
  sw.amount[31] = 100;
  sw.limit[31] = 120;
  sw.payer_is_user = true;
  const uint8_t value[32] = {0};
  UrSummary s;
  ASSERT_TRUE(ur_summarize(&p, eth212.data(), value, &s));
  EXPECT_FALSE(s.exact_in);
  EXPECT_EQ(s.amount_out[31], 100);
  EXPECT_FALSE(s.minimum_out);
  EXPECT_FALSE(ur_summarize(&p, eth211.data(), value, &s));
  EXPECT_FALSE(ur_summarize(
      &p, unhex("66a9893cc07d91d95644aedd05d03f95e1dba8af").data(), value, &s));
  sw.kind = UR_V4_SWAP_EXACT_IN;  // control: exact input is reviewed on both
  EXPECT_TRUE(ur_summarize(&p, eth211.data(), value, &s));

  /* UrStep retains only the endpoints, so A -> B -> A -> C and A -> C
   * look alike here. A SWEEP of C cannot cap the user's debt in A if
   * an intermediate hop underfills. */
  p.n = 2;
  sw.kind = UR_V4_SWAP_EXACT_OUT;
  sw.recipient[19] = UR_RECIPIENT_ADDRESS_THIS;
  UrStep& sweep = p.steps[1];
  sweep.kind = UR_SWEEP;
  memcpy(sweep.token_in, sw.token_out, 20);
  sweep.recipient[19] = UR_RECIPIENT_MSG_SENDER;
  sweep.amount[31] = 90;
  EXPECT_FALSE(ur_summarize(&p, eth211.data(), value, &s));
  EXPECT_FALSE(ur_summarize(
      &p, unhex("66a9893cc07d91d95644aedd05d03f95e1dba8af").data(), value, &s));
  ASSERT_TRUE(ur_summarize(&p, eth212.data(), value, &s));
  EXPECT_TRUE(s.maximum_in);
  EXPECT_EQ(120, s.amount_in[31]);
  EXPECT_EQ(100, s.amount_out[31]);
}

/* A router not in V4_ROUTERS: V4_SWAP is not decoded at all (no layout to
 * read it with); its V2/V3 commands still are. */
TEST(UniswapUrV4Routers, UnlistedRouterDoesNotDecodeV4) {
  const urs::Call* c = v4_swap_call(false);
  ASSERT_NE(c, nullptr);
  UrPlan plan;
  std::vector<uint8_t> other = base_router();
  other[19] ^= 1;
  EXPECT_FALSE(
      ur_decode(c->calldata.data(), c->calldata.size(), other.data(), &plan));
  EXPECT_EQ(plan.n, 0);
  for (const char* r : {"3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",   // UR 1.2
                        "8ac7bee993bb44dab564ea4bc9ea67bf9eb5e743",   // World Chain 2.0, not listed
                        "fdf682f51fe81aa4898f0ae2163d8a55c127fbc7"}) {
    EXPECT_FALSE(ur_decode(c->calldata.data(), c->calldata.size(),
                           unhex(r).data(), &plan)) << r;
  }
  std::vector<uint8_t> cd = sample(UR_V3_SWAP_EXACT_IN);
  EXPECT_TRUE(ur_decode(cd.data(), cd.size(), other.data(), &plan));
}

/* Deployments on Polygon, BNB Chain and Avalanche whose v4-periphery sources
 * are file-for-file identical to the Base deployment of the same version
 * (sourcify): each reads the same calls the Base router reads, and not the
 * other layout's. */
TEST(UniswapUrV4Routers, SourceIdenticalDeploymentsReadLikeTheirVersion) {
  const urs::Call* c = v4_swap_call(false);  // UR 2.1.2 layout
  ASSERT_NE(c, nullptr);
  UrPlan want;
  ASSERT_TRUE(ur_decode(c->calldata.data(), c->calldata.size(),
                        base_router().data(), &want));
  for (const char* r : {"dc264714f68d84cf29bc605589405e78bdbe7c9f",    // 2.1.2
                        "661e93cca42afacb172121ef892830ca3b70f08d",    // 2.1.2
                        "8b844f885672f333bc0042cb669255f93a4c1e6b"}) {  // 2.1.1
    UrPlan got;
    ASSERT_TRUE(ur_decode(c->calldata.data(), c->calldata.size(),
                          unhex(r).data(), &got)) << r;
    EXPECT_EQ(0, memcmp(&got, &want, sizeof(got))) << r;
  }
  /* UR 2.0 layout calls: the older routers read them, the 2.1.x never. */
  size_t read = 0;
  for (const auto& h : urv::v4_rejected()) {
    std::vector<uint8_t> cd = unhex(h);
    UrPlan plan;
    for (const char* r : {"1095692a6237d83c6a72f3f5efedb9a670c49223",
                          "1906c1d672b88cd1b9ac7593301ca990f94eae07"}) {
      read += ur_decode(cd.data(), cd.size(), unhex(r).data(), &plan);
    }
    EXPECT_FALSE(ur_decode(cd.data(), cd.size(),
                           unhex("dc264714f68d84cf29bc605589405e78bdbe7c9f").data(),
                           &plan));
  }
  EXPECT_GT(read, 0u);
}

/* ---- Other wallets' public calls (uniswap_ur_realworld.h) ----
 * Calls in the command shapes the Uniswap app sends, reverted ones
 * included. UniswapUrModel checks each, in every chunking, against the
 * Python model (rw lines). */

#if __has_include("uniswap_ur_local.h")
/* Opt-in, local only: a private wallet history in uniswap_ur_local.h
 * (gitignored; gen_ur_vectors.py local FILE). Every call that succeeded
 * on-chain is reviewed; the only refusals are calls that could not do what
 * they say, and reverted. */
#include "uniswap_ur_local.h"
TEST(UniswapUrLocal, EverySuccessfulCallIsReviewed) {
  size_t reviewed = 0, succeeded = 0, permit_misses = 0, wrap_unpaid = 0;
  for (const auto& c : url::calls()) {
    std::vector<uint8_t> cd = unhex(c.calldata), r = unhex(c.router),
                         value = unhex(c.value);
    UrPlan plan;
    UrSummary s;
    ASSERT_TRUE(ur_decode(cd.data(), cd.size(), r.data(), &plan)) << c.tx;
    succeeded += c.ok;
    if (ur_summarize(&plan, r.data(), value.data(), &s)) {
      reviewed++;
      continue;
    }
    ASSERT_FALSE(c.ok) << "a successful call is refused: " << c.tx;
    const UrStep& first = plan.steps[0];
    const bool no_value =
        std::all_of(value.begin(), value.end(), [](uint8_t b) { return !b; });
    const UrStep& swap = plan.steps[1];
    if (plan.n == 2 && first.kind == UR_PERMIT2_PERMIT && swap.payer_is_user &&
        (memcmp(first.token_out, r.data(), 20) != 0 ||
         memcmp(first.token_in, swap.token_in, 20) != 0)) {
      /* The permit is for another spender or another token than the one
       * the swap pulls from the user: the swap has no allowance. */
      permit_misses++;
    } else if (first.kind == UR_WRAP_ETH && no_value) {
      wrap_unpaid++;  // wraps ETH the call does not send
    } else {
      ADD_FAILURE() << "refused for another reason: " << c.tx;
    }
  }
  EXPECT_GT(succeeded, 0u);
  printf("local history: %zu calls, %zu succeeded, %zu reviewed; refused: "
         "%zu permits that miss the swap, %zu wraps of unsent ETH\n",
         url::calls().size(), succeeded, reviewed, permit_misses, wrap_unpaid);
}
#endif

/* The app's fee on an exact-output swap: a TRANSFER of a fixed amount of
 * the output token, then the SWEEP that delivers the rest, then leftover
 * ETH back (real Ethereum and Optimism calls, ETH -> token). The review
 * states the fee as that amount, and "You receive" is the SWEEP's minimum,
 * after the fee, not the swap's output. */
TEST(UniswapUr, ExactOutputTransferFeeIsReviewed) {
  size_t n = 0;
  for (const auto& c : urr::calls()) {
    std::vector<uint8_t> cd = unhex(c.calldata), r = unhex(c.router),
                         value = unhex(c.value);
    UrPlan plan;
    UrSummary s;
    if (!ur_decode(cd.data(), cd.size(), r.data(), &plan) || plan.n != 5 ||
        plan.steps[2].kind != UR_TRANSFER)
      continue;
    ASSERT_EQ(plan.steps[0].kind, UR_WRAP_ETH);
    ASSERT_EQ(plan.steps[1].kind, UR_V3_SWAP_EXACT_OUT);
    ASSERT_EQ(plan.steps[3].kind, UR_SWEEP);
    ASSERT_EQ(plan.steps[4].kind, UR_UNWRAP_WETH);
    const UrStep &swap = plan.steps[1], &fee = plan.steps[2],
                 &sweep = plan.steps[3];
    ASSERT_TRUE(ur_summarize(&plan, r.data(), value.data(), &s)) << c.tx;
    EXPECT_FALSE(s.exact_in);
    EXPECT_TRUE(s.in_is_eth);
    EXPECT_FALSE(s.out_is_eth);
    EXPECT_EQ(hex(s.amount_in, 32), c.value);
    EXPECT_EQ(hex(s.token_out, 20), hex(swap.token_out, 20));
    EXPECT_EQ(hex(s.amount_out, 32), hex(sweep.amount, 32));
    EXPECT_NE(hex(s.amount_out, 32), hex(swap.amount, 32));
    EXPECT_EQ(hex(s.recipient, 20), hex(sweep.recipient, 20));
    EXPECT_TRUE(s.has_fee);
    EXPECT_EQ(s.fee_bips, 0);
    EXPECT_EQ(hex(s.fee_amount, 32), hex(fee.amount, 32));
    EXPECT_EQ(hex(s.fee_recipient, 20), hex(fee.recipient, 20));

    UrPlan m = plan;  // the fee after the SWEEP that delivers the token
    std::swap(m.steps[2], m.steps[3]);
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // another token
    m.steps[2].token_in[19] ^= 1;
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // everything the router holds
    memset(m.steps[2].amount, 0, 32);
    m.steps[2].amount[0] = 0x80;
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // nothing
    memset(m.steps[2].amount, 0, 32);
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // kept in the router, by placeholder or by address
    memset(m.steps[2].recipient, 0, 20);
    m.steps[2].recipient[19] = UR_RECIPIENT_ADDRESS_THIS;
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    memcpy(m.steps[2].recipient, r.data(), 20);
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // to the payer: the screen would read "to 0x..01"
    memset(m.steps[2].recipient, 0, 20);
    m.steps[2].recipient[19] = UR_RECIPIENT_MSG_SENDER;
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // a second fee
    m.steps[5] = m.steps[3];
    m.steps[3] = fee;
    m.steps[3].kind = UR_PAY_PORTION;
    memset(m.steps[3].amount, 0, 32);
    m.steps[3].amount[31] = 25;
    std::swap(m.steps[4], m.steps[5]);  // ... TRANSFER, PAY_PORTION, SWEEP, UNWRAP
    m.n = 6;
    ASSERT_EQ(m.steps[4].kind, UR_SWEEP);
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    m = plan;  // no SWEEP: nothing reaches the user after the fee
    m.steps[3] = m.steps[4];
    m.n = 4;
    EXPECT_FALSE(ur_summarize(&m, r.data(), value.data(), &s)) << c.tx;
    n++;
  }
  EXPECT_EQ(n, 6u);
}

namespace {
/* execute(bytes,bytes[],uint256) with `n` SWEEP commands. */
std::vector<uint8_t> sweeps_call(size_t n) {
  std::vector<uint8_t> b = {0x35, 0x93, 0x56, 0x4c};
  auto w = [&b](uint64_t v) {
    b.insert(b.end(), 24, 0);
    for (int i = 7; i >= 0; i--) b.push_back((uint8_t)(v >> (8 * i)));
  };
  const size_t cmd_words = (n + 31) / 32;
  w(0x60);
  w(0x60 + 32 + 32 * cmd_words);
  w(0xffffffff);
  w(n);
  for (size_t k = 0; k < 32 * cmd_words; k++) b.push_back(k < n ? 0x04 : 0);
  w(n);
  for (size_t k = 0; k < n; k++) w(32 * n + 128 * k);
  for (size_t k = 0; k < n; k++) {
    w(96);
    w(0x1111111111111111ull);  // token
    w(UR_RECIPIENT_MSG_SENDER);
    w(1);  // minimum
  }
  return b;
}
}  // namespace

/* UR_MAX_STEPS commands decode; one more is refused, not truncated. */
TEST(UniswapUr, StepLimitIsExact) {
  UrPlan plan;
  std::vector<uint8_t> cd = sweeps_call(UR_MAX_STEPS);
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  EXPECT_EQ(plan.n, UR_MAX_STEPS);
  cd = sweeps_call(UR_MAX_STEPS + 1);
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  EXPECT_EQ(plan.n, 0);
}

/* The routers read the SWEEP minimum as uint160: a wider word would show a
 * floor they never enforce (2^200 reads as 0 on chain). */
TEST(UniswapUr, SweepMinimumWiderThanUint160IsNotDecoded) {
  UrPlan plan;
  std::vector<uint8_t> cd = sweeps_call(1);
  cd[cd.size() - 32 + 12] = 0x01;  // 2^152: still a uint160
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
  cd[cd.size() - 32 + 11] = 0x01;  // bit 160: above it
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), base_router().data(), &plan));
}

/* A real Base call of seven commands (D-021 sample, 0xdb7e9fc6...): a wrap,
 * three legs into one token (one V3, two V3 into USDC and on through V4),
 * and the sweep that delivers it. */
TEST(UniswapUr, SevenCommandSplitIsReviewed) {
  const urs::Call* x = nullptr;
  for (const auto& c : urs::calls())
    if (c.tx.rfind("0xdb7e9fc6", 0) == 0) x = &c;
  ASSERT_NE(x, nullptr);
  const std::vector<uint8_t>& r = base_router();
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(ur_decode(x->calldata.data(), x->calldata.size(), r.data(),
                        &plan));
  EXPECT_EQ(plan.n, 7);
  ASSERT_TRUE(ur_summarize(&plan, r.data(), x->value.data(), &s));
  EXPECT_TRUE(s.exact_in);
  EXPECT_TRUE(s.in_is_eth);
  EXPECT_FALSE(s.out_is_eth);
  EXPECT_EQ(hex(s.amount_out, 32), hex(plan.steps[6].amount, 32));
}

/* A real Polygon UR 2.1.1 call (0x2f395bc3...): USDC pulled by
 * PERMIT2_TRANSFER_FROM, an exact-output split into a token through V3 and
 * V4, the leftover WETH swapped back to USDC, two SETTLE-only V4 commands,
 * then the SWEEPs of the token and of the USDC rest to the user. */
namespace {
const char kPolyXferExactOut[] =
    "3593564c0000000000000000000000000000000000000000000000000000000000000060"
    "00000000000000000000000000000000000000000000000000000000000000a000000000"
    "0000000000000000000000000000000000000000000000006b19d7c90000000000000000"
    "000000000000000000000000000000000000000000000008021001100010040400000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000080000000000000000000000000000000000000000"
    "000000000000000000000100000000000000000000000000000000000000000000000000"
    "000000000000018000000000000000000000000000000000000000000000000000000000"
    "0000038000000000000000000000000000000000000000000000000000000000000004e0"
    "000000000000000000000000000000000000000000000000000000000000090000000000"
    "00000000000000000000000000000000000000000000000000000a600000000000000000"
    "000000000000000000000000000000000000000000000bc0000000000000000000000000"
    "0000000000000000000000000000000000000c4000000000000000000000000000000000"
    "000000000000000000000000000000600000000000000000000000003c499c542cef5e38"
    "11e1192ce70d8cc03d5c3359000000000000000000000000000000000000000000000000"
    "000000000000000200000000000000000000000000000000000000000000000000000000"
    "0020dbc300000000000000000000000000000000000000000000000000000000000001e0"
    "000000000000000000000000000000000000000000000000000000000000004000000000"
    "000000000000000000000000000000000000000000000000000000800000000000000000"
    "0000000000000000000000000000000000000000000000020b0b00000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000020000000000000000000000000000000000000000"
    "000000000000000000000040000000000000000000000000000000000000000000000000"
    "00000000000000c000000000000000000000000000000000000000000000000000000000"
    "000000600000000000000000000000007ceb23fd6bc0add59e62ac25578270cff1b9f619"
    "800000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000060000000000000000000000000"
    "7e13b43065380acdec1c2d138c579cbbbafa073180000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000014000000000000000000000000000000000000000000000000000000000"
    "000000020000000000000000000000000000000000000000000000000004d7b77c7af5ba"
    "000000000000000000000000000000000000000000000000000000000020dbc300000000"
    "000000000000000000000000000000000000000000000000000000c00000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000012000000000000000000000000000000000"
    "0000000000000000000000000000002b7ceb23fd6bc0add59e62ac25578270cff1b9f619"
    "0001f43c499c542cef5e3811e1192ce70d8cc03d5c335900000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000400"
    "000000000000000000000000000000000000000000000000000000000000004000000000"
    "000000000000000000000000000000000000000000000000000000800000000000000000"
    "000000000000000000000000000000000000000000000003090b0e000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000030000000000000000000000000000000000000000"
    "000000000000000000000060000000000000000000000000000000000000000000000000"
    "000000000000026000000000000000000000000000000000000000000000000000000000"
    "000002e000000000000000000000000000000000000000000000000000000000000001e0"
    "000000000000000000000000000000000000000000000000000000000000002000000000"
    "00000000000000007e13b43065380acdec1c2d138c579cbbbafa07310000000000000000"
    "0000000000000000000000000000000000000000000000a0000000000000000000000000"
    "00000000000000000000000000000000000001a000000000000000000000000000000000"
    "0000000000000036f813ab99061800000000000000000000000000000000000000000000"
    "000000000004d7b77c7af5b9000000000000000000000000000000000000000000000000"
    "000000000000000100000000000000000000000000000000000000000000000000000000"
    "000000200000000000000000000000007ceb23fd6bc0add59e62ac25578270cff1b9f619"
    "0000000000000000000000000000000000000000000000000000000000000bb800000000"
    "0000000000000000000000000000000000000000000000000000003c0000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000a000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000600000000000000000000000007ceb23fd6bc0add59e62ac25578270cf"
    "f1b9f6190000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000600000000000000000"
    "000000007e13b43065380acdec1c2d138c579cbbbafa0731000000000000000000000000"
    "000000000000000000000000000000000000000200000000000000000000000000000000"
    "0000000000000036f813ab99061800000000000000000000000000000000000000000000"
    "000000000000000000000140000000000000000000000000000000000000000000000000"
    "000000000000000280000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000c000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000120000000000000000000000000"
    "000000000000000000000000000000000000002b7ceb23fd6bc0add59e62ac25578270cf"
    "f1b9f6190001f43c499c542cef5e3811e1192ce70d8cc03d5c3359000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000001400000000000000000000000000000000000000000000000000000000000000040"
    "000000000000000000000000000000000000000000000000000000000000008000000000"
    "000000000000000000000000000000000000000000000000000000010b00000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000100000000000000000000000000000000"
    "000000000000000000000000000000200000000000000000000000000000000000000000"
    "0000000000000000000000600000000000000000000000007ceb23fd6bc0add59e62ac25"
    "578270cff1b9f61980000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000006000000000"
    "00000000000000007e13b43065380acdec1c2d138c579cbbbafa07310000000000000000"
    "000000000841e37760942d6a0842bd196d8f926c8abb3c9f000000000000000000000000"
    "000000000000000000000036f813ab990618000000000000000000000000000000000000"
    "000000000000000000000000000000600000000000000000000000003c499c542cef5e38"
    "11e1192ce70d8cc03d5c33590000000000000000000000000841e37760942d6a0842bd19"
    "6d8f926c8abb3c9f00000000000000000000000000000000000000000000000000000000"
    "00000000";
}  // namespace

TEST(UniswapUr, SettleOnlyNeedsNoFreeSlot) {
  const auto router = unhex("8b844f885672f333bc0042cb669255f93a4c1e6b");
  const auto source = unhex(kPolyXferExactOut);
  const size_t heads = 4 + word(source, 36) + 32;
  const size_t offset = heads + word(source, heads + 32);
  const size_t end = offset + 32 + word(source, offset);
  ASSERT_LE(end, source.size());
  // Isolate the first SETTLE-only command and exercise the streaming boundary
  // with an already full plan, including an unchanged final slot.
  std::vector<uint8_t> cd(source.begin(), source.begin() + heads + 32);
  put_word(&cd, 4 + word(cd, 4), 1);
  cd[4 + word(cd, 4) + 32] = 0x10;
  put_word(&cd, heads - 32, 1);
  put_word(&cd, heads, 32);
  cd.insert(cd.end(), source.begin() + offset, source.begin() + end);
  UrPlan plan{};
  UrStream stream{};
  ur_stream_begin(&stream, &plan, cd.size(), router.data());
  ASSERT_TRUE(ur_stream_feed(&stream, cd.data(), heads + 32));
  stream.nsteps = UR_MAX_STEPS;
  plan.steps[UR_MAX_STEPS - 1].amount[31] = 42;
  ASSERT_TRUE(
      ur_stream_feed(&stream, cd.data() + heads + 32, cd.size() - heads - 32));
  ASSERT_TRUE(ur_stream_finish(&stream));
  EXPECT_EQ(UR_MAX_STEPS, plan.n);
  EXPECT_EQ(42, plan.steps[UR_MAX_STEPS - 1].amount[31]);
}

TEST(UniswapUr, TransferFromExactOutputWithRefundIsReviewed) {
  const std::vector<uint8_t> r211 =
      unhex("8b844f885672f333bc0042cb669255f93a4c1e6b");
  const std::vector<uint8_t> r212 =
      unhex("dc264714f68d84cf29bc605589405e78bdbe7c9f");
  const std::vector<uint8_t> cd = unhex(kPolyXferExactOut);
  const uint8_t value[32] = {0};
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), r211.data(), &plan));
  ASSERT_EQ(plan.n, 6);  // the two SETTLE-only commands add no step
  ASSERT_TRUE(ur_summarize(&plan, r211.data(), value, &s));
  EXPECT_FALSE(s.exact_in);
  EXPECT_FALSE(s.in_is_eth);
  EXPECT_FALSE(s.out_is_eth);
  EXPECT_EQ(hex(s.token_in, 20), "3c499c542cef5e3811e1192ce70d8cc03d5c3359");
  EXPECT_EQ(hex(s.amount_in, 32), std::string(58, '0') + "20dbc3");
  EXPECT_EQ(hex(s.token_out, 20), "7e13b43065380acdec1c2d138c579cbbbafa0731");
  EXPECT_EQ(hex(s.amount_out, 32), std::string(46, '0') + "36f813ab9906180000");
  EXPECT_EQ(hex(s.recipient, 20), "0841e37760942d6a0842bd196d8f926c8abb3c9f");
  EXPECT_FALSE(s.has_fee);

  UrPlan m = plan;  // the USDC rest to someone else
  m.steps[5].recipient[0] ^= 1;
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // the refund leg delivered out of the router
  m.steps[3].recipient[0] ^= 1;
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // ... paid by the user
  m.steps[3].payer_is_user = true;
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // ... of a fixed amount
  m.steps[3].amount[0] = 0;
  m.steps[3].amount[31] = 1;
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // ... into another token
  m.steps[3].token_out[0] ^= 1;
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // ... spending the delivered token: it would drain the output
  memcpy(m.steps[3].token_in, m.steps[4].token_in, 20);
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  m = plan;  // 2.1.1's V4 exact output straight to the user
  memcpy(m.steps[2].recipient, m.steps[4].recipient, 20);
  EXPECT_FALSE(ur_summarize(&m, r211.data(), value, &s));
  /* 2.1.1 may deliver less than a V4 exact output: only the SWEEP minimum
   * counts. 2.1.2 delivers it in full, so the swap's amount stands. */
  m = plan;
  memset(m.steps[4].amount, 0, 32);
  m.steps[4].amount[31] = 1;
  ASSERT_TRUE(ur_summarize(&m, r211.data(), value, &s));
  EXPECT_TRUE(s.minimum_out);
  EXPECT_EQ(hex(s.amount_out, 32), std::string(62, '0') + "01");
  ASSERT_TRUE(ur_summarize(&m, r212.data(), value, &s));
  EXPECT_EQ(hex(s.amount_out, 32), std::string(46, '0') + "36f813ab9906180000");

  /* SETTLE-only commands: only the router's whole balance, by the router. */
  for (size_t at : {900u, 3140u}) {  // a SETTLE amount: 1 instead
    std::vector<uint8_t> x = cd;
    x[at] = 0;
    x[at + 31] = 1;
    EXPECT_FALSE(ur_decode(x.data(), x.size(), r211.data(), &plan)) << at;
  }
  for (size_t at : {932u, 3172u}) {  // a SETTLE payer: the user
    std::vector<uint8_t> x = cd;
    x[at + 31] = 1;
    EXPECT_FALSE(ur_decode(x.data(), x.size(), r211.data(), &plan)) << at;
  }
  std::vector<uint8_t> x = cd;  // SETTLE, TAKE: not SETTLE-only
  ASSERT_EQ(x[709], 0x0b);
  x[709] = 0x0e;
  EXPECT_FALSE(ur_decode(x.data(), x.size(), r211.data(), &plan));
}

/* A real Base UR 2.0 call (0xc08b33ed...): a Zora coin (0xae411a0c..., its
 * platformReferrer / protocolRewardRecipient / airlock getters answer)
 * sold for ETH in one V4 pool: SWAP_EXACT_IN_SINGLE, SETTLE_ALL, TAKE_ALL.
 * The app encodes the struct in place (its offset word is currency0, 0). */
namespace {
const char kBaseZoraSell[] =
    "24856bc30000000000000000000000000000000000000000000000000000000000000040"
    "000000000000000000000000000000000000000000000000000000000000008000000000"
    "000000000000000000000000000000000000000000000000000000011000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000100000000000000000000000000000000"
    "000000000000000000000000000000200000000000000000000000000000000000000000"
    "000000000000000000000320000000000000000000000000000000000000000000000000"
    "000000000000004000000000000000000000000000000000000000000000000000000000"
    "000000800000000000000000000000000000000000000000000000000000000000000003"
    "060c0f000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000030000000000000000"
    "000000000000000000000000000000000000000000000060000000000000000000000000"
    "00000000000000000000000000000000000001c000000000000000000000000000000000"
    "000000000000000000000000000002200000000000000000000000000000000000000000"
    "000000000000000000000140000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000ae411a0cd47e34ba4aad0a50e672425c"
    "717ec8fe0000000000000000000000000000000000000000000000000000000000001388"
    "000000000000000000000000000000000000000000000000000000000000006400000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000001b11d5e55ce406ebc2e52d00000000000000000000000000000000"
    "0000000000000000000000e8d4a510000000000000000000000000000000000000000000"
    "000000000000000000000120000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000040000000000000000000000000ae411a0cd47e34ba4aad0a50e672425c717ec8fe"
    "0000000000000000000000000000000000000000001b11d5e55ce406ebc2e52d00000000"
    "000000000000000000000000000000000000000000000000000000400000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000e8d4a51000";
}  // namespace

// On exact input a fee comes out of the credit before the user takes it.
// Compute floor(amount * bips / 10000) without overflowing the reference.
TEST(UniswapUrV4, FeeRoundingAtEveryRate) {
  UrPlan p = {};
  p.n = 2;
  UrStep& swap = p.steps[0];
  UrStep& fee = p.steps[1];
  swap.kind = UR_V4_SWAP_EXACT_IN;
  swap.payer_is_user = true;
  swap.token_in[19] = 5;
  swap.token_out[19] = 6;
  swap.recipient[19] = UR_RECIPIENT_MSG_SENDER;
  swap.amount[31] = 100;
  fee.kind = UR_V4_TAKE_PORTION;
  fee.token_in[19] = 6;
  fee.recipient[19] = 7;
  const uint8_t value[32] = {};
  const __uint128_t floors[] = {1,     9999,       10000,
                                10001, UINT64_MAX, ~(__uint128_t)0};
  for (auto amount : floors) {
    for (int i = 0; i < 16; ++i)
      swap.limit[31 - i] = (uint8_t)(amount >> (8 * i));
    for (unsigned bips = 1; bips <= 10000; ++bips) {
      fee.amount[30] = bips >> 8;
      fee.amount[31] = (uint8_t)bips;
      UrSummary s;
      ASSERT_TRUE(ur_summarize(&p, base_router().data(), value, &s));
      const auto net =
          amount - amount / 10000 * bips - amount % 10000 * bips / 10000;
      uint8_t want[32] = {};
      for (int i = 0; i < 16; ++i) want[31 - i] = (uint8_t)(net >> (8 * i));
      ASSERT_EQ(0, memcmp(s.amount_out, want, 32)) << bips;
    }
  }
}

// A single swap on a 2.1.2 router has a price word before the hook-data
// offset. Build both directions from the public 2.0 fixture below.
TEST(UniswapUrV4, SingleWithPriceAndAllLimits) {
  auto cd = unhex(kBaseZoraSell);
  auto put = [&](size_t off, size_t value) {
    for (unsigned i = 0; i < 32; ++i) {
      cd[4 + off + 31 - i] = value & 255;
      value >>= 8;
    }
  };
  cd.insert(cd.begin() + 4 + 768, 32, 0);
  put(192, 832);
  put(416, 480);
  put(448, 576);
  put(480, 352);
  put(704, 33);
  put(736, 20);
  put(768, 1);
  put(800, 320);
  put(928, 31);
  put(1024, 22);
  const uint8_t value[32] = {0};
  const uint8_t* router = base_router().data();
  for (auto action : {6, 8}) {
    cd[4 + 320] = action;
    if (action == 8) {
      put(704, 22);
      put(736, 33);
    }
    for (size_t chunk : {1, 7, 1024}) {
      UrPlan plan;
      UrStream stream;
      UrSummary sum;
      ur_stream_begin(&stream, &plan, cd.size(), router);
      for (size_t i = 0; i < cd.size(); i += chunk) {
        ASSERT_TRUE(ur_stream_feed(&stream, cd.data() + i,
                                   std::min(chunk, cd.size() - i)))
            << i;
      }
      ASSERT_TRUE(ur_stream_finish(&stream));
      ASSERT_TRUE(ur_summarize(&plan, router, value, &sum));
      EXPECT_TRUE(sum.maximum_in);
      EXPECT_EQ(sum.exact_in, action == 6);
      EXPECT_EQ(sum.amount_in[31], 31);
      EXPECT_EQ(sum.amount_out[31], 22);
      EXPECT_TRUE(sum.recipient_is_sender);
    }
  }
  UrPlan plan;
  cd[4 + 640 + 31] = 0x42;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), router, &plan));
  ASSERT_EQ(plan.n_hooks, 1);
  EXPECT_EQ(plan.hooks[0][19], 0x42);
  cd[4 + 832 + 31] = 1;
  EXPECT_FALSE(ur_decode(cd.data(), cd.size(), router, &plan));
}

TEST(UniswapUrV4, SingleHopExactInputReviews) {
  const std::vector<uint8_t> r20 =
      unhex("6ff5693b99212da76ad316178a184ab56d299b43");
  const std::vector<uint8_t> cd = unhex(kBaseZoraSell);
  const uint8_t value[32] = {0};
  UrPlan plan;
  UrSummary s;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), r20.data(), &plan));
  ASSERT_EQ(plan.n, 1);
  EXPECT_EQ(plan.steps[0].kind, UR_V4_SWAP_EXACT_IN);
  EXPECT_TRUE(plan.steps[0].payer_is_user);
  ASSERT_TRUE(ur_summarize(&plan, r20.data(), value, &s));
  EXPECT_TRUE(s.exact_in);
  EXPECT_TRUE(s.maximum_in);
  EXPECT_TRUE(s.minimum_out);
  EXPECT_TRUE(s.out_is_eth);
  EXPECT_TRUE(s.recipient_is_sender);
  EXPECT_EQ(hex(s.token_in, 20), "ae411a0cd47e34ba4aad0a50e672425c717ec8fe");
  EXPECT_EQ(hex(s.amount_in, 32),
            std::string(42, '0') + "1b11d5e55ce406ebc2e52d");
  EXPECT_EQ(hex(s.amount_out, 32), std::string(54, '0') + "e8d4a51000");
  EXPECT_EQ(s.n_hooks, 0);

  /* Offsets into the call: selector + body offset. */
  const size_t acts = 4 + 320, hooks = 4 + 640, zf = 4 + 672, in = 4 + 704,
               hook_data = 4 + 800, take_cur = 4 + 960, take_min = 4 + 992;
  auto refused = [&](std::vector<uint8_t> x) {
    UrPlan p;
    return !ur_decode(x.data(), x.size(), r20.data(), &p);
  };
  std::vector<uint8_t> x = cd;  // 2.1.x routers: layout not checked
  EXPECT_FALSE(ur_decode(
      x.data(), x.size(),
      unhex("23617e59a5925b2a4bf75d73ff6711cd0b29de85").data(), &plan));
  x = cd;  // TAKE_ALL before SETTLE_ALL
  std::swap(x[acts + 1], x[acts + 2]);
  EXPECT_TRUE(refused(x));
  x = cd;  // zeroForOne flipped: the swap pays ETH, SETTLE_ALL the coin
  x[zf + 31] = 1;
  EXPECT_TRUE(refused(x));
  x = cd;  // zeroForOne not a bool
  x[zf + 31] = 2;
  EXPECT_TRUE(refused(x));
  x = cd;  // amountIn OPEN_DELTA
  memset(&x[in], 0, 32);
  EXPECT_TRUE(refused(x));
  x = cd;  // TAKE_ALL of another currency
  x[take_cur + 31] = 1;
  EXPECT_TRUE(refused(x));
  x = cd;  // hookData not empty
  x[hook_data + 31] = 1;
  EXPECT_TRUE(refused(x));
  x = cd;  // a hook: always in the review
  x[hooks + 31] = 0x40;
  ASSERT_TRUE(ur_decode(x.data(), x.size(), r20.data(), &plan));
  EXPECT_EQ(plan.n_hooks, 1);
  x = cd;  // TAKE_ALL's floor above amountOutMinimum: the larger is shown
  x[take_min + 20] = 1;
  ASSERT_TRUE(ur_decode(x.data(), x.size(), r20.data(), &plan));
  ASSERT_TRUE(ur_summarize(&plan, r20.data(), value, &s));
  EXPECT_EQ(s.amount_out[20], 1);
}
