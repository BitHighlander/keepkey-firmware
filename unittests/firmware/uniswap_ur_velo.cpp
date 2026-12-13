/* Aerodrome / Velodrome Universal Router (Base 0xcAF22ce3...7c67) and the
 * PERMIT2_TRANSFER_FROM command, over real calldata and byte-exact
 * constructions of the layouts read from the deployed source (sourcify,
 * Dispatcher.sol / V2Path.sol / V3Path.sol). */
#include "gtest/gtest.h"

extern "C" {
#include "keepkey/firmware/uniswap_ur.h"
}

#include <cstring>
#include <string>
#include <vector>

#include "uniswap_ur_v4_routers.h"
#include "uniswap_ur_velo_real.h"

namespace {

typedef std::vector<uint8_t> Bytes;

Bytes unhex(const std::string& h) {
  Bytes out;
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back((uint8_t)std::stoul(h.substr(i, 2), nullptr, 16));
  }
  return out;
}

const Bytes& velo_router() {
  static const Bytes r = unhex("caf22ce31298cf2bf1d152862f80216478ad7c67");
  return r;
}
const Bytes& base_ur212() {
  static const Bytes r = unhex("d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40");
  return r;
}
const Bytes& zora_ur() {
  static const Bytes r = unhex("6ff5693b99212da76ad316178a184ab56d299b43");
  return r;
}

/* The real call a bot or user sent to the router: wrap 0.001 ETH, then a
 * Velodrome V2 swap (stable flag 0) WETH -> 0x2218...b35c to 0x909e...f82e. */
const char* AERO_WRAP_SWAP_HEX =
    "3593564c00000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "6b19910800000000000000000000000000000000000000000000000000000000"
    "000000020b080000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000200000000000000000000000000000000000000000000000000000000"
    "0000004000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "00000040000000000000000000000000caf22ce31298cf2bf1d152862f802164"
    "78ad7c6700000000000000000000000000000000000000000000000000038d7e"
    "a4c6800000000000000000000000000000000000000000000000000000000000"
    "00000120000000000000000000000000909ef6b32dfdc12ca86aa710b54c991a"
    "f3c5f82e00000000000000000000000000000000000000000000000000038d7e"
    "a4c6800000000000000000000000000000000000000000000000000011b8c9d4"
    "4ef1921e00000000000000000000000000000000000000000000000000000000"
    "000000c000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000294200000000000000000000000000000000000006002218b3908b2f33"
    "b75241397a26fb27383cd8b35c00000000000000000000000000000000000000"
    "000000008779ce964b87d3f89643898030b262635f7239717a66386f700b0080"
    "218021802180218021802180218021";

Bytes word(uint64_t v) {
  Bytes w(32, 0);
  for (int i = 0; i < 8; i++) w[31 - i] = (uint8_t)(v >> (8 * i));
  return w;
}
Bytes aword(const Bytes& a) {
  Bytes w(12, 0);
  w.insert(w.end(), a.begin(), a.end());
  return w;
}
void put(Bytes& to, const Bytes& b) { to.insert(to.end(), b.begin(), b.end()); }
void pad(Bytes& b) {
  while (b.size() % 32) b.push_back(0);
}

/* execute(bytes commands, bytes[] inputs, uint256 deadline) */
Bytes execute(const Bytes& cmds, const std::vector<Bytes>& inputs) {
  Bytes body;
  Bytes c = word(cmds.size());
  Bytes cp = cmds;
  pad(cp);
  put(c, cp);
  Bytes arr = word(inputs.size());
  size_t off = 32 * inputs.size();
  Bytes heads, tails;
  for (const Bytes& in : inputs) {
    put(heads, word(off + tails.size()));
    Bytes e = word(in.size());
    Bytes ip = in;
    pad(ip);
    put(e, ip);
    put(tails, e);
  }
  put(arr, heads);
  put(arr, tails);
  put(body, word(0x60));
  put(body, word(0x60 + c.size()));
  put(body, word(0x6b199108));
  put(body, c);
  put(body, arr);
  Bytes out = unhex("3593564c");
  put(out, body);
  return out;
}

/* (recipient, amount, limit, bytes path, payerIsUser, isUni) */
Bytes velo_swap(const Bytes& recipient, uint64_t amount, uint64_t limit,
                const Bytes& path, uint64_t payer, uint64_t is_uni) {
  Bytes in;
  put(in, aword(recipient));
  put(in, word(amount));
  put(in, word(limit));
  put(in, word(0xc0));
  put(in, word(payer));
  put(in, word(is_uni));
  put(in, word(path.size()));
  Bytes p = path;
  pad(p);
  put(in, p);
  return in;
}

const Bytes USER = unhex("909ef6b32dfdc12ca86aa710b54c991af3c5f82e");
const Bytes WETH = unhex("4200000000000000000000000000000000000006");
const Bytes AERO = unhex("940181a94a35a4569e4529a3cdfb74e38fd98631");
const Bytes USDC = unhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913");
const Bytes ROUTER_ADDR = unhex("caf22ce31298cf2bf1d152862f80216478ad7c67");

Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes o;
  for (const Bytes& p : parts) put(o, p);
  return o;
}

bool decode(const Bytes& cd, const Bytes& router, UrPlan* plan) {
  return ur_decode(cd.data(), cd.size(), router.data(), plan);
}

Bytes value_word(uint64_t v) { return word(v); }

}  // namespace

TEST(UniswapUrVelo, RealWrapAndVeloSwapReadsAsWrapThenSwap) {
  const Bytes cd = unhex(AERO_WRAP_SWAP_HEX);
  UrPlan plan;
  ASSERT_TRUE(decode(cd, velo_router(), &plan));
  ASSERT_EQ(plan.n, 2);
  EXPECT_EQ(plan.steps[0].kind, UR_WRAP_ETH);
  EXPECT_EQ(plan.steps[1].kind, UR_V2_SWAP_EXACT_IN);
  EXPECT_EQ(0, memcmp(plan.steps[1].token_in, WETH.data(), 20));
  EXPECT_EQ(
      0, memcmp(plan.steps[1].token_out,
                unhex("2218b3908b2f33b75241397a26fb27383cd8b35c").data(), 20));
  EXPECT_EQ(0, memcmp(plan.steps[1].recipient, USER.data(), 20));
  EXPECT_FALSE(plan.steps[1].payer_is_user);
  UrSummary s;
  const Bytes value = value_word(0x38d7ea4c68000ull);
  ASSERT_TRUE(ur_summarize(&plan, velo_router().data(), value.data(), &s));
  EXPECT_TRUE(s.exact_in);
  EXPECT_TRUE(s.in_is_eth);
  EXPECT_FALSE(s.out_is_eth);
  EXPECT_EQ(0, memcmp(s.recipient, USER.data(), 20));
  EXPECT_EQ(0, memcmp(s.amount_in, value.data(), 32)); /* 0x38d7ea4c68000 */
  /* amountOutMin 0x11b8c9d44ef1921e */
  EXPECT_EQ(s.amount_out[24], 0x11);
  EXPECT_EQ(s.amount_out[31], 0x1e);
}

/* Real calls in the five-word head encoding (the path starts where isUni
 * would be; the router reads the path's length word, non-zero, as
 * isUni = true). Most of the router's real traffic is written this way. */
TEST(UniswapUrVelo, RealFiveWordHeadCallsAreReadInEveryChunking) {
  ASSERT_EQ(urvr::calls().size(), 4u);
  for (const auto& c : urvr::calls()) {
    Bytes cd = unhex(c.calldata);
    UrPlan plan;
    ASSERT_TRUE(ur_decode(cd.data(), cd.size(), velo_router().data(), &plan))
        << c.tx;
    ASSERT_GE(plan.n, 1) << c.tx;
    EXPECT_TRUE(plan.steps[0].kind == UR_V3_SWAP_EXACT_IN ||
                plan.steps[0].kind == UR_WRAP_ETH)
        << c.tx;
    for (size_t chunk : {1u, 7u, 32u, 33u}) {
      UrStream s;
      UrPlan p2;
      ur_stream_begin(&s, &p2, cd.size(), velo_router().data());
      for (size_t i = 0; i < cd.size(); i += chunk) {
        ASSERT_TRUE(
            ur_stream_feed(&s, cd.data() + i, std::min(chunk, cd.size() - i)))
            << c.tx << " chunk " << chunk;
      }
      ASSERT_TRUE(ur_stream_finish(&s)) << c.tx;
      EXPECT_EQ(0, memcmp(&plan, &p2, sizeof(plan))) << c.tx;
    }
  }
  /* First call: BRETT-like token (0x4168...e764) into Base USDC, path
   * 0x4168...e764 | 0x080001 | USDC. */
  Bytes cd = unhex(urvr::calls()[0].calldata);
  UrPlan plan;
  ASSERT_TRUE(ur_decode(cd.data(), cd.size(), velo_router().data(), &plan));
  EXPECT_EQ(
      0, memcmp(plan.steps[0].token_in,
                unhex("4168e2ab94c3b8e6243f59c62c9cd84f9eace764").data(), 20))
      << urvr::calls()[0].tx;
  EXPECT_EQ(
      0, memcmp(plan.steps[0].token_out,
                unhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913").data(), 20));
}

TEST(UniswapUrVelo, FiveWordHeadOnlyForOffsetsOneSixtyAndOneNinetyTwo) {
  Bytes cd = unhex(urvr::calls()[0].calldata);
  /* The path offset word sits 3 words into the single input: the input
   * element starts after the 4+32*3 header, the inputs array, its offset. */
  size_t off = 0;
  for (size_t i = 0; i + 32 <= cd.size(); i++) {
    if (cd[i + 31] == 0xa0 && i % 32 == 4 % 32 && i > 200 && i < 400) off = i;
  }
  ASSERT_NE(off, 0u);
  for (uint8_t v : {0x00, 0x40, 0x80, 0xa1, 0xc1}) {
    Bytes m = cd;
    m[off + 31] = v;
    UrPlan plan;
    EXPECT_FALSE(ur_decode(m.data(), m.size(), velo_router().data(), &plan))
        << (int)v;
  }
}

TEST(UniswapUrVelo, TheSameBytesAreNotReadByAnotherRouter) {
  /* UR 2.1.2 has five head words: the sixth word would be the path offset's
   * neighbour, so the layout does not parse. Never read as another swap. */
  const Bytes cd = unhex(AERO_WRAP_SWAP_HEX);
  UrPlan plan;
  EXPECT_FALSE(decode(cd, base_ur212(), &plan));
  EXPECT_FALSE(decode(cd, zora_ur(), &plan));
}

TEST(UniswapUrVelo, StableByteMustBeABool) {
  Bytes path = cat({WETH, Bytes{0}, AERO});
  const Bytes ok = execute(Bytes{0x08}, {velo_swap(USER, 1000, 1, path, 1, 0)});
  UrPlan plan;
  ASSERT_TRUE(decode(ok, velo_router(), &plan));
  path[20] = 2;
  const Bytes bad =
      execute(Bytes{0x08}, {velo_swap(USER, 1000, 1, path, 1, 0)});
  EXPECT_FALSE(decode(bad, velo_router(), &plan));
}

TEST(UniswapUrVelo, IsUniMustBeABoolAndPicksThePathLayout) {
  /* isUni: packed addresses; otherwise token|stable|token. */
  const Bytes uni_path = cat({WETH, AERO, USDC});
  const Bytes velo_path = cat({WETH, Bytes{1}, AERO, Bytes{0}, USDC});
  UrPlan plan;
  EXPECT_TRUE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, uni_path, 1, 1)}),
             velo_router(), &plan));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_in, WETH.data(), 20));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_out, USDC.data(), 20));
  EXPECT_TRUE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, velo_path, 1, 0)}),
             velo_router(), &plan));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_out, USDC.data(), 20));
  /* the layouts are not interchangeable */
  EXPECT_FALSE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, uni_path, 1, 0)}),
             velo_router(), &plan));
  EXPECT_FALSE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, velo_path, 1, 1)}),
             velo_router(), &plan));
  EXPECT_FALSE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, uni_path, 1, 2)}),
             velo_router(), &plan));
  /* one token, or 9 tokens, are no route */
  EXPECT_FALSE(decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, WETH, 1, 1)}),
                      velo_router(), &plan));
  Bytes nine;
  for (int i = 0; i < 9; i++) put(nine, i % 2 ? AERO : WETH);
  EXPECT_FALSE(decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, nine, 1, 1)}),
                      velo_router(), &plan));
  /* a trailing byte after the last token */
  Bytes extra = velo_path;
  extra.push_back(0);
  EXPECT_FALSE(
      decode(execute(Bytes{0x08}, {velo_swap(USER, 5, 1, extra, 1, 0)}),
             velo_router(), &plan));
}

TEST(UniswapUrVelo, ExactOutputV2PathRunsInputToOutput) {
  const Bytes path = cat({WETH, Bytes{0}, AERO});
  UrPlan plan;
  ASSERT_TRUE(
      decode(execute(Bytes{0x09}, {velo_swap(USER, 777, 9999, path, 1, 0)}),
             velo_router(), &plan));
  EXPECT_EQ(plan.steps[0].kind, UR_V2_SWAP_EXACT_OUT);
  EXPECT_EQ(0, memcmp(plan.steps[0].token_in, WETH.data(), 20));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_out, AERO.data(), 20));
}

TEST(UniswapUrVelo, ExactOutputV3PathRunsOutputToInput) {
  /* Slipstream: token | tickSpacing(3) | token, output first. */
  const Bytes path = cat({AERO, Bytes{0, 0, 100}, WETH});
  UrPlan plan;
  ASSERT_TRUE(
      decode(execute(Bytes{0x01}, {velo_swap(USER, 777, 9999, path, 1, 0)}),
             velo_router(), &plan));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_in, WETH.data(), 20));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_out, AERO.data(), 20));
  ASSERT_TRUE(
      decode(execute(Bytes{0x00}, {velo_swap(USER, 777, 9999, path, 1, 0)}),
             velo_router(), &plan));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_in, AERO.data(), 20));
  EXPECT_EQ(0, memcmp(plan.steps[0].token_out, WETH.data(), 20));
}

TEST(UniswapUrVelo, V4SwapIsNotDecodedOnTheVeloRouter) {
  /* Its V4Router layout was not read: any V4_SWAP is refused. */
  const auto& call = urx::calls().at(0);
  const Bytes cd = unhex(call.calldata);
  UrPlan plan;
  ASSERT_TRUE(decode(cd, unhex(call.router), &plan));
  EXPECT_FALSE(decode(cd, velo_router(), &plan));
}

TEST(UniswapUrVelo, SlipstreamExactInReviewsWithAllowance) {
  /* A user swap: Permit2-paid CL swap USDC -> WETH, recipient the user. */
  const Bytes path = cat({USDC, Bytes{0, 0, 100}, WETH});
  const Bytes cd =
      execute(Bytes{0x00}, {velo_swap(USER, 2000000, 1, path, 1, 0)});
  UrPlan plan;
  ASSERT_TRUE(decode(cd, velo_router(), &plan));
  UrSummary s;
  const Bytes zero = value_word(0);
  ASSERT_TRUE(ur_summarize(&plan, velo_router().data(), zero.data(), &s));
  EXPECT_FALSE(s.in_is_eth);
  EXPECT_EQ(0, memcmp(s.token_in, USDC.data(), 20));
  EXPECT_EQ(0, memcmp(s.token_out, WETH.data(), 20));
  EXPECT_EQ(s.amount_in[29], 0x1e); /* 2,000,000 = 0x1e8480 */
}

/* ---- PERMIT2_TRANSFER_FROM ------------------------------------------------
 */

namespace {
Bytes xfer(const Bytes& token, const Bytes& recipient, uint64_t amount) {
  return cat({aword(token), aword(recipient), word(amount)});
}
/* V3 swap (UR 2.x layout: five head words, path bytes) */
Bytes ur_v3(const Bytes& recipient, uint64_t amount, uint64_t limit,
            const Bytes& path, uint64_t payer) {
  Bytes in = cat({aword(recipient), word(amount), word(limit), word(0xa0),
                  word(payer), word(path.size())});
  Bytes p = path;
  pad(p);
  put(in, p);
  return in;
}
}  // namespace

TEST(UniswapUrTransferFrom, PulledTokenPaysARouterSwap) {
  const Bytes path = cat({USDC, Bytes{0, 0, 100}, WETH});
  const Bytes router = zora_ur();
  const Bytes cd = execute(Bytes{0x02, 0x00}, {xfer(USDC, ROUTER_ADDR, 2500),
                                               ur_v3(USER, 2500, 1, path, 0)});
  UrPlan plan;
  /* the router address in the pull is the router the call goes to */
  const Bytes cd2 = execute(Bytes{0x02, 0x00}, {xfer(USDC, router, 2500),
                                                ur_v3(USER, 2500, 1, path, 0)});
  ASSERT_TRUE(decode(cd2, router, &plan));
  EXPECT_EQ(plan.steps[0].kind, UR_PERMIT2_TRANSFER_FROM);
  UrSummary s;
  const Bytes zero = value_word(0);
  ASSERT_TRUE(ur_summarize(&plan, router.data(), zero.data(), &s));
  EXPECT_TRUE(s.exact_in);
  EXPECT_EQ(0, memcmp(s.token_in, USDC.data(), 20));
  EXPECT_EQ(s.amount_in[30], 0x09);
  EXPECT_EQ(s.amount_in[31], 0xc4); /* 2500 */
  EXPECT_EQ(0, memcmp(s.recipient, USER.data(), 20));
  (void)cd;
}

TEST(UniswapUrTransferFrom, PullMustMatchWhatTheSwapsSpend) {
  const Bytes path = cat({USDC, Bytes{0, 0, 100}, WETH});
  const Bytes router = zora_ur();
  UrPlan plan;
  UrSummary s;
  const Bytes zero = value_word(0);
  /* pulls more than is swapped: the rest would sit in the router */
  ASSERT_TRUE(
      decode(execute(Bytes{0x02, 0x00},
                     {xfer(USDC, router, 3000), ur_v3(USER, 2500, 1, path, 0)}),
             router, &plan));
  EXPECT_FALSE(ur_summarize(&plan, router.data(), zero.data(), &s));
  /* pulls less: the swap would pull the rest from the router's own balance */
  ASSERT_TRUE(
      decode(execute(Bytes{0x02, 0x00},
                     {xfer(USDC, router, 2000), ur_v3(USER, 2500, 1, path, 0)}),
             router, &plan));
  EXPECT_FALSE(ur_summarize(&plan, router.data(), zero.data(), &s));
  /* the whole balance (CONTRACT_BALANCE) is exactly the pull */
  Bytes in = cat({aword(USER), Bytes(1, 0x80), Bytes(31, 0), word(1),
                  word(0xa0), word(0), word(path.size())});
  Bytes p = path;
  pad(p);
  put(in, p);
  ASSERT_TRUE(decode(execute(Bytes{0x02, 0x00}, {xfer(USDC, router, 2500), in}),
                     router, &plan));
  EXPECT_TRUE(ur_summarize(&plan, router.data(), zero.data(), &s));
}

TEST(UniswapUrTransferFrom, PullToAnyoneButTheRouterIsRefused) {
  const Bytes path = cat({USDC, Bytes{0, 0, 100}, WETH});
  const Bytes router = zora_ur();
  UrPlan plan;
  UrSummary s;
  const Bytes zero = value_word(0);
  ASSERT_TRUE(
      decode(execute(Bytes{0x02, 0x00},
                     {xfer(USDC, USER, 2500), ur_v3(USER, 2500, 1, path, 0)}),
             router, &plan));
  EXPECT_FALSE(ur_summarize(&plan, router.data(), zero.data(), &s));
  /* with msg.value, or after a swap, or twice */
  ASSERT_TRUE(
      decode(execute(Bytes{0x02, 0x00},
                     {xfer(USDC, router, 2500), ur_v3(USER, 2500, 1, path, 0)}),
             router, &plan));
  const Bytes one = value_word(1);
  EXPECT_FALSE(ur_summarize(&plan, router.data(), one.data(), &s));
  ASSERT_TRUE(decode(execute(Bytes{0x00, 0x02}, {ur_v3(USER, 2500, 1, path, 0),
                                                 xfer(USDC, router, 2500)}),
                     router, &plan));
  EXPECT_FALSE(ur_summarize(&plan, router.data(), zero.data(), &s));
  ASSERT_TRUE(
      decode(execute(Bytes{0x02, 0x02, 0x00},
                     {xfer(USDC, router, 1000), xfer(USDC, router, 1500),
                      ur_v3(USER, 2500, 1, path, 0)}),
             router, &plan));
  EXPECT_FALSE(ur_summarize(&plan, router.data(), zero.data(), &s));
}

TEST(UniswapUrTransferFrom, AmountWiderThanUint160IsNotDecoded) {
  const Bytes router = zora_ur();
  Bytes in = cat({aword(USDC), aword(router), word(1)});
  in[64] = 1; /* a bit above bit 160 */
  UrPlan plan;
  EXPECT_FALSE(decode(execute(Bytes{0x02}, {in}), router, &plan));
}
