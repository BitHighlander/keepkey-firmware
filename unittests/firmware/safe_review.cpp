#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "keepkey/firmware/safe_review.h"
#include "trezor/crypto/sha3.h"
}

namespace {
using Bytes = std::vector<uint8_t>;

const Bytes kSafe(20, 0x11), kInner(20, 0x22), kToken(20, 0x33),
    kOther(20, 0x44), kZero(32);
const Bytes kMulti = {0x38, 0x86, 0x9b, 0xf6, 0x6a, 0x61, 0xcf,
                      0x6b, 0xdb, 0x99, 0x6a, 0x6a, 0xe4, 0x0d,
                      0x58, 0x53, 0xfd, 0x43, 0xb5, 0x26};
const Bytes kOnly = {0x96, 0x41, 0xd7, 0x64, 0xfc, 0x13, 0xc8,
                     0xb6, 0x24, 0xc0, 0x44, 0x30, 0xc7, 0x35,
                     0x6c, 0x1c, 0x7c, 0x81, 0x02, 0xe2};
const size_t kChunks[] = {1, 7, 1024};

Bytes join(std::initializer_list<Bytes> parts) {
  Bytes result;
  for (const auto& part : parts)
    result.insert(result.end(), part.begin(), part.end());
  return result;
}

Bytes hash(const Bytes& bytes) {
  Bytes h(32);
  keccak_256(bytes.data(), bytes.size(), h.data());
  return h;
}

Bytes word(uint32_t n) {
  Bytes out(32);
  for (int i = 0; i < 4; i++) out[31 - i] = n >> (i * 8);
  return out;
}

Bytes address(const Bytes& a) { return join({Bytes(12), a}); }

Bytes selector(const std::string& signature) {
  auto h = hash(Bytes(signature.begin(), signature.end()));
  h.resize(4);
  return h;
}

Bytes tail(const Bytes& bytes) {
  return join({word(bytes.size()), bytes, Bytes((-bytes.size()) & 31)});
}

Bytes packed(const Bytes& to, const Bytes& data, uint8_t op = 0,
             const Bytes& value = kZero) {
  return join({{op}, to, value, word(data.size()), data});
}

Bytes batch(const Bytes& calls) {
  return join({selector("multiSend(bytes)"), word(32), tail(calls)});
}

Bytes exec(const Bytes& to, const Bytes& data, uint8_t op = 0,
           const Bytes& sigs = {}, const Bytes& price = kZero) {
  const auto body = tail(data);
  return join({selector("execTransaction(address,uint256,bytes,uint8,uint256,"
                        "uint256,uint256,address,address,bytes)"),
               address(to), word(14), word(320), word(op), word(5), kZero,
               price, address(kOther), address(kInner), word(320 + body.size()),
               body, tail(sigs)});
}

const Bytes kTransfer =
    join({selector("transfer(address,uint256)"), address(kOther), word(123)});

struct Seen {
  SafeActionKind kind;
  unsigned index;
  Bytes to, actor, value, prefix, digest;
  unsigned operation;
  uint32_t length;
};

struct Walk {
  std::vector<Seen> actions, containers, signatures;
  bool complete = false;
  bool cancel = false;
  unsigned count = 0;
  static bool emit(void* p, const SafeAction* a) {
    Walk* w = static_cast<Walk*>(p);
    auto& list = a->kind == SAFE_CONTAINER    ? w->containers
                 : a->kind == SAFE_SIGNATURES ? w->signatures
                                              : w->actions;
    list.push_back(
        {a->kind, a->index, Bytes(a->to, a->to + 20),
         Bytes(a->actor, a->actor + 20), Bytes(a->value, a->value + 32),
         a->data
             ? Bytes(a->data,
                     a->data + std::min(a->length, a->kind == SAFE_CONTAINER &&
                                                           a->operation
                                                       ? 68u
                                                       : 132u))
             : Bytes{},
         Bytes(a->hash, a->hash + 32), a->operation, a->length});
    return !w->cancel;
  }

  static bool known(void*, const uint8_t* to) {
    return !memcmp(kToken.data(), to, 20);
  }

  Walk(const Bytes& data, size_t chunk, const Bytes& target = kToken,
       uint8_t op = 0, const Bytes& value = kZero, uint64_t chain = 8453,
       bool decline = false)
      : cancel(decline) {
    SafeReview r{};
    const SafeReviewCallbacks cb = {emit, known, this};
    for (unsigned i = 0; i < 2; ++i) {
      if (!safe_review_begin(&r, i ? &cb : nullptr, chain, kSafe.data(),
                             target.data(), value.data(), data.size()))
        return;
      for (size_t at = 0; at < data.size(); at += chunk)
        if (!safe_review_feed(&r, data.data() + at,
                              std::min(chunk, data.size() - at)))
          return;
      if (!safe_review_finish(&r, op)) return;
      if (!i) {
        count = r.plan.count;
        EXPECT_TRUE(actions.empty());
        EXPECT_TRUE(containers.empty());
      }
    }
    EXPECT_EQ(count, actions.size());
    for (size_t i = 0; i < actions.size(); i++)
      EXPECT_EQ(i + 1, actions[i].index);
    complete = true;
  }
};

void unknown(const Bytes& bytes, const Bytes& to = kOther, uint8_t op = 0,
             uint64_t chain = 8453) {
  for (size_t size : kChunks) {
    SCOPED_TRACE(size);
    Walk w(bytes, size, to, op, word(17), chain);
    ASSERT_TRUE(w.complete);
    ASSERT_TRUE(w.containers.empty());
    ASSERT_EQ(w.actions.size(), 1u);
    const auto& a = w.actions.front();
    EXPECT_EQ(a.kind, SAFE_UNKNOWN);
    EXPECT_EQ(a.to, to);
    EXPECT_EQ(a.value, word(17));
    EXPECT_EQ(a.actor, kSafe);
    EXPECT_EQ(a.operation, op);
    EXPECT_EQ(a.length, bytes.size());
    EXPECT_EQ(a.digest, hash(bytes));
  }
}

TEST(SafeReview, ExactLeavesOnly) {
  const Bytes a = address(kOther), b = address(kInner), c = address(kToken);
  const Bytes max(32, 0xff);
  struct Row {
    const char* signature;
    Bytes words;
    SafeActionKind kind;
    std::vector<size_t> dirty;
  };
  const Row rows[] = {
      {"transfer(address,uint256)", join({a, max}), SAFE_TRANSFER, {0}},
      {"transferFrom(address,address,uint256)",
       join({a, b, max}),
       SAFE_TRANSFER_FROM,
       {0, 1}},
      {"approve(address,uint256)", join({a, max}), SAFE_APPROVE, {0}},
      {"increaseAllowance(address,uint256)",
       join({a, max}),
       SAFE_INCREASE,
       {0}},
      {"decreaseAllowance(address,uint256)",
       join({a, max}),
       SAFE_DECREASE,
       {0}},
      {"increaseApproval(address,uint256)",
       join({a, word(6)}),
       SAFE_INCREASE_APPROVAL,
       {0}},
      {"approve(address,address,uint160,uint48)",
       join({a, b, address(Bytes(20, 0xff)), word(23)}),
       SAFE_PERMIT2,
       {0, 1, 2, 3}},
      {"setApprovalForAll(address,bool)",
       join({a, word(1)}),
       SAFE_OPERATOR,
       {0, 1}},
      {"safeTransferFrom(address,address,uint256)",
       join({a, b, max}),
       SAFE_NFT,
       {0, 1}},
      {"deposit()", {}, SAFE_DEPOSIT, {}},
      {"withdraw(uint256)", max, SAFE_WITHDRAW, {}},
      {"addOwnerWithThreshold(address,uint256)",
       join({a, max}),
       SAFE_ADD_OWNER,
       {0}},
      {"removeOwner(address,address,uint256)",
       join({a, b, word(3)}),
       SAFE_REMOVE_OWNER,
       {0, 1}},
      {"swapOwner(address,address,address)",
       join({a, b, c}),
       SAFE_SWAP_OWNER,
       {0, 1, 2}},
      {"changeThreshold(uint256)", max, SAFE_THRESHOLD, {}},
      {"enableModule(address)", a, SAFE_ENABLE, {0}},
      {"disableModule(address,address)", join({a, b}), SAFE_DISABLE, {0, 1}},
      {"setGuard(address)", a, SAFE_GUARD, {0}},
      {"setModuleGuard(address)", a, SAFE_MODULE_GUARD, {0}},
      {"setFallbackHandler(address)", a, SAFE_FALLBACK, {0}},
      {"approveHash(bytes32)", max, SAFE_APPROVE_HASH, {}}};
  for (const auto& row : rows) {
    SCOPED_TRACE(row.signature);
    auto data = join({selector(row.signature), row.words});
    for (size_t size : kChunks) {
      Walk w(data, size, kToken, 0, word(99));
      ASSERT_TRUE(w.complete);
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_EQ(w.actions[0].kind, row.kind);
      EXPECT_EQ(w.actions[0].prefix, data);
      EXPECT_EQ(w.actions[0].value, word(99));
      EXPECT_EQ(w.actions[0].to, kToken);
    }
    for (auto arg : row.dirty) {
      auto bad = data;
      bad[4 + 32 * arg] = 1;
      unknown(bad, kToken);
    }
    unknown(join({data, {0}}), kToken);
    data.pop_back();
    unknown(data, kToken);
  }
  unknown(join({selector("setApprovalForAll(address,bool)"), a, word(2)}));
  unknown(selector("deposit()"));
  unknown(join({selector("withdraw(uint256)"), word(42)}));
}

TEST(SafeReview, NativeCancelUnknownAndAuthority) {
  for (size_t size : kChunks) {
    Walk reject({}, size, kSafe);
    ASSERT_TRUE(reject.complete);
    ASSERT_EQ(reject.actions.size(), 1u);
    EXPECT_EQ(reject.actions.front().kind, SAFE_CANCEL);
    Walk send({}, size, kSafe, 0, word(8));
    ASSERT_TRUE(send.complete);
    ASSERT_EQ(send.actions.size(), 1u);
    EXPECT_EQ(send.actions.front().kind, SAFE_SEND);
    Walk self(batch(packed(kSafe, {})), size, kMulti, 1);
    ASSERT_TRUE(self.complete);
    ASSERT_EQ(self.actions.size(), 1u);
    EXPECT_EQ(self.actions.front().kind, SAFE_SEND);
  }
  for (size_t n : {1, 2, 3, 4, 67, 68, 132, 135, 136, 137, 1024, 1025, 64007})
    unknown(Bytes(n, 0xdb));
  unknown({}, kOther, 1);
  unknown(kTransfer, kToken, 1);
  unknown(kTransfer, kToken, 2);
  const auto data = batch(packed(kToken, kTransfer));
  unknown(data, kMulti, 0);
  unknown(data, kOther, 1);
  unknown(data, kMulti, 1, 0);
  unknown(data, kOnly, 1, 7654321);
  unknown(exec(kToken, kTransfer), kOther, 1);
}

TEST(SafeReview, EveryExecHeadAndItsConstraints) {
  for (const std::string fn :
       {"execTransactionFromModule", "execTransactionFromModuleReturnData",
        "execTransactionWithRole", "execTransactionWithRoleReturnData",
        "executeNextTx"}) {
    for (const std::string role : {"uint16", "bytes32"}) {
      const bool roles = fn.find("Role") != std::string::npos;
      const auto sig = fn + "(address,uint256,bytes,uint8" +
                       (roles ? "," + role + ",bool)" : ")");
      SCOPED_TRACE(sig);
      const auto data =
          join({selector(sig), address(kToken), word(9),
                word(roles ? 192 : 128), word(0),
                roles ? join({word(7), word(1)}) : Bytes{}, tail(kTransfer)});
      for (size_t size : kChunks) {
        Walk w(data, size, kInner);
        ASSERT_TRUE(w.complete);
        ASSERT_EQ(w.actions.size(), 1u);
        EXPECT_EQ(w.actions[0].kind, SAFE_TRANSFER);
        EXPECT_EQ(w.actions[0].actor, kInner);
        EXPECT_EQ(w.actions[0].value, word(9));
        ASSERT_EQ(w.containers.size(), 1u);
        EXPECT_EQ(w.containers[0].to, kInner);
      }
      std::vector<size_t> positions = {4,
                                       68,
                                       99,
                                       100,
                                       131,
                                       roles ? 196u : 132u,
                                       roles ? 227u : 163u,
                                       data.size() - 1};
      if (roles) {
        positions.push_back(195);
        positions.push_back(164);
        if (role == "uint16") positions.push_back(132);
      }
      for (auto pos : positions) {
        SCOPED_TRACE(pos);
        auto bad = data;
        bad[pos] ^= 0x80;
        unknown(bad);
      }
      // Extending into the existing zero padding still makes canonical bytes,
      // but the 70-byte transfer no longer qualifies as a token transfer.
      auto longer = data;
      longer[roles ? 227 : 163] += 2;
      for (size_t size : kChunks) {
        Walk w(longer, size, kInner);
        ASSERT_TRUE(w.complete);
        ASSERT_EQ(w.actions.size(), 1u);
        EXPECT_EQ(w.actions[0].kind, SAFE_UNKNOWN);
        EXPECT_EQ(w.actions[0].actor, kInner);
        EXPECT_EQ(w.actions[0].digest, hash(join({kTransfer, Bytes(2)})));
      }
      unknown(join({data, Bytes(32)}));
      if (!roles) break;
    }
  }
}

Bytes nested() {
  const auto inner = batch(
      join({packed(kToken, kTransfer), packed(kOther, Bytes(1280, 9), 1)}));
  return batch(
      join({packed(kOther, {}, 0, word(8)),
            packed(kInner, exec(kOnly, inner, 1, Bytes(65, 0x77), word(9))),
            packed(kToken, kTransfer)}));
}

TEST(SafeReview, NestedFramesRestoreActorAndCommitExactLeafData) {
  const auto data = nested();
  for (size_t size : kChunks) {
    Walk w(data, size, kMulti, 1);
    ASSERT_TRUE(w.complete);
    ASSERT_EQ(w.actions.size(), 4u);
    EXPECT_EQ(w.actions[0].kind, SAFE_SEND);
    EXPECT_EQ(w.actions[0].actor, kSafe);
    EXPECT_EQ(w.actions[0].value, word(8));
    EXPECT_EQ(w.actions[1].kind, SAFE_TRANSFER);
    EXPECT_EQ(w.actions[1].actor, kInner);
    EXPECT_EQ(w.actions[2].actor, kInner);
    EXPECT_EQ(w.actions[2].kind, SAFE_UNKNOWN);
    EXPECT_EQ(w.actions[2].operation, 1);
    EXPECT_EQ(w.actions[2].digest, hash(Bytes(1280, 9)));
    EXPECT_EQ(w.actions[3].kind, SAFE_TRANSFER);
    EXPECT_EQ(w.actions[3].actor, kSafe);
    ASSERT_EQ(w.containers.size(), 3u);
    EXPECT_EQ(w.containers[1].to, kInner);
    EXPECT_EQ(w.containers[1].prefix[131], 1);
    EXPECT_EQ(w.containers[2].value, word(14));
    ASSERT_EQ(w.signatures.size(), 1u);
    EXPECT_EQ(w.signatures.front().digest, hash(Bytes(65, 0x77)));
    EXPECT_FALSE(Walk(data, size, kMulti, 1, kZero, 8453, true).complete);
  }
}

TEST(SafeReview, NoTruncationCompletesOrEmits) {
  const auto data = nested();
  for (size_t size : kChunks) {
    for (size_t end = 0; end < data.size(); ++end) {
      SafeReview r{};
      ASSERT_TRUE(safe_review_begin(&r, nullptr, 8453, kSafe.data(),
                                    kMulti.data(), kZero.data(), data.size()));
      for (size_t n = 0; n < end; n += size)
        ASSERT_TRUE(
            safe_review_feed(&r, data.data() + n, std::min(size, end - n)));
      ASSERT_FALSE(safe_review_finish(&r, 1)) << end;
    }
    SafeReview r{};
    ASSERT_TRUE(safe_review_begin(&r, nullptr, 8453, kSafe.data(),
                                  kMulti.data(), kZero.data(),
                                  data.size() - 1));
    ASSERT_FALSE(safe_review_feed(&r, data.data(), data.size()));
    EXPECT_FALSE(safe_review_finish(&r, 1));
  }
}

TEST(SafeReview, NoncanonicalWrapperIsOneOpaqueCallEvenOnLateFailure) {
  const auto good = exec(kToken, kTransfer, 0, Bytes(65, 0xaa));
  for (size_t pos : {4,   15,  68,  99,  100, 131, 228, 239, 260, 271,
                     292, 323, 324, 355, 424, 451, 452, 483, 549, 579}) {
    auto bad = good;
    ASSERT_LT(pos, bad.size());
    bad[pos] ^= 0x80;
    unknown(bad);
  }
  unknown(join({good, {1}}));
  unknown(exec(kToken, kTransfer, 2));
  const auto data =
      batch(join({packed(kToken, kTransfer), packed(kOther, {})}));
  for (size_t pos : {4, 35, 36, 67, 68, 121, 152, 221, 274, 305, 306, 323}) {
    SCOPED_TRACE(pos);
    auto bad = data;
    ASSERT_LT(pos, bad.size());
    bad[pos] ^= 0x80;
    unknown(bad, kMulti, 1);
  }
  unknown(join({data, Bytes(32)}), kMulti, 1);
  unknown(batch(packed(Bytes(20), kTransfer)), kMulti, 1);
  unknown(batch(join({packed(kToken, kTransfer), Bytes(40)})), kMulti, 1);
  auto bad = good;
  bad.back() = 1;
  auto outer = batch(join({packed(kInner, bad), packed(kInner, good)}));
  for (size_t size : kChunks) {
    Walk w(outer, size, kOnly, 1);
    ASSERT_TRUE(w.complete);
    ASSERT_EQ(w.actions.size(), 2u);
    EXPECT_EQ(w.actions[0].kind, SAFE_UNKNOWN);
    EXPECT_EQ(w.actions[0].digest, hash(bad));
    EXPECT_EQ(w.actions[1].kind, SAFE_TRANSFER);
    EXPECT_EQ(w.actions[1].actor, kInner);
  }
}

TEST(SafeReview, DepthAndCountAreBoundedWithoutDroppingASuffix) {
  static_assert(SAFE_REVIEW_DEPTH >= 6, "batch > exec > batch > exec > leaf");
  auto data = kTransfer;
  for (unsigned i = 1; i < SAFE_REVIEW_DEPTH; i++)
    data = exec(i == 1 ? kToken : kInner, data);
  Bytes many;
  for (size_t n = 0; n < SAFE_REVIEW_MAX_ACTIONS; ++n) {
    auto one = packed(kOther, {});
    many.insert(many.end(), one.begin(), one.end());
  }
  for (size_t size : kChunks) {
    Walk fits(data, size, kInner);
    ASSERT_TRUE(fits.complete);
    ASSERT_EQ(fits.actions.size(), 1u);
    EXPECT_EQ(fits.actions[0].kind, SAFE_TRANSFER);
    Walk deep(exec(kInner, data), size, kInner);
    ASSERT_TRUE(deep.complete);
    ASSERT_EQ(deep.actions.size(), 1u);
    EXPECT_EQ(deep.actions[0].kind, SAFE_UNKNOWN);
    EXPECT_EQ(deep.actions[0].digest, hash(exec(kToken, kTransfer)));
    Walk full(batch(many), size, kMulti, 1);
    ASSERT_TRUE(full.complete);
    EXPECT_EQ(full.actions.size(), SAFE_REVIEW_MAX_ACTIONS);
  }
  unknown(batch(join({many, packed(kToken, kTransfer)})), kMulti, 1);
}

TEST(SafeReview, MigrationRequiresTheExactLibraryAndArguments) {
  const Bytes migration = {0x52, 0x66, 0x43, 0xf6, 0x9b, 0x81, 0xb0,
                           0x08, 0xf4, 0x6d, 0x95, 0xcd, 0x5c, 0xed,
                           0x5e, 0xc0, 0xed, 0xff, 0xda, 0xc6};
  const Bytes setup = {0xbd, 0x89, 0xa1, 0xce, 0x4d, 0xde, 0x36,
                       0x8f, 0xfa, 0xb0, 0xec, 0x35, 0x50, 0x6e,
                       0xec, 0xe0, 0xb1, 0xff, 0xdc, 0x54};
  const Bytes singleton = {0x29, 0xfc, 0xb4, 0x3b, 0x46, 0x53, 0x1b,
                           0xca, 0x00, 0x3d, 0xdc, 0x8f, 0xcb, 0x67,
                           0xff, 0xe9, 0x19, 0x00, 0xc7, 0x62};
  const auto move = selector("migrateSingleton()");
  const auto change =
      join({selector("setupToL2(address)"), address(singleton)});
  for (auto chunk : kChunks) {
    Walk w(batch(join({packed(migration, move, 1), packed(setup, change, 1)})),
           chunk, kMulti, 1);
    ASSERT_TRUE(w.complete);
    ASSERT_EQ(w.actions.size(), 2u);
    EXPECT_EQ(w.actions[0].kind, SAFE_MIGRATION);
    EXPECT_EQ(w.actions[1].kind, SAFE_SETUP);
  }
  unknown(move, kOther, 1);
  unknown(join({move, {0}}), migration, 1);
  unknown(change, setup, 1, 7654321);
  unknown(join({selector("setupToL2(address)"), address(kOther)}), setup, 1);
}
}  // namespace
