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
  std::vector<Bytes> owners, setups;
  bool complete = false;
  bool cancel = false;
  unsigned count = 0;
  static bool emit(void* p, const SafeAction* a) {
    Walk* w = static_cast<Walk*>(p);
    if (a->kind == SAFE_OWNER) {
      auto ptr = a->data + SAFE_CREATION_HEAD + 12;
      w->owners.emplace_back(ptr, ptr + 20);
      EXPECT_EQ(a->number, w->owners.size());
      return !w->cancel;
    }
    if (a->kind == SAFE_CONFIGURATION) {
      w->setups.emplace_back(a->hash, a->hash + 32);
      return !w->cancel;
    }
    auto& list = a->kind == SAFE_CONTAINER    ? w->containers
                 : a->kind == SAFE_SIGNATURES ? w->signatures
                                              : w->actions;
    const unsigned limit = a->kind == SAFE_COW_ORDER                   ? 164u
                           : a->kind == SAFE_CONTAINER && a->operation ? 68u
                                                                       : 132u;
    list.push_back(
        {a->kind, a->index, Bytes(a->to, a->to + 20),
         Bytes(a->actor, a->actor + 20), Bytes(a->value, a->value + 32),
         a->data ? Bytes(a->data, a->data + std::min(a->length, limit))
                 : Bytes{},
         Bytes(a->hash, a->hash + 32), a->operation, a->length});
    return !w->cancel;
  }

  static bool known(void*, const uint8_t* to) {
    return !memcmp(kToken.data(), to, 20);
  }

  Walk() = default;

  bool onChain(const Bytes& data, size_t chunk, const Bytes& target = kSafe) {
    SafeReview r{};
    SHA3_CTX whole;
    const SafeReviewCallbacks cb = {emit, known, this};
    if (!safe_review_call_begin(&r, &cb, 8453, target.data(), kZero.data(),
                                data.size(), data.data(),
                                std::min(data.size(), chunk), &whole))
      return false;
    count = r.plan.count;
    for (size_t at = 0; at < data.size(); at += chunk)
      if (!safe_review_feed(&r, data.data() + at,
                            std::min(chunk, data.size() - at)))
        return false;
    return safe_review_finish(&r, 0);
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

Walk account(const Bytes& data, bool decline = false) {
  SafeReview r{};
  Walk w;
  w.cancel = decline;
  const SafeReviewCallbacks cb = {Walk::emit, Walk::known, &w};
  w.complete = safe_review_account(&r, &cb, 8453, kSafe.data(), data.data(),
                                   data.size());
  w.count = r.plan.count;
  return w;
}

TEST(SafeReview, AccountCalls) {
  const auto tuple = join({address(kToken), kZero, word(96), tail(kTransfer)});
  const auto single = join({selector("execute(address,uint256,bytes)"), tuple});
  const auto module =
      join({selector("executeUserOp(address,uint256,bytes,uint8)"),
            address(kToken), kZero, word(128), word(0), tail(kTransfer)});
  for (const auto& call :
       {single, module,
        join({selector("executeUserOp(address,uint256,bytes)"), tuple})}) {
    const auto w = account(call);
    ASSERT_TRUE(w.complete);
    ASSERT_EQ(w.actions.size(), 1u);
    EXPECT_EQ(w.actions[0].kind, SAFE_TRANSFER);
    EXPECT_EQ(w.actions[0].actor, kSafe);
    EXPECT_EQ(w.actions[0].to, kToken);
    EXPECT_EQ(w.actions[0].prefix, kTransfer);
    EXPECT_FALSE(account(call, true).complete);
  }
  const auto calls =
      batch(join({packed(kToken, kTransfer), packed(kOther, {}, 0, word(15))}));
  const auto w =
      account(join({selector("executeUserOp(address,uint256,bytes,uint8)"),
                    address(kMulti), kZero, word(128), word(1), tail(calls)}));
  ASSERT_TRUE(w.complete);
  ASSERT_EQ(w.actions.size(), 2u);
  EXPECT_EQ(w.actions[0].kind, SAFE_TRANSFER);
  EXPECT_EQ(w.actions[1].kind, SAFE_SEND);
  EXPECT_EQ(w.actions[1].value, word(15));
  EXPECT_EQ(w.actions[1].actor, kSafe);
  const Bytes unreadable(1103, 0xee);
  const auto opaque =
      account(join({selector("execute(address,uint256,bytes)"), address(kOther),
                    word(7), word(96), tail(unreadable)}));
  ASSERT_TRUE(opaque.complete);
  ASSERT_EQ(opaque.actions.size(), 1u);
  EXPECT_EQ(opaque.actions[0].kind, SAFE_UNKNOWN);
  EXPECT_EQ(opaque.actions[0].digest, hash(unreadable));
  EXPECT_EQ(opaque.actions[0].to, kOther);
  EXPECT_EQ(opaque.actions[0].value, word(7));
  auto dirty = module;
  dirty[131] = 2;
  EXPECT_FALSE(account(dirty).complete);
  dirty = module;
  dirty[100] = 1;
  EXPECT_FALSE(account(dirty).complete);
}

TEST(SafeReview, AccountBatchesCheckAllOffsetsBeforeAnyAction) {
  const auto first = join({address(kSafe), word(1), word(96), tail({})});
  const auto second = join({address(kToken), kZero, word(96), tail(kTransfer)});
  const auto tuples =
      join({selector("executeBatch((address,uint256,bytes)[])"), word(32),
            word(2), word(64), word(64 + first.size()), first, second});
  const auto arrays = join(
      {selector("executeBatch(address[],uint256[],bytes[])"), word(96),
       word(192), word(288), word(2), address(kSafe), address(kToken), word(2),
       word(1), kZero, word(2), word(64), word(96), tail({}), tail(kTransfer)});
  for (const auto& call : {tuples, arrays}) {
    const auto w = account(call);
    ASSERT_TRUE(w.complete);
    EXPECT_EQ(w.count, 2u);
    ASSERT_EQ(w.actions.size(), 2u);
    EXPECT_EQ(w.actions[0].kind, SAFE_SEND);
    EXPECT_EQ(w.actions[0].value, word(1));
    EXPECT_EQ(w.actions[1].kind, SAFE_TRANSFER);
    EXPECT_EQ(w.actions[1].prefix, kTransfer);
    EXPECT_FALSE(account(call, true).complete);
    for (size_t n = 0; n < call.size(); ++n) {
      const auto short_call = account(Bytes(call.begin(), call.begin() + n));
      ASSERT_FALSE(short_call.complete) << n;
      ASSERT_TRUE(short_call.actions.empty()) << n;
    }
    auto bad = call;
    bad.back() = 1;
    EXPECT_TRUE(account(bad).actions.empty());
    EXPECT_TRUE(account(join({call, kZero})).actions.empty());
  }
}

Bytes collectibles(unsigned n, const Bytes& data) {
  auto b = join({selector("safeBatchTransferFrom(address,address,uint256[],"
                          "uint256[],bytes)"),
                 address(kSafe), address(kOther), word(160), word(192 + 32 * n),
                 word(224 + 64 * n), word(n)});
  for (unsigned i = 0; i < n; ++i) b = join({b, word(i + 100)});
  b = join({b, word(n)});
  for (unsigned i = 0; i < n; ++i) b = join({b, word(i + 7)});
  return join({b, tail(data)});
}

TEST(SafeReview, Collectibles) {
  const auto single =
      join({selector("safeTransferFrom(address,address,uint256,uint256,bytes)"),
            address(kSafe), address(kOther), Bytes(32, 0xff), word(3),
            word(160), tail(Bytes(2049, 0x81))});
  const auto many = collectibles(33, {0x42});
  for (const auto& data : {single, collectibles(0, {}), collectibles(1, {}),
                           collectibles(11, Bytes(32, 2)), many}) {
    for (size_t n : {0, 1, 2, 3})
      EXPECT_FALSE(safe_wallet_call(data.data(), data.size(), n));
    ASSERT_TRUE(safe_wallet_call(data.data(), data.size(), 4));
    for (auto chunk : kChunks) {
      Walk w;
      ASSERT_TRUE(w.onChain(data, chunk));
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_EQ(w.actions[0].kind, SAFE_ERC1155);
      const auto packed_pair =
          batch(join({packed(kToken, data), packed(kOther, single)}));
      Walk wrapped(packed_pair, chunk, kOnly, 1);
      ASSERT_TRUE(wrapped.complete);
      ASSERT_EQ(wrapped.actions.size(), 2u);
      for (const auto& a : wrapped.actions) EXPECT_EQ(a.kind, SAFE_ERC1155);
      Walk cancelled;
      cancelled.cancel = true;
      EXPECT_FALSE(cancelled.onChain(data, chunk));
    }
    unknown(data, kToken, 1);
  }
  for (const auto& data : {single, many}) {
    for (size_t at : {4u, 36u, 132u, 163u, 164u, 195u,
                      static_cast<unsigned>(data.size() - 1)}) {
      auto dirty = data;
      dirty[at] ^= 1;
      unknown(dirty);
    }
    unknown(join({data, word(0)}));
    unknown(Bytes(data.begin(), data.end() - 1));
  }
  for (size_t at : {68u, 99u, 100u, 131u, 196u + 33 * 32, 227u + 33 * 32,
                    228u + 66 * 32, 259u + 66 * 32}) {
    auto dirty = many;
    dirty[at] ^= 1;
    unknown(dirty);
  }
  auto short_call = collectibles(3, {2, 1, 4});
  for (size_t i = 0; i < short_call.size(); ++i)
    if (i) unknown(Bytes(short_call.begin(), short_call.begin() + i));
}

/* A Safe takes these from itself only. Zodiac modules also have enableModule,
 * disableModule and setGuard, and another Safe can take an approveHash. */
bool ownCall(SafeActionKind kind) {
  return (kind >= SAFE_ADD_OWNER && kind <= SAFE_THRESHOLD) ||
         kind == SAFE_MODULE_GUARD || kind == SAFE_FALLBACK ||
         kind == SAFE_DOMAIN_VERIFIER;
}

void ownCallElsewhere(const Bytes& data, SafeActionKind kind) {
  const auto only = [](const Walk& w) {
    EXPECT_TRUE(w.complete);
    EXPECT_EQ(w.actions.size(), 1u);
    return w.actions.empty() ? SAFE_LIMITS_HIDDEN : w.actions[0].kind;
  };
  const Bytes toSafe = exec(kSafe, data), toOther = exec(kOther, data);
  const auto module = [&](const Bytes& to) {
    return join({selector("execTransactionFromModule(address,uint256,bytes,"
                          "uint8)"),
                 address(to), kZero, word(128), kZero, tail(data)});
  };
  const auto operation = [&](const Bytes& to) {
    return join({selector("executeUserOp(address,uint256,bytes,uint8)"),
                 address(to), kZero, word(128), kZero, tail(data)});
  };
  unknown(data, kOther);
  EXPECT_EQ(only(Walk(batch(packed(kSafe, data)), 1024, kMulti, 1)), kind);
  EXPECT_EQ(only(Walk(batch(packed(kOther, data)), 1024, kMulti, 1)),
            SAFE_UNKNOWN);
  EXPECT_EQ(only(Walk(toSafe, 1024, kSafe)), kind);
  EXPECT_EQ(only(Walk(toOther, 1024, kSafe)), SAFE_UNKNOWN);
  EXPECT_EQ(only(Walk(toOther, 1024, kOther)), kind);
  /* Whose module this is, KeepKey cannot tell. */
  EXPECT_EQ(only(Walk(module(kSafe), 1024, kInner)), kind);
  EXPECT_EQ(only(account(operation(kSafe))), kind);
  EXPECT_EQ(only(account(operation(kOther))), SAFE_UNKNOWN);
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
      {"decreaseApproval(address,uint256)", join({a, max}), SAFE_DECREASE, {0}},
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
      {"setDomainVerifier(bytes32,address)",
       join({max, b}),
       SAFE_DOMAIN_VERIFIER,
       {1}},
      {"setDomainVerifier(bytes32,address)",
       join({kZero, kZero}),
       SAFE_DOMAIN_VERIFIER,
       {1}},
      {"deposit(uint256,address)", join({max, a}), SAFE_VAULT_DEPOSIT, {1}},
      {"mint(uint256,address)", join({max, a}), SAFE_VAULT_MINT, {1}},
      {"withdraw(uint256,address,address)",
       join({max, a, b}),
       SAFE_VAULT_WITHDRAW,
       {1, 2}},
      {"redeem(uint256,address,address)",
       join({max, a, b}),
       SAFE_VAULT_REDEEM,
       {1, 2}},
      {"approveHash(bytes32)", max, SAFE_APPROVE_HASH, {}}};
  for (const auto& row : rows) {
    SCOPED_TRACE(row.signature);
    auto data = join({selector(row.signature), row.words});
    const Bytes& to = ownCall(row.kind) ? kSafe : kToken;
    for (size_t size : kChunks) {
      Walk w(data, size, to, 0, word(99));
      ASSERT_TRUE(w.complete);
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_EQ(w.actions[0].kind, row.kind);
      EXPECT_EQ(w.actions[0].prefix, data);
      EXPECT_EQ(w.actions[0].value, word(99));
      EXPECT_EQ(w.actions[0].to, to);
    }
    /* Only the Safe itself can change its owners. */
    if (ownCall(row.kind)) ownCallElsewhere(data, row.kind);
    for (auto arg : row.dirty) {
      auto bad = data;
      bad[4 + 32 * arg] = 1;
      unknown(bad, to);
    }
    unknown(join({data, {0}}), to);
    data.pop_back();
    unknown(data, to);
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
        Walk wallet;
        ASSERT_TRUE(safe_wallet_call(data.data(), data.size(), 4));
        ASSERT_TRUE(wallet.onChain(data, size));
        ASSERT_EQ(wallet.actions.size(), 1u);
        EXPECT_EQ(wallet.actions[0].actor, kSafe);
        EXPECT_EQ(wallet.actions[0].kind, SAFE_TRANSFER);
        EXPECT_EQ(wallet.count, size >= data.size() ? 1u : 0u);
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

TEST(SafeReview, CowOrderIdAndCanonicalBoolean) {
  const Bytes settlement = {0x90, 0x08, 0xd1, 0x9f, 0x58, 0xaa, 0xbd,
                            0x9e, 0xd0, 0xd6, 0x09, 0x71, 0x56, 0x5a,
                            0xa8, 0x51, 0x05, 0x60, 0xab, 0x41};
  auto uid = join({Bytes(32, 0x91), kOther, {0x81, 0x23, 0x45, 0x67}});
  for (unsigned sign : {0, 1}) {
    auto data = join({selector("setPreSignature(bytes,bool)"), word(64),
                      word(sign), tail(uid)});
    for (size_t n : {0, 1, 2, 3})
      EXPECT_FALSE(safe_wallet_call(data.data(), data.size(), n));
    for (size_t length : {4, 68, 163, 165, 196, 2048})
      EXPECT_FALSE(safe_wallet_call(data.data(), length, 4));
    EXPECT_TRUE(safe_wallet_call(data.data(), data.size(), 4));
    for (size_t n : kChunks) {
      Walk w;
      ASSERT_TRUE(w.onChain(data, n, settlement));
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_EQ(w.actions[0].kind, SAFE_COW_ORDER);
      EXPECT_EQ(w.actions[0].prefix, data);
      Walk wrapped(batch(packed(settlement, data)), n, kMulti, 1);
      ASSERT_TRUE(wrapped.complete);
      ASSERT_EQ(wrapped.actions.size(), 1u);
      EXPECT_EQ(wrapped.actions[0].kind, SAFE_COW_ORDER);
      EXPECT_EQ(wrapped.actions[0].prefix, data);
      for (size_t byte = 0; byte < settlement.size(); ++byte) {
        auto other = settlement;
        other[byte] ^= 1;
        Walk raw;
        ASSERT_TRUE(raw.onChain(data, n, other));
        Walk nested(batch(packed(other, data)), n, kMulti, 1);
        ASSERT_TRUE(nested.complete);
        for (const auto* walk : {&raw, &nested}) {
          ASSERT_EQ(walk->actions.size(), 1u);
          EXPECT_EQ(walk->actions[0].kind, SAFE_UNKNOWN);
          EXPECT_EQ(walk->actions[0].to, other);
          EXPECT_EQ(walk->actions[0].digest, hash(data));
        }
      }
    }
    for (auto pos : {0, 4, 35, 36, 67, 68, 99, 156, 163}) {
      auto bad = data;
      bad[pos] ^= 2;
      unknown(bad, settlement);
    }
    unknown(data, settlement, 1);
    unknown(join({data, word(0)}), settlement);
    data.pop_back();
    unknown(data, settlement);
  }
}

TEST(SafeReview, WalletConsumesOnceAndWithdrawsAMalformedPreview) {
  auto approve = join({selector("approveHash(bytes32)"), word(37)});
  auto calls = batch(join({packed(kOther, {}), packed(kToken, kTransfer)}));
  EXPECT_FALSE(safe_wallet_call(calls.data(), calls.size(), 4));
  EXPECT_TRUE(safe_wallet_call(approve.data(), approve.size(), 4));
  auto good = exec(kMulti, calls, 1, Bytes(1300, 0x42));
  for (size_t chunk : kChunks) {
    Walk w, auth, declined;
    ASSERT_TRUE(auth.onChain(approve, chunk));
    ASSERT_EQ(auth.actions.size(), 1u);
    EXPECT_EQ(auth.actions[0].kind, SAFE_APPROVE_HASH);
    EXPECT_EQ(auth.actions[0].prefix, approve);
    ASSERT_TRUE(w.onChain(good, chunk));
    ASSERT_EQ(w.actions.size(), 2u);
    EXPECT_EQ(w.actions[0].kind, SAFE_SEND);
    EXPECT_EQ(w.actions[1].kind, SAFE_TRANSFER);
    ASSERT_EQ(w.signatures.size(), 1u);
    EXPECT_EQ(w.signatures[0].length, 1300u);
    declined.cancel = true;
    EXPECT_FALSE(declined.onChain(good, chunk));
    EXPECT_TRUE(declined.actions.empty());
    for (size_t pos :
         {good.size() - 1, good.size() - 1344, size_t(356 + 68 + 85 + 53)}) {
      auto bad = good;
      bad[pos] ^= 1;
      Walk broken;
      ASSERT_TRUE(broken.onChain(bad, chunk));
      ASSERT_GE(broken.actions.size(), 2u);
      const auto& last = broken.actions.back();
      EXPECT_EQ(last.index, 0u);
      EXPECT_EQ(last.kind, SAFE_UNKNOWN);
      EXPECT_EQ(last.to, kSafe);
      EXPECT_EQ(last.length, bad.size());
      EXPECT_EQ(last.digest, hash(bad));
      EXPECT_TRUE(
          std::equal(last.prefix.begin(), last.prefix.end(), bad.begin()));
    }
  }
}

Bytes creation(const std::string& name, const Bytes& data) {
  auto setup =
      join({selector("setup(address[],uint256,address,bytes,address,"
                     "address,uint256,address)"),
            word(256), word(2), address(kInner), word(384), address(kSafe),
            kZero, word(7), address(kOther), word(3), address(kInner),
            address(kToken), address(kOther), tail(data)});
  return join({selector(name + "(address,bytes,uint256)"), address(kToken),
               word(96), word(87), tail(setup)});
}

TEST(SafeReview, FactoryRequiresCanonicalSetup) {
  for (auto name :
       {"createProxyWithNonce", "createChainSpecificProxyWithNonce"}) {
    auto data = creation(name, Bytes(4097, 0x75));
    ASSERT_TRUE(safe_wallet_call(data.data(), data.size(), 4));
    for (size_t chunk : kChunks) {
      Walk w(data, chunk, kInner);
      ASSERT_TRUE(w.complete);
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_EQ(w.actions[0].kind, SAFE_CREATE);
      EXPECT_EQ(w.owners, (std::vector<Bytes>{kInner, kToken, kOther}));
      ASSERT_EQ(w.setups.size(), 1u);
      EXPECT_EQ(w.setups[0], hash(Bytes(4097, 0x75)));
      Walk wallet;
      ASSERT_TRUE(wallet.onChain(data, chunk));
      ASSERT_EQ(wallet.actions.size(), 1u);
      EXPECT_EQ(wallet.actions[0].kind, w.actions[0].kind);
      EXPECT_EQ(wallet.owners, w.owners);
      EXPECT_EQ(wallet.setups, w.setups);
    }
    for (auto at : {4,   36,  67,  100, 131, 132, 136, 167, 168, 199, 200, 263,
                    264, 296, 360, 392, 423, 424, 456, 488, 520, 551, 4649}) {
      auto bad = data;
      bad[at] ^= 128;
      unknown(bad);
    }
    auto bad = data;
    bad.back() = 1;
    unknown(bad);
    unknown(join({data, Bytes(32)}));
    data.pop_back();
    unknown(data);
  }
}

Bytes scopeFunction(const Bytes& value, unsigned n = 2) {
  const auto fn = join({selector("synthetic(bytes)"), Bytes(28)});
  Bytes args =
      join({selector("scopeFunction(bytes32,address,bytes4,"
                     "(uint8,uint8,uint8,bytes)[],uint8)"),
            word(17), address(kOther), fn, word(160), word(3), word(n)});
  for (size_t i = 0; i < n; ++i) {
    auto offset = word(n * 32 + i * 160);
    args.insert(args.end(), offset.begin(), offset.end());
  }
  for (size_t i = 0; i < n; ++i) {
    auto row = join({word(0), word(i == 0 ? 5 : 1), word(i == 0 ? 5 : 16),
                     word(128), tail(i == n - 1 ? value : Bytes{})});
    args.insert(args.end(), row.begin(), row.end());
  }
  return args;
}

TEST(SafeReview, RolesV2SelectorsAndStrictArguments) {
  const auto addr = address(kOther), role = word(12);
  const auto fn = join({selector("read(bytes)"), Bytes(28)});
  struct Row {
    const char* signature;
    Bytes args;
    std::vector<unsigned> dirty;
  };
  const Row rows[] = {
      {"assignRoles(address,bytes32[],bool[])",
       join({addr, word(96), word(160), word(1), role, word(1), word(1)}),
       {0, 32, 63, 95, 96, 191, 192, 223}},
      {"scopeTarget(bytes32,address)", join({role, addr}), {32}},
      {"allowTarget(bytes32,address,uint8)",
       join({role, addr, word(3)}),
       {32, 64, 95}},
      {"revokeTarget(bytes32,address)", join({role, addr}), {32}},
      {"allowFunction(bytes32,address,bytes4,uint8)",
       join({role, addr, fn, word(2)}),
       {32, 68, 95, 96, 127}},
      {"revokeFunction(bytes32,address,bytes4)",
       join({role, addr, fn}),
       {32, 68, 95}},
      {"setTransactionUnwrapper(address,bytes4,address)",
       join({addr, fn, address(kInner)}),
       {0, 36, 63, 64}},
      {"setDefaultRole(address,bytes32)", join({addr, role}), {0}},
      {"setAllowance(bytes32,uint128,uint128,uint128,uint64,uint64)",
       join({role, word(1), word(2), word(3), word(4), word(5)}),
       {32, 64, 96, 128, 160}}};
  for (const auto& row : rows) {
    SCOPED_TRACE(row.signature);
    auto data = join({selector(row.signature), row.args});
    for (size_t size : kChunks) {
      Walk w(data, size, kInner);
      ASSERT_TRUE(w.complete);
      ASSERT_EQ(w.actions.size(), 1u);
      EXPECT_NE(w.actions[0].kind, SAFE_UNKNOWN);
      EXPECT_EQ(w.actions[0].to, kInner);
    }
    for (auto pos : row.dirty) {
      auto bad = data;
      bad[4 + pos] ^= 0x80;
      unknown(bad);
    }
    unknown(join({data, {0}}));
    data.pop_back();
    unknown(data);
  }
}

TEST(SafeReview, ScopeFunctionUsesEveryWordOrShowsTheWholeHash) {
  for (auto step : kChunks) {
    const auto good = scopeFunction(address(kInner));
    Walk w(good, step);
    ASSERT_TRUE(w.complete);
    ASSERT_EQ(w.actions.size(), 1u);
    EXPECT_NE(w.actions[0].kind, SAFE_UNKNOWN);
    EXPECT_EQ(w.actions[0].digest, hash(good));
    for (auto at : {36, 72, 100, 131, 132, 163}) {
      auto bad = good;
      bad[at] ^= 128;
      unknown(bad);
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
    EXPECT_EQ(w.signatures.front().length, 65u);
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
