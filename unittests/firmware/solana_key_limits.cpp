// Regression tests for Solana key-list limits and host-resolved lookup keys
// that shipped without one (audit v9 F9-11).

extern "C" {
#include "keepkey/firmware/solana.h"
}

#include "gtest/gtest.h"

#include <cstring>
#include <vector>

namespace {

typedef std::vector<uint8_t> Bytes;

// A key no other key in these messages equals: tag byte, then the index.
Bytes key(uint8_t tag, uint8_t index) {
  Bytes k(SOL_PUBKEY_SIZE, 0);
  k[0] = tag;
  k[1] = index;
  return k;
}

const uint8_t kPayer = 0x11, kStatic = 0x30, kHost = 0xC0;

// A message whose one instruction is a System transfer of 1 SOL by `program`
// from key 0 to key `to`. `statics` are the static keys (signer first, one
// read-only unsigned key); v0 messages carry one lookup table loading
// `lookups` writable keys (none if lookups < 0).
Bytes transfer_message(bool v0, const std::vector<Bytes>& statics,
                       uint8_t program, uint8_t to, int lookups) {
  Bytes raw;
  if (v0) raw.push_back(0x80);
  raw.insert(raw.end(), {1, 0, 1});
  raw.push_back((uint8_t)statics.size());  // < 128: one compact-u16 byte
  for (const Bytes& k : statics) raw.insert(raw.end(), k.begin(), k.end());
  raw.insert(raw.end(), 32, 0xBB);  // blockhash
  raw.insert(raw.end(), {1, program, 2, 0, to, 12, 2, 0, 0, 0});
  raw.insert(raw.end(), {0x00, 0xCA, 0x9A, 0x3B, 0, 0, 0, 0});
  if (!v0) return raw;
  if (lookups < 0) {
    raw.push_back(0);
    return raw;
  }
  raw.push_back(1);
  raw.insert(raw.end(), 32, 0x55);
  raw.push_back((uint8_t)lookups);
  for (int i = 0; i < lookups; i++) raw.push_back((uint8_t)i);
  raw.push_back(0);
  return raw;
}

// Payer, then `n - 2` filler keys, then the System Program (all zeroes), the
// read-only unsigned key, last.
std::vector<Bytes> static_keys(size_t n) {
  std::vector<Bytes> keys = {Bytes(SOL_PUBKEY_SIZE, kPayer)};
  for (size_t i = 1; i + 1 < n; i++) keys.push_back(key(kStatic, (uint8_t)i));
  keys.push_back(Bytes(SOL_PUBKEY_SIZE, 0));
  return keys;
}

Bytes host_keys(size_t n) {
  Bytes flat;
  for (size_t i = 0; i < n; i++) {
    const Bytes k = key(kHost, (uint8_t)i);
    flat.insert(flat.end(), k.begin(), k.end());
  }
  return flat;
}

}  // namespace

static_assert(SOL_MAX_ACCOUNTS == 64, "review boundary changed");
// SOL_MAX_ACCOUNTS static keys are all loaded and reviewable, the last one
// included; one more and only the signers are loaded, as a blind sign.
TEST(SolanaKeyLimits, SixtyFourStaticKeysVerifySixtyFiveAreOpaque) {
  for (bool v0 : {false, true}) {
    SCOPED_TRACE(v0 ? "v0" : "legacy");
    std::vector<Bytes> keys = static_keys(SOL_MAX_ACCOUNTS);
    Bytes raw = transfer_message(v0, keys, SOL_MAX_ACCOUNTS - 1,
                                 SOL_MAX_ACCOUNTS - 2, -1);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_VERIFIED,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    EXPECT_EQ(SOL_MAX_ACCOUNTS, tx.num_accounts);
    EXPECT_EQ(SOL_MAX_ACCOUNTS, tx.num_static_accounts);
    ASSERT_EQ(1, tx.num_instructions);
    EXPECT_EQ(SOL_INSTR_SYSTEM_TRANSFER, tx.instructions[0].type);
    EXPECT_EQ(0, memcmp(tx.instructions[0].to,
                        keys[SOL_MAX_ACCOUNTS - 2].data(), SOL_PUBKEY_SIZE));
    EXPECT_EQ(1000000000ULL, tx.instructions[0].lamports);

    keys.insert(keys.end() - 1, key(kStatic, SOL_MAX_ACCOUNTS - 1));
    ASSERT_EQ((size_t)SOL_MAX_ACCOUNTS + 1, keys.size());
    raw =
        transfer_message(v0, keys, SOL_MAX_ACCOUNTS, SOL_MAX_ACCOUNTS - 1, -1);
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
              solana_inspectTx(raw.data(), raw.size(), &tx));
    EXPECT_EQ(1, tx.num_accounts);  // the signer, nothing past it
    EXPECT_EQ(0, tx.num_instructions);
    EXPECT_TRUE(solana_signerInTx(keys[0].data(), &tx));
  }
}

// Static plus host-resolved keys may total SOL_MAX_ACCOUNTS, however split;
// one more is refused outright, never a blind sign.
TEST(SolanaKeyLimits, HostLookupKeysFillTo64AndRefuse65) {
  for (size_t statics : {(size_t)3, (size_t)SOL_MAX_ACCOUNTS - 1}) {
    SCOPED_TRACE(statics);
    const size_t fits = SOL_MAX_ACCOUNTS - statics;
    const std::vector<Bytes> keys = static_keys(statics);
    const uint8_t last = SOL_MAX_ACCOUNTS - 1;  // the last host key
    const Bytes host = host_keys(fits + 1);

    Bytes raw =
        transfer_message(true, keys, (uint8_t)(statics - 1), last, (int)fits);
    SolanaParsedTx tx;
    ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
              solana_inspectTxWithHostLut(raw.data(), raw.size(), host.data(),
                                          SOL_PUBKEY_SIZE, fits, &tx));
    EXPECT_EQ(SOL_MAX_ACCOUNTS, tx.num_accounts);
    EXPECT_EQ(statics, tx.num_static_accounts);
    ASSERT_EQ(1, tx.num_instructions);
    EXPECT_EQ(SOL_INSTR_SYSTEM_TRANSFER, tx.instructions[0].type);
    EXPECT_EQ(
        0, memcmp(tx.instructions[0].to,
                  host.data() + (fits - 1) * SOL_PUBKEY_SIZE, SOL_PUBKEY_SIZE));
    EXPECT_TRUE(solana_isHostLutKey(&tx, tx.instructions[0].to));
    EXPECT_FALSE(solana_isHostLutKey(&tx, tx.instructions[0].from));

    raw = transfer_message(true, keys, (uint8_t)(statics - 1), last,
                           (int)fits + 1);
    EXPECT_EQ(SOL_TX_REVIEW_MALFORMED,
              solana_inspectTxWithHostLut(raw.data(), raw.size(), host.data(),
                                          SOL_PUBKEY_SIZE, fits + 1, &tx));
  }
}

// Solana only invokes a static program id. A host-resolved key in the
// program slot is refused, even one the host claims is the System Program,
// which would otherwise decode the instruction as a plain transfer.
TEST(SolanaKeyLimits, HostLookupKeyNeverSuppliesTheProgramId) {
  const std::vector<Bytes> two = {Bytes(SOL_PUBKEY_SIZE, kPayer),
                                  key(kStatic, 1)};
  const Bytes system_program(SOL_PUBKEY_SIZE, 0);
  const Bytes raw = transfer_message(true, two, 2, 1, 1);
  SolanaParsedTx tx;
  EXPECT_EQ(
      SOL_TX_REVIEW_MALFORMED,
      solana_inspectTxWithHostLut(raw.data(), raw.size(), system_program.data(),
                                  SOL_PUBKEY_SIZE, 1, &tx));

  // Control: the System Program as a static key, the host key an operand.
  const std::vector<Bytes> three = static_keys(3);
  const Bytes host = host_keys(1);
  const Bytes operand = transfer_message(true, three, 2, 3, 1);
  ASSERT_EQ(SOL_TX_REVIEW_OPAQUE,
            solana_inspectTxWithHostLut(operand.data(), operand.size(),
                                        host.data(), SOL_PUBKEY_SIZE, 1, &tx));
  EXPECT_EQ(SOL_INSTR_SYSTEM_TRANSFER, tx.instructions[0].type);
  const Bytes program_slot = transfer_message(true, three, 3, 1, 1);
  EXPECT_EQ(
      SOL_TX_REVIEW_MALFORMED,
      solana_inspectTxWithHostLut(program_slot.data(), program_slot.size(),
                                  host.data(), SOL_PUBKEY_SIZE, 1, &tx));
}
