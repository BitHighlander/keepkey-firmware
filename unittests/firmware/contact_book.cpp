extern "C" {
#include "keepkey/firmware/contact_book.h"
}

#include "contact_book_vectors.h"
#include "gtest/gtest.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

namespace {

std::vector<uint8_t> hex(const char* value) {
  std::vector<uint8_t> out;
  for (size_t i = 0; value[i]; i += 2) {
    unsigned byte = 0;
    sscanf(value + i, "%2x", &byte);
    out.push_back(static_cast<uint8_t>(byte));
  }
  return out;
}

const char* const kNetworks[] = {"bip122:000000000019d6689c085ae165831e93",
                                 "bip122:000000000933ea01ad0ee984209779ba"};
const char* const kWitness[] = {"bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs",
                                "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr"};

TEST(ContactBook, BitcoinWitnessContactsUseLowercase) {
  const char* legacy[] = {"1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1",
                          "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"};
  auto parse = [](unsigned i, const std::string& address) {
    const auto* net = kNetworks[i];
    auto request = hex("4b4b414252455131010000000701");
    request.push_back(strlen(net));
    request.insert(request.end(), net, net + strlen(net));
    request.push_back(CONTACT_BOOK_DEST_ADDRESS_TEXT);
    request.push_back(address.size());
    request.insert(request.end(), address.begin(), address.end());
    request.insert(request.end(), {1, 'A'});
    ContactBookManifest manifest{};
    ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
    return contact_book_parse_request(request.data(), request.size(), &manifest,
                                      entries, nullptr);
  };
  for (unsigned i : {0u, 1u}) {
    for (std::string address : {kWitness[i], legacy[i]}) {
      EXPECT_TRUE(parse(i, address));
      EXPECT_FALSE(parse(1 - i, address));
      address.back() = '2';
      EXPECT_FALSE(parse(i, address));
    }
    std::string addr = kWitness[i];
    addr[1] -= 'a' - 'A';
    EXPECT_FALSE(parse(i, addr));
    for (auto& c : addr)
      if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    EXPECT_FALSE(parse(i, addr));
  }
}

TEST(ContactBook, ParsesBulkRequestAndMatchesHostRoot) {
  const auto request =
      hex("4b4b414252455131010000000703"
          "086569703135353a310114111111111111111111111111111111111111111105416c696365"
          "0a6569703135353a3133370114222222222222222222222222222222222222222203426f62"
          "086569703135353a3101143333333333333333333333333333333333333333054361726f6c");
  const auto expected_root =
      hex("79eb40842fdd0252902ded5888d9267cbd66db8e67de50ef2a34750a42928c65");
  ContactBookManifest manifest{};
  ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
  ASSERT_TRUE(contact_book_parse_request(request.data(), request.size(),
                                         &manifest, entries, nullptr));
  EXPECT_EQ(7u, manifest.revision);
  EXPECT_EQ(3u, manifest.count);
  EXPECT_EQ(0, memcmp(manifest.root, expected_root.data(), 32));
  EXPECT_STREQ("Alice", entries[0].label);
  EXPECT_STREQ("Bob", entries[1].label);
}

TEST(ContactBook, RejectsControlCharactersAndTrailingData) {
  auto request =
      hex("4b4b414252455131010000000101"
          "086569703135353a310114111111111111111111111111111111111111111103426f62");
  ContactBookManifest manifest{};
  ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
  request.back() = '\n';
  EXPECT_FALSE(contact_book_parse_request(request.data(), request.size(),
                                          &manifest, entries, nullptr));
  request.back() = 'b';
  request.push_back(0);
  EXPECT_FALSE(contact_book_parse_request(request.data(), request.size(),
                                          &manifest, entries, nullptr));
}

TEST(ContactBook, RejectsLabelsWithEdgeSpaces) {
  const auto good =
      hex("4b4b414252455131010000000101"
          "086569703135353a310114111111111111111111111111111111111111111103426f62");
  ContactBookManifest manifest{};
  ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
  ASSERT_TRUE(contact_book_parse_request(good.data(), good.size(), &manifest,
                                         entries, nullptr));
  /* "B b" stays valid; " ob", "Bo " and "   " do not. */
  for (const char* label : {" ob", "Bo ", "   "}) {
    auto request = good;
    std::memcpy(request.data() + request.size() - 3, label, 3);
    EXPECT_FALSE(contact_book_parse_request(request.data(), request.size(),
                                            &manifest, entries, nullptr))
        << "'" << label << "'";
  }
  auto inner = good;
  std::memcpy(inner.data() + inner.size() - 3, "B b", 3);
  EXPECT_TRUE(contact_book_parse_request(inner.data(), inner.size(), &manifest,
                                         entries, nullptr));
}

struct Contact {
  const char* network;
  uint8_t address_byte;
  const char* label;
  uint8_t type = CONTACT_BOOK_DEST_EVM_ADDRESS;
};

/* A KKABREQ1 request for `contacts`, each address 20 copies of one byte. */
std::vector<uint8_t> requestFor(const std::vector<Contact>& contacts,
                                uint32_t revision = 1) {
  std::vector<uint8_t> out = {'K', 'K', 'A', 'B', 'R', 'E', 'Q', '1', 1};
  for (int shift = 24; shift >= 0; shift -= 8)
    out.push_back(static_cast<uint8_t>(revision >> shift));
  out.push_back(static_cast<uint8_t>(contacts.size()));
  for (const auto& c : contacts) {
    out.push_back(static_cast<uint8_t>(strlen(c.network)));
    out.insert(out.end(), c.network, c.network + strlen(c.network));
    out.push_back(c.type);
    out.push_back(20);
    out.insert(out.end(), 20, c.address_byte);
    out.push_back(static_cast<uint8_t>(strlen(c.label)));
    out.insert(out.end(), c.label, c.label + strlen(c.label));
  }
  return out;
}

bool parses(const std::vector<uint8_t>& request) {
  ContactBookManifest manifest{};
  ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
  return contact_book_parse_request(request.data(), request.size(), &manifest,
                                    entries, nullptr);
}

TEST(ContactBook, NetworkUnderscoresOnlyInReference) {
  const auto text = CONTACT_BOOK_DEST_ADDRESS_TEXT;
  EXPECT_TRUE(
      parses(requestFor({{"cosmos:evmos_9001-2", 'A', "Alice", text}})));
  EXPECT_FALSE(parses(requestFor({{"cos_mos:evmos", 'A', "Alice", text}})));
  EXPECT_FALSE(parses(requestFor({{"cosmos:a:b", 'A', "Alice", text}})));
}

TEST(ContactBook, EvmContactsUseSigningRepresentation) {
  EXPECT_TRUE(parses(requestFor({{"eip155:2147483629", 1, "Alice"}})));
  for (const char* net :
       {"eip155:0", "eip155:01", "eip155:1a", "eip155:2147483630",
        "eip155:4294967297", "EIP155:1", "cosmos:1"})
    EXPECT_FALSE(parses(requestFor({{net, 1, "Alice"}}))) << net;
  EXPECT_FALSE(parses(requestFor(
      {{"eip155:1", 'A', "Alice", CONTACT_BOOK_DEST_ADDRESS_TEXT}})));
}

TEST(ContactBook, OneNamePerAddressAndOneAddressPerNameOnANetwork) {
  EXPECT_TRUE(parses(requestFor({{"eip155:1", 0x11, "Alice"},
                                 {"eip155:1", 0x22, "Bob"}})));
  /* The same contact on two networks is two entries. */
  EXPECT_TRUE(parses(requestFor({{"eip155:1", 0x11, "Alice"},
                                 {"eip155:8453", 0x11, "Alice"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Alice"},
                                  {"eip155:1", 0x11, "Mallory"}})))
      << "one address, two names";
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Alice"},
                                  {"eip155:1", 0x22, "Alice"}})))
      << "one name, two addresses";
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Alice"},
                                  {"eip155:1", 0x22, "Bob"},
                                  {"eip155:1", 0x11, "Carol"}})));
}

TEST(ContactBook, RejectsRunsOfSpacesAndPercentInALabel) {
  EXPECT_TRUE(parses(requestFor({{"eip155:1", 0x11, "Bob at the bank"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Bob  eip155:1"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "100%"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Bob\x7f"}})));
  EXPECT_FALSE(
      parses(requestFor({{"eip155:1", 0x11, "A label of 25 characters."}})));
  EXPECT_TRUE(
      parses(requestFor({{"eip155:1", 0x11, "A label of 24 characters"}})));
}

TEST(ContactBook, RejectsAnEmptyBookRevisionZeroAndABadNetwork) {
  EXPECT_FALSE(parses(requestFor({})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1", 0x11, "Alice"}}, 0)));
  EXPECT_FALSE(parses(requestFor({{"eip155", 0x11, "Alice"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1 ", 0x11, "Alice"}})));
  EXPECT_FALSE(parses(requestFor({{"eip155:1/x", 0x11, "Alice"}})));
}

/* Byte offsets inside a KKABPRF1 proof (see contact_book_process_proof). */
constexpr size_t kCountOffset = 13;
constexpr size_t kRootOffset = 14;
constexpr size_t kSigOffset = 8 + 1 + 4 + 1 + 32 + 33;
constexpr size_t kEntryOffset = kSigOffset + 64;

std::vector<uint8_t> address(const char* hex_address) {
  return hex(hex_address + 2);
}

bool verify(const std::vector<uint8_t>& proof,
            const char* pubkey = ATTESTOR_PUBKEY_ALL) {
  const auto key = hex(pubkey);
  return contact_book_process_proof(proof.data(), proof.size(), key.data());
}

bool matches(const char* network, const std::vector<uint8_t>& destination) {
  return contact_book_match(network, CONTACT_BOOK_DEST_EVM_ADDRESS,
                            destination.data(), destination.size());
}

const auto kAlice = address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045");
const auto kBob = address("0x2222222222222222222222222222222222222222");

TEST(ContactBook, VaultRequestRootMatchesTheVault) {
  ContactBookManifest manifest{};
  ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES]{};
  auto request = hex(REQ3);
  ASSERT_TRUE(contact_book_parse_request(request.data(), request.size(),
                                         &manifest, entries, nullptr));
  EXPECT_EQ(7u, manifest.revision);
  EXPECT_EQ(3u, manifest.count);
  EXPECT_EQ(hex(ROOT3), std::vector<uint8_t>(manifest.root, manifest.root + 32));
  EXPECT_STREQ("eip155:8453", entries[1].network);
  EXPECT_STREQ("Bob Base", entries[1].label);

  request = hex(REQ16);
  ASSERT_TRUE(contact_book_parse_request(request.data(), request.size(),
                                         &manifest, entries, nullptr));
  EXPECT_EQ(16u, manifest.count);
  request = hex(REQ17);
  EXPECT_FALSE(contact_book_parse_request(request.data(), request.size(),
                                          &manifest, entries, nullptr));
}

TEST(ContactBook, VaultProofsVerifyAndLabelOnlyTheirRecipient) {
  ASSERT_TRUE(verify(hex(PROOF3_0)));
  EXPECT_TRUE(matches("eip155:1", kAlice));
  EXPECT_STREQ("Alice", contact_book_label());
  EXPECT_FALSE(matches("eip155:8453", kAlice)) << "wrong chain";
  EXPECT_FALSE(matches("eip155:1", kBob)) << "wrong address";
  EXPECT_FALSE(contact_book_match("eip155:1", CONTACT_BOOK_DEST_UTXO_SCRIPT,
                                  kAlice.data(), kAlice.size()));

  ASSERT_TRUE(verify(hex(PROOF3_1)));
  EXPECT_TRUE(matches("eip155:8453", kBob));
  EXPECT_STREQ("Bob Base", contact_book_label());
  EXPECT_FALSE(matches("eip155:1", kAlice)) << "a proof replaces the last";

  for (const char* proof : {PROOF3_2, PROOF16_0, PROOF16_15, PROOF5_4,
                            PROOF1_0}) {
    EXPECT_TRUE(verify(hex(proof))) << proof;
  }
  EXPECT_TRUE(matches("eip155:1", kAlice));  // PROOF1_0: depth 0
  contact_book_clear();
  EXPECT_EQ(nullptr, contact_book_label());
  EXPECT_FALSE(matches("eip155:1", kAlice));
}

// Synthetic test signer (secp256k1 generator), v0 witness programs.
TEST(ContactBook, SignedWitnessProofMatchesOnlyItsNetworkAndAddress) {
  const char* proofs[] = {
      "4b4b4142505246310100000001015265238a7033f7d4e6e512781bb2ebc02780"
      "3145fd47a38e7454ab0a252eb7ed0279be667ef9dcbbac55a06295ce870b0702"
      "9bfcdb2dce28d959f2815b16f817983ab6b071c79f473e5a21c1bc25347f05e1"
      "7e740166d0cc98b5ac5616c34dad735b7293db2df3151637a553632045b82ea1"
      "9f7612a5c933dbdce680bda2854d1c276269703132323a303030303030303030"
      "3031396436363839633038356165313635383331653933042a62633171717171"
      "7171717171717171717171717171717171717171717171717171717171396537"
      "35727301410000",
      "4b4b41425052463101000000010152f8e8138c2c2ef8d1f1a63f3954d67b3317"
      "50e3924ba14a65b1ab154004eb0f0279be667ef9dcbbac55a06295ce870b0702"
      "9bfcdb2dce28d959f2815b16f81798276bb8764b0ca7d98534c53ef8d9681eea"
      "b458ef38b131d52262ea897fd4c2bb0c504a64ad11b213963ee0cf950bf6c91f"
      "60ffe2d34e2a34842023dce832d900276269703132323a303030303030303030"
      "3933336561303161643065653938343230393737396261042a74623171717171"
      "7171717171717171717171717171717171717171717171717171717171306c39"
      "38637201410000"};
  for (unsigned i = 0; i < 2; ++i) {
    ASSERT_TRUE(verify(
        hex(proofs[i]),
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    std::string addr = kWitness[i];
    auto match = [&](unsigned n) {
      return contact_book_match(kNetworks[n], CONTACT_BOOK_DEST_ADDRESS_TEXT,
                                reinterpret_cast<const uint8_t*>(addr.data()),
                                addr.size());
    };
    EXPECT_TRUE(match(i));
    for (auto& c : addr)
      if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    EXPECT_TRUE(match(i));
    EXPECT_FALSE(match(1 - i));
    addr[5] = 'P';
    EXPECT_FALSE(match(i));
    contact_book_clear();
  }
}

TEST(ContactBook, RejectsEveryAlteredProof) {
  const auto good = hex(PROOF3_0);
  ASSERT_TRUE(verify(good));
  auto refused = [&](std::vector<uint8_t> proof, const char* why) {
    EXPECT_FALSE(verify(proof)) << why;
    EXPECT_EQ(nullptr, contact_book_label()) << why;
    ASSERT_TRUE(verify(good));
  };
  auto bad = good;
  bad[kSigOffset + 5] ^= 1;
  refused(bad, "root signature");
  bad = good;
  bad[kRootOffset] ^= 1;
  refused(bad, "root");
  bad = good;
  /* entry: len, "eip155:1", type, len, address, len, "Alice" */
  bad[kEntryOffset + 1 + 8 + 2 + 20 + 1] = 'a';
  refused(bad, "label");
  bad = good;
  bad[kEntryOffset + 1 + 8 + 2] ^= 1;
  refused(bad, "address");
  bad = good;
  bad[kEntryOffset + 8] = '5';
  refused(bad, "network");
  bad = good;
  bad[kCountOffset] = 17;
  refused(bad, "more than 16 contacts");
  bad = good;
  bad.push_back(0);
  refused(bad, "trailing data");
  bad = good;
  bad.pop_back();
  refused(bad, "truncated sibling");
  bad = good;
  bad[kEntryOffset + 1 + 8 + 2 + 20 + 1 + 5] = 3;
  refused(bad, "index out of range");
  bad = good;
  bad[0] = 'X';
  refused(bad, "magic");

  /* A certification made by another wallet's attestor key (a passphrase
   * session derives a different one) never labels this wallet's sends. */
  EXPECT_TRUE(verify(hex(PROOF3_0_OTHER_KEY), OTHER_PUBKEY)) << "control";
  EXPECT_FALSE(verify(hex(PROOF3_0_OTHER_KEY)));
  EXPECT_FALSE(verify(good, OTHER_PUBKEY));
  EXPECT_EQ(nullptr, contact_book_label());
}

}  // namespace
