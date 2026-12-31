extern "C" {
#include "keepkey/firmware/clearsign_root.h"
#include "keepkey/firmware/erc7730_capabilities.h"
#include "keepkey/firmware/erc7730_catalog.h"
#include "keepkey/firmware/erc7730_program.h"
#include "keepkey/board/memory.h"
#include "keepkey/board/messages.h"
#include "keepkey/firmware/eip712_stream.h"
void keepkey_after_message_dispatch(void);
#include "keepkey/firmware/erc7730_workflow.h"
#include "keepkey/firmware/fsm.h"
#include "keepkey/firmware/storage.h"
#include "messages-ethereum.pb.h"
#include "trezor/crypto/ecdsa.h"
#include "trezor/crypto/secp256k1.h"
#include "trezor/crypto/sha2.h"
#include "trezor/crypto/sha3.h"
void setup(void);
}

#include "clearsign_test_cert.h"
#include "gtest/gtest.h"
#include "gtest/gtest-spi.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

bool kkconfirm_preload(int, int);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_captured_titles(void);
std::vector<std::string> kkconfirm_capture_finish(void);
bool kkconfirm_readResponse(uint16_t, const pb_field_t*, void*);

namespace {

void append32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back((uint8_t)(value >> 24));
  out.push_back((uint8_t)(value >> 16));
  out.push_back((uint8_t)(value >> 8));
  out.push_back((uint8_t)value);
}

void append16(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back((uint8_t)(value >> 8));
  out.push_back((uint8_t)value);
}

void section(std::vector<uint8_t>& out, uint8_t type,
             const std::vector<uint8_t>& payload = {}) {
  out.push_back(type);
  append32(out, (uint32_t)payload.size());
  out.insert(out.end(), payload.begin(), payload.end());
}

std::vector<uint8_t> emptyTable() { return {0, 0}; }

std::vector<uint8_t> resources() {
  std::vector<uint8_t> r;
  const uint16_t counts[8] = {1, 2, 0, 0, 0, 0, 2, 1};
  for (uint16_t count : counts) append16(r, count);
  r.insert(r.end(), {2, 0, 0, 0});  // ABI depth and runtime maxima
  append16(r, 4);                   // maximum string length
  return r;
}

std::vector<uint8_t> minimalProgram() {
  std::vector<uint8_t> p(ERC7730_PROGRAM_HEADER_SIZE, 0);
  memcpy(p.data(), "C773", 4);
  p[4] = 1;
  p[5] = 2;
  p[6] = 0;
  p[7] = ERC7730_DEFINITION_CALLDATA;
  p[17] = 1;  // chain id 1
  p[18] = 0x11;
  p[38] = 0xaa;
  p[39] = 0xbb;
  p[40] = 0xcc;
  p[41] = 0xdd;
  p[70] = 1;   // source JSON hash
  p[102] = 2;  // compiler identity hash
  p[134] = 3;  // token/network set hash
  p[169] = 7;  // provider id
  p[173] = 8;  // issuance epoch
  p[177] = 3;  // revocation epoch
  p[178] = 7;
  section(p, 1, {0, 1, 0, 4, 'T', 'e', 's', 't'});  // string table
  std::vector<uint8_t> abi;
  append16(abi, 2);
  abi.insert(abi.end(), {8, 0, 0, 0, 1, 0, 1, 0, 0});  // tuple -> node 1
  abi.insert(abi.end(), {1, 1, 0, 0, 0, 0, 0, 0, 0});  // uint256
  section(p, 2, abi);
  section(p, 3, emptyTable());  // paths
  section(p, 6, emptyTable());  // formatters
  section(p, 7,
          {0, 2, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 10, 0, 0xff, 0xff, 0xff,
           0xff, 0xff, 0xff});  // intent, end
  std::vector<uint8_t> binding = {0, 1, 1, 0, 28};
  binding.insert(binding.end(), {0, 0, 0, 0, 0, 0, 0, 1});
  binding.push_back(0x11);
  binding.resize(binding.size() + 19, 0);
  section(p, 8, binding);      // exact chain/address deployment
  section(p, 9, resources());  // resource declaration
  return p;
}

std::vector<uint8_t> programWithStrings(
    const std::vector<std::vector<uint8_t>>& strings) {
  auto p = minimalProgram();
  std::vector<uint8_t> payload;
  append16(payload, (uint16_t)strings.size());
  size_t longest = 0;
  for (const auto& value : strings) {
    append16(payload, (uint16_t)value.size());
    payload.insert(payload.end(), value.begin(), value.end());
    longest = std::max(longest, value.size());
  }
  std::vector<uint8_t> replacement;
  section(replacement, 1, payload);
  const size_t old_length =
      5u + (((uint32_t)p[ERC7730_PROGRAM_HEADER_SIZE + 1] << 24) |
            ((uint32_t)p[ERC7730_PROGRAM_HEADER_SIZE + 2] << 16) |
            ((uint32_t)p[ERC7730_PROGRAM_HEADER_SIZE + 3] << 8) |
            p[ERC7730_PROGRAM_HEADER_SIZE + 4]);
  p.erase(p.begin() + ERC7730_PROGRAM_HEADER_SIZE,
          p.begin() + ERC7730_PROGRAM_HEADER_SIZE + old_length);
  p.insert(p.begin() + ERC7730_PROGRAM_HEADER_SIZE, replacement.begin(),
           replacement.end());
  const size_t resource = p.size() - 22;
  p[resource] = (uint8_t)(strings.size() >> 8);
  p[resource + 1] = (uint8_t)strings.size();
  p[p.size() - 2] = (uint8_t)(longest >> 8);
  p[p.size() - 1] = (uint8_t)longest;
  return p;
}

size_t sectionOffset(const std::vector<uint8_t>& p, uint8_t wanted) {
  size_t offset = ERC7730_PROGRAM_HEADER_SIZE;
  while (offset + 5 <= p.size()) {
    if (p[offset] == wanted) return offset;
    const uint32_t length = ((uint32_t)p[offset + 1] << 24) |
                            ((uint32_t)p[offset + 2] << 16) |
                            ((uint32_t)p[offset + 3] << 8) | p[offset + 4];
    offset += 5 + length;
  }
  return p.size();
}

std::vector<uint8_t> programWithTableFrom(std::vector<uint8_t> p, uint8_t type,
                                          const std::vector<uint8_t>& entries,
                                          uint16_t count) {
  std::vector<uint8_t> payload;
  append16(payload, count);
  payload.insert(payload.end(), entries.begin(), entries.end());
  std::vector<uint8_t> encoded;
  section(encoded, type, payload);
  size_t insert_at = ERC7730_PROGRAM_HEADER_SIZE;
  while (insert_at < p.size() && p[insert_at] < type) {
    const uint32_t length = ((uint32_t)p[insert_at + 1] << 24) |
                            ((uint32_t)p[insert_at + 2] << 16) |
                            ((uint32_t)p[insert_at + 3] << 8) |
                            p[insert_at + 4];
    insert_at += 5 + length;
  }
  p.insert(p.begin() + insert_at, encoded.begin(), encoded.end());
  p[178]++;
  const size_t resource = sectionOffset(p, 9) + 5;
  p[resource + (type - 1) * 2] = (uint8_t)(count >> 8);
  p[resource + (type - 1) * 2 + 1] = (uint8_t)count;
  return p;
}

std::vector<uint8_t> programWithTable(uint8_t type,
                                      const std::vector<uint8_t>& entries,
                                      uint16_t count) {
  return programWithTableFrom(minimalProgram(), type, entries, count);
}

std::vector<uint8_t> replaceTable(std::vector<uint8_t> p, uint8_t type,
                                  const std::vector<uint8_t>& entries,
                                  uint16_t count) {
  std::vector<uint8_t> payload;
  append16(payload, count);
  payload.insert(payload.end(), entries.begin(), entries.end());
  std::vector<uint8_t> encoded;
  section(encoded, type, payload);
  const size_t old = sectionOffset(p, type);
  const uint32_t old_payload = ((uint32_t)p[old + 1] << 24) |
                               ((uint32_t)p[old + 2] << 16) |
                               ((uint32_t)p[old + 3] << 8) | p[old + 4];
  p.erase(p.begin() + old, p.begin() + old + 5 + old_payload);
  p.insert(p.begin() + old, encoded.begin(), encoded.end());
  const size_t resource = sectionOffset(p, 9) + 5;
  p[resource + (type - 1) * 2] = (uint8_t)(count >> 8);
  p[resource + (type - 1) * 2 + 1] = (uint8_t)count;
  return p;
}

std::vector<uint8_t> programWithPaths(const std::vector<uint8_t>& entries,
                                      uint16_t count) {
  auto p = minimalProgram();
  std::vector<uint8_t> payload;
  append16(payload, count);
  payload.insert(payload.end(), entries.begin(), entries.end());
  std::vector<uint8_t> replacement;
  section(replacement, 3, payload);
  const size_t old = sectionOffset(p, 3);
  p.erase(p.begin() + old, p.begin() + old + 7);
  p.insert(p.begin() + old, replacement.begin(), replacement.end());
  const size_t resource = sectionOffset(p, 9) + 5;
  p[resource + 4] = (uint8_t)(count >> 8);
  p[resource + 5] = (uint8_t)count;
  return p;
}

// Replace the ABI with `nodes` (9 bytes each) and declare its depth.
std::vector<uint8_t> withAbi(std::vector<uint8_t> p,
                             const std::vector<uint8_t>& nodes, uint8_t depth) {
  std::vector<uint8_t> payload;
  append16(payload, (uint16_t)(nodes.size() / 9));
  payload.insert(payload.end(), nodes.begin(), nodes.end());
  std::vector<uint8_t> encoded;
  section(encoded, 2, payload);
  const size_t old = sectionOffset(p, 2);
  const uint32_t old_payload = ((uint32_t)p[old + 1] << 24) |
                               ((uint32_t)p[old + 2] << 16) |
                               ((uint32_t)p[old + 3] << 8) | p[old + 4];
  p.erase(p.begin() + old, p.begin() + old + 5 + old_payload);
  p.insert(p.begin() + old, encoded.begin(), encoded.end());
  const size_t resource = sectionOffset(p, 9) + 5;
  p[resource + 2] = (uint8_t)((nodes.size() / 9) >> 8);
  p[resource + 3] = (uint8_t)(nodes.size() / 9);
  p[resource + 16] = depth;
  return p;
}

// One raw field reading path 0: the executable shape of this firmware.
std::vector<uint8_t> rawFieldProgram(const std::vector<uint8_t>& path) {
  auto p = programWithPaths(path, 1);
  p = replaceTable(p, 6, {1, 0, 1, 1, 1, 0, 0}, 1);
  return replaceTable(p, 7,
                      {
                          1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // intent
                          4,  0, 0,    0,    0,    0,    0xff, 0xff,  // field
                          10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // end
                      },
                      3);
}

std::vector<uint8_t> envelope(const std::vector<uint8_t>& program) {
  std::vector<uint8_t> e = {'K', '7', '7', '3', 1, 1};
  append32(e, (uint32_t)program.size());
  e.insert(e.end(), program.begin(), program.end());
  e.push_back(0);  // empty proof: leaf is the catalog root
  e.push_back(0);
  e.push_back(ERC7730_DELEGATE_RECORD_LEN);
  e.resize(e.size() + ERC7730_DELEGATE_RECORD_LEN + 64, 0);
  e.push_back(0);
  return e;
}

std::vector<uint8_t> digest(const std::vector<uint8_t>& data) {
  std::vector<uint8_t> out(32);
  sha256_Raw(data.data(), data.size(), out.data());
  return out;
}

Erc7730CatalogResult feedAll(const std::vector<uint8_t>& e, size_t chunk_size) {
  auto id = digest(e);
  Erc7730CatalogVerifier verifier;
  Erc7730CatalogIdentity identity = {};
  erc7730_catalog_begin(&verifier, id.data(), (uint32_t)e.size());
  Erc7730CatalogResult result = ERC7730_CATALOG_MORE;
  for (size_t offset = 0; offset < e.size(); offset += chunk_size) {
    const size_t length = std::min(chunk_size, e.size() - offset);
    result = erc7730_catalog_feed(&verifier, (uint32_t)offset,
                                  e.data() + offset, length, &identity);
    if (result != ERC7730_CATALOG_MORE && offset + length != e.size()) break;
  }
  erc7730_catalog_abort(&verifier);
  return result;
}

}  // namespace

TEST(Erc7730Catalog, VerifierStateIsSmallerThanOneTransportChunk) {
  EXPECT_LE(sizeof(Erc7730CatalogVerifier),
            (size_t)ERC7730_TRANSPORT_CHUNK_MAX);
}

TEST(Erc7730Catalog, CanonicalEnvelopeReachesAuthenticationInAnyChunking) {
  auto e = envelope(minimalProgram());
  EXPECT_EQ(feedAll(e, e.size()), ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(feedAll(e, 1), ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(feedAll(e, 37), ERC7730_CATALOG_UNTRUSTED);
}

TEST(Erc7730Catalog, EmptyRootTupleReachesAuthentication) {
  auto p = replaceTable(minimalProgram(), 2, {8, 0, 0, 0, 0, 0, 0, 0, 0}, 1);
  p[sectionOffset(p, 9) + 5 + 16] = 1;
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);
  p[sectionOffset(p, 2) + 5 + 2 + 4] = 1;
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, LoaderRetainsEveryDomainConstraintAcrossChunkBoundaries) {
  auto p = replaceTable(minimalProgram(), 8,
                        {2, 0, 4, 1, 1, 0, 7, 2, 0, 4, 2, 2, 0xff, 0xff}, 2);
  for (size_t chunk : {1u, 7u, 1024u}) {
    Erc7730ProgramLoader loader{};
    erc7730_program_loader_begin(&loader, p.size());
    for (size_t offset = 0; offset < p.size(); offset += chunk) {
      ASSERT_TRUE(
          erc7730_program_loader_feed(&loader, offset, p.data() + offset,
                                      std::min(chunk, p.size() - offset)));
    }
    Erc7730AbiProgram abi{};
    ASSERT_TRUE(erc7730_program_loader_complete(&loader, &abi));
    EXPECT_EQ(loader.domain.operations[0], 1);
    EXPECT_EQ(loader.domain.literals[0], 7);
    EXPECT_EQ(loader.domain.operations[1], 2);
    EXPECT_EQ(loader.domain.literals[1], UINT16_MAX);
  }
}

namespace {

const uint8_t kPurpose[] = "KEEPKEY:ERC7730:CATALOG\0";

struct SignedFixture {
  uint8_t key[32];
  uint8_t pubkey[33];
};

void loadRuntimeSigner(SignedFixture* fixture, const char* alias) {
  if (storage_getLocation() == FLASH_INVALID) {
    setup();
    storage_init();
  }
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  signed_metadata_clear_signers();
  memset(fixture->key, 0, sizeof(fixture->key));
  fixture->key[31] = 1;
  ecdsa_get_public_key33(&secp256k1, fixture->key, fixture->pubkey);
  ASSERT_TRUE(signed_metadata_store_signer(3, fixture->pubkey, alias, nullptr,
                                           0, 0, 0, false));
}

// Sorted-pair node per erc7730-compiled-format.md, computed independently of
// the verifier: SHA256(0x01 || min(a, b) || max(a, b)).
std::vector<uint8_t> merkleParent(const std::vector<uint8_t>& a,
                                  const std::vector<uint8_t>& b) {
  std::vector<uint8_t> input{1};
  const bool a_first =
      std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
  const auto& first = a_first ? a : b;
  const auto& second = a_first ? b : a;
  input.insert(input.end(), first.begin(), first.end());
  input.insert(input.end(), second.begin(), second.end());
  return digest(input);
}

// Builds K773 || program || proof || certificate || signature || recovery,
// signing SHA256(purpose || root) with the fixture key.
std::vector<uint8_t> signedEnvelope(
    const SignedFixture& fixture, const std::vector<uint8_t>& program,
    const std::vector<std::vector<uint8_t>>& proof = {},
    const std::vector<uint8_t>& purpose =
        std::vector<uint8_t>(kPurpose, kPurpose + sizeof(kPurpose) - 1)) {
  std::vector<uint8_t> e = {'K', '7', '7', '3', 1, 1};
  append32(e, (uint32_t)program.size());
  e.insert(e.end(), program.begin(), program.end());
  e.push_back((uint8_t)proof.size());
  std::vector<uint8_t> leaf{0};
  leaf.insert(leaf.end(), program.begin(), program.end());
  auto root = digest(leaf);
  for (const auto& sibling : proof) {
    e.insert(e.end(), sibling.begin(), sibling.end());
    root = merkleParent(root, sibling);
  }
  append16(e, ERC7730_DELEGATE_RECORD_LEN);
  const size_t cert = e.size();
  e.resize(e.size() + ERC7730_DELEGATE_RECORD_LEN + 64 + 1, 0);
  e[cert] = 1;
  e[cert + ERC7730_DELEGATE_OFF_SCOPE + 3] = 1;  // chain id 1
  memcpy(e.data() + cert + ERC7730_DELEGATE_OFF_ALIAS, "Host alias", 10);
  memcpy(e.data() + cert + ERC7730_DELEGATE_OFF_PUBKEY, fixture.pubkey, 33);
  std::vector<uint8_t> attestation(purpose);
  attestation.insert(attestation.end(), root.begin(), root.end());
  auto hash = digest(attestation);
  uint8_t recovery = 0;
  EXPECT_EQ(ecdsa_sign_digest(&secp256k1, fixture.key, hash.data(),
                              e.data() + cert + ERC7730_DELEGATE_RECORD_LEN,
                              &recovery, nullptr),
            0);
  e.back() = recovery;
  return e;
}

size_t certOffset(const std::vector<uint8_t>& program, size_t proof_count) {
  return 10 + program.size() + 1 + 32 * proof_count + 2;
}

Erc7730CatalogResult feedIdentity(const std::vector<uint8_t>& e,
                                  Erc7730CatalogIdentity* identity) {
  auto id = digest(e);
  Erc7730CatalogVerifier verifier;
  erc7730_catalog_begin(&verifier, id.data(), (uint32_t)e.size());
  Erc7730CatalogResult result = ERC7730_CATALOG_MORE;
  for (size_t offset = 0; offset < e.size() && result == ERC7730_CATALOG_MORE;
       offset += 29) {
    result =
        erc7730_catalog_feed(&verifier, (uint32_t)offset, e.data() + offset,
                             std::min<size_t>(29, e.size() - offset), identity);
  }
  erc7730_catalog_abort(&verifier);
  return result;
}

}  // namespace

// The envelope signature covers the purpose tag and the Merkle root, which
// commits to the whole program (header included). The certificate record is
// NOT signed: its pubkey must name a user-loaded runtime signer and verify the
// signature, and its scope must equal the signed header's chain id, but its
// other bytes carry no authority (see erc7730_catalog.h).
class Erc7730SigningHandlers : public ::testing::Test {
 protected:
  std::vector<uint8_t> flash = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous;
  void SetUp() override {
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
    previous = emulator_flash_base;
    emulator_flash_base = flash.data();
    storage_init();
    LoadDevice load = {};
    load.has_mnemonic = true;
    strcpy(load.mnemonic, "all all all all all all all all all all all all");
    storage_loadDevice(&load);
    ASSERT_TRUE(storage_isInitialized());
    fsm_test_clearLastFailure();
  }
  void TearDown() override {
    fsm_abort_workflows();
    erc7730_catalog_clear_preload();
    signed_metadata_clear_signers();
    kkconfirm_drain();
    storage_wipe();
    storage_reset();
    emulator_flash_base = previous;
  }
  void prepare(const uint8_t selector[4], EthereumSignTx* tx) {
    SignedFixture signer;
    loadRuntimeSigner(&signer, "Allowance regression signer");
    auto program = minimalProgram();
    memcpy(program.data() + 38, selector, 4);
    const auto envelope = signedEnvelope(signer, program);
    const auto id = digest(envelope);
    uint32_t next = 0;
    bool complete = false;
    ASSERT_EQ(ERC7730_CATALOG_COMPLETE,
              erc7730_catalog_preload_chunk(id.data(), 0, envelope.size(),
                                            envelope.data(), envelope.size(),
                                            &next, &complete));
    ASSERT_TRUE(complete);
    Erc7730CatalogIdentity identity = {};
    ASSERT_TRUE(erc7730_catalog_preloaded(&identity));
    *tx = {};
    tx->has_chain_id = tx->has_to = tx->has_data_length =
        tx->has_data_initial_chunk = true;
    tx->chain_id = 1;
    tx->to.size = 20;
    tx->to.bytes[0] = 0x11;
    tx->data_length = 68;
    tx->data_initial_chunk.size = 4;
    memcpy(tx->data_initial_chunk.bytes, selector, 4);
    ASSERT_TRUE(erc7730_catalog_matches_calldata(&identity, tx->chain_id,
                                                 tx->to.bytes, selector));
  }
};

TEST_F(Erc7730SigningHandlers, LegacyJsonIsDisabled) {
  Ethereum712TypesValues request{};
  fsm_msgEthereum712TypesValues(&request);
  Failure response{};
  ASSERT_TRUE(kkconfirm_readResponse(MessageType_MessageType_Failure,
                                     Failure_fields, &response));
  EXPECT_EQ(FailureType_Failure_Other, response.code);
  EXPECT_STREQ(
      "Structured EIP-712 disabled pending canonical display hardening",
      response.message);
}

// Resuming a typed-data root after an inner call needs its domain's
// verifyingContract (@.to). Without one the review ends there: the workflow
// fails, and the preload and identity go with it.
TEST_F(Erc7730SigningHandlers, TypedResumeWithoutDomainFactsFails) {
  const uint8_t selector[4] = {0x12, 0x34, 0x56, 0x78};
  EthereumSignTx tx;
  prepare(selector, &tx);
  Erc7730CatalogIdentity identity{};
  ASSERT_TRUE(erc7730_catalog_preloaded(&identity));
  eip712_stream_abort();  // no typed data: no domain facts
  static Erc7730Workflow workflow;
  workflow = Erc7730Workflow{};
  workflow.phase = ERC7730_WORKFLOW_FETCH;
  workflow.typed_root = true;
  workflow.depth = 1;
  workflow.fetch_depth = 0;
  memcpy(workflow.frames[0].definition_id, identity.definition_id, 32);
  memcpy(&workflow.identity, &identity, sizeof(identity));
  EXPECT_FALSE(erc7730_workflow_fetch_complete(&workflow));
  EXPECT_EQ(workflow.phase, ERC7730_WORKFLOW_FAILED);
  EXPECT_FALSE(erc7730_catalog_preloaded(&identity));
  const Erc7730CatalogIdentity none{};
  EXPECT_EQ(0, memcmp(&workflow.identity, &none, sizeof(none)));
}

// 7.17: an approve() or increaseAllowance() definition starts its replay like
// any other, with the allowance policy armed for the first calldata pass; a
// short recognized allowance is refused before review begins.
TEST_F(Erc7730SigningHandlers, CertifiedAllowancesStartDefinitionReplay) {
  const uint8_t selectors[][4] = {
      {0x09, 0x5e, 0xa7, 0xb3},   // approve
      {0x39, 0x50, 0x93, 0x51}};  // increaseAllowance
  for (const auto& selector : selectors) {
    for (uint32_t length : {68u, 67u}) {
      EthereumSignTx tx;
      prepare(selector, &tx);
      ASSERT_FALSE(HasFatalFailure());
      tx.data_length = length;
      ASSERT_TRUE(kkconfirm_preload(0, 0));
      fsm_test_clearLastFailure();
      kkconfirm_capture_start();
      fsm_msgEthereumSignTx(&tx);
      EXPECT_TRUE(kkconfirm_capture_finish().empty());
      const Erc7730Workflow* workflow = erc7730_workflow_state();
      if (length < 68) {
        EXPECT_EQ(FailureType_Failure_SyntaxError, fsm_test_lastFailureCode());
        EXPECT_STREQ("Unable to start ERC-7730 verification",
                     fsm_test_lastFailureMessage());
        EXPECT_EQ(ERC7730_WORKFLOW_FAILED, workflow->phase);
        Failure response = {};
        EXPECT_TRUE(kkconfirm_readResponse(MessageType_MessageType_Failure,
                                           Failure_fields, &response));
        EXPECT_EQ(0, kkconfirm_drain());
        fsm_abort_workflows();
        continue;
      }
      EXPECT_EQ(0, fsm_test_lastFailureCode());
      EXPECT_EQ(ERC7730_WORKFLOW_REPLAY, workflow->phase);
      EXPECT_EQ(ERC7730_ALLOWANCE_CALL, (unsigned)workflow->allowance);
      EXPECT_FALSE(erc7730_workflow_allowance_checked(workflow));
      EthereumClearSignDefinitionRequest request = {};
      EXPECT_TRUE(kkconfirm_readResponse(
          MessageType_MessageType_EthereumClearSignDefinitionRequest,
          EthereumClearSignDefinitionRequest_fields, &request));
      EXPECT_EQ(0, kkconfirm_drain());
      fsm_abort_workflows();
    }
  }
}

TEST_F(Erc7730SigningHandlers,
       CertifiedNonAllowanceControlStartsDefinitionReplay) {
  const uint8_t selector[4] = {0xaa, 0xbb, 0xcc, 0xdd};
  EthereumSignTx tx;
  prepare(selector, &tx);
  ASSERT_FALSE(HasFatalFailure());
  ASSERT_TRUE(kkconfirm_preload(0, 0));
  kkconfirm_capture_start();
  fsm_msgEthereumSignTx(&tx);
  EXPECT_TRUE(kkconfirm_capture_finish().empty());
  EXPECT_EQ(0, fsm_test_lastFailureCode());
  EXPECT_EQ(ERC7730_WORKFLOW_REPLAY, erc7730_workflow_state()->phase);
  EthereumClearSignDefinitionRequest request = {};
  EXPECT_TRUE(kkconfirm_readResponse(
      MessageType_MessageType_EthereumClearSignDefinitionRequest,
      EthereumClearSignDefinitionRequest_fields, &request));
  EXPECT_EQ(0, kkconfirm_drain());
}

// Header byte 6 holds flags: TRAILING_DATA (bit 0), for calldata definitions
// only, which the identity carries to the runtime; and SETTLEMENT (bit 1),
// for typed data only.
TEST(Erc7730Catalog, TrailingDataFlagIsCalldataOnly) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Flag signer");
  for (uint8_t flags : {0, 1, 2, 3, 0x80}) {
    auto program = minimalProgram();
    program[6] = flags;
    Erc7730CatalogIdentity identity{};
    const Erc7730CatalogResult result =
        feedIdentity(signedEnvelope(fixture, program), &identity);
    EXPECT_EQ(result, flags <= ERC7730_PROGRAM_FLAG_TRAILING_DATA
                          ? ERC7730_CATALOG_COMPLETE
                          : ERC7730_CATALOG_BAD_PROGRAM)
        << (int)flags;
    if (result == ERC7730_CATALOG_COMPLETE)
      EXPECT_EQ(identity.trailing_data, flags != 0);
  }
  auto typed = minimalProgram();
  typed[6] = ERC7730_PROGRAM_FLAG_TRAILING_DATA;
  typed[7] = ERC7730_DEFINITION_EIP712;
  for (size_t i = 42; i < 70; i++) typed[i] = 0x5a;  // a type hash
  EXPECT_EQ(feedAll(envelope(typed), 9), ERC7730_CATALOG_BAD_PROGRAM);
  typed[6] = 0;
  EXPECT_EQ(feedAll(envelope(typed), 9), ERC7730_CATALOG_UNTRUSTED);
  // 7.17: SETTLEMENT (bit 1) is typed data's only flag.
  typed[6] = ERC7730_PROGRAM_FLAG_SETTLEMENT;
  EXPECT_EQ(feedAll(envelope(typed), 9), ERC7730_CATALOG_UNTRUSTED);
  typed[6] |= ERC7730_PROGRAM_FLAG_TRAILING_DATA;
  EXPECT_EQ(feedAll(envelope(typed), 9), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, SignatureAuthenticatesProgramUnderLoadedDelegateKey) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Approved signer");
  auto program = minimalProgram();
  auto e = signedEnvelope(fixture, program);
  const size_t cert = certOffset(program, 0);
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(e, &identity), ERC7730_CATALOG_COMPLETE);
  // The alias shown is the one the user approved, never the record's.
  EXPECT_STREQ(identity.delegate_alias, "Approved signer");

  auto changed = e;
  changed[10 + 173]++;  // Signed issuance epoch, still structurally valid.
  EXPECT_EQ(feedAll(changed, 31), ERC7730_CATALOG_UNTRUSTED);
  changed = e;
  changed[cert + ERC7730_DELEGATE_OFF_PUBKEY] ^= 1;
  EXPECT_EQ(feedAll(changed, 31), ERC7730_CATALOG_UNTRUSTED);
  // Scope is a consistency check against the signed header, not a signed
  // field: any value other than the header chain id is refused.
  changed = e;
  changed[cert + ERC7730_DELEGATE_OFF_SCOPE + 3] = 2;
  EXPECT_EQ(feedAll(changed, 31), ERC7730_CATALOG_UNTRUSTED);
  changed = e;
  changed[cert + ERC7730_DELEGATE_OFF_VERSION] = 2;
  EXPECT_EQ(feedAll(changed, 31), ERC7730_CATALOG_UNTRUSTED);

  // Unsigned record bytes are ignored: changing them changes nothing the
  // device shows or relies on.
  for (size_t offset : {size_t{1}, size_t{6}, size_t{9}, size_t{75},
                        size_t{ERC7730_DELEGATE_RECORD_LEN - 1}}) {
    changed = e;
    changed[cert + offset] ^= 0x5a;
    Erc7730CatalogIdentity other{};
    ASSERT_EQ(feedIdentity(changed, &other), ERC7730_CATALOG_COMPLETE)
        << offset;
    EXPECT_STREQ(other.delegate_alias, "Approved signer");
    EXPECT_STREQ(other.delegate_fingerprint, identity.delegate_fingerprint);
  }
  changed = e;
  memcpy(changed.data() + cert + ERC7730_DELEGATE_OFF_ALIAS, "Other name", 10);
  Erc7730CatalogIdentity other{};
  ASSERT_EQ(feedIdentity(changed, &other), ERC7730_CATALOG_COMPLETE);
  EXPECT_STREQ(other.delegate_alias, "Approved signer");

  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  EXPECT_EQ(feedAll(e, 31), ERC7730_CATALOG_UNTRUSTED);
  signed_metadata_clear_signers();
}

TEST(Erc7730Catalog, RejectsWrongPurposeRecoveryCertLengthAndClearedSigner) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Approved signer");
  auto program = minimalProgram();
  auto e = signedEnvelope(fixture, program);
  ASSERT_EQ(feedAll(e, 64), ERC7730_CATALOG_COMPLETE);

  const char legacy[] = "KEEPKEY:ERC7730:CATALOG";  // missing the NUL byte
  EXPECT_EQ(feedAll(signedEnvelope(fixture, program, {},
                                   std::vector<uint8_t>(
                                       legacy, legacy + sizeof(legacy) - 1)),
                    64),
            ERC7730_CATALOG_UNTRUSTED);
  const char other[] = "KEEPKEY:ERC7730:CATALOH\0";
  EXPECT_EQ(feedAll(signedEnvelope(
                        fixture, program, {},
                        std::vector<uint8_t>(other, other + sizeof(other) - 1)),
                    64),
            ERC7730_CATALOG_UNTRUSTED);

  auto changed = e;
  changed.back() = 2;
  EXPECT_EQ(feedAll(changed, 64), ERC7730_CATALOG_UNTRUSTED);
  changed.back() = 0xff;
  EXPECT_EQ(feedAll(changed, 64), ERC7730_CATALOG_UNTRUSTED);

  const size_t cert_length = certOffset(program, 0) - 2;
  changed = e;
  changed[cert_length + 1] = ERC7730_DELEGATE_RECORD_LEN - 1;
  EXPECT_EQ(feedAll(changed, 64), ERC7730_CATALOG_BAD_ENVELOPE);
  changed = e;
  changed[cert_length + 1] = ERC7730_DELEGATE_RECORD_LEN + 1;
  EXPECT_EQ(feedAll(changed, 64), ERC7730_CATALOG_BAD_ENVELOPE);

  // A different key loaded under the same alias does not verify.
  uint8_t other_key[32] = {0};
  other_key[31] = 2;
  uint8_t other_pubkey[33];
  ecdsa_get_public_key33(&secp256k1, other_key, other_pubkey);
  signed_metadata_clear_signers();
  ASSERT_TRUE(signed_metadata_store_signer(3, other_pubkey, "Approved signer",
                                           nullptr, 0, 0, 0, false));
  EXPECT_EQ(feedAll(e, 64), ERC7730_CATALOG_UNTRUSTED);

  // The same key reloaded under another alias verifies and shows the new one.
  signed_metadata_clear_signers();
  ASSERT_TRUE(signed_metadata_store_signer(1, fixture.pubkey, "Renamed signer",
                                           nullptr, 0, 0, 0, false));
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(e, &identity), ERC7730_CATALOG_COMPLETE);
  EXPECT_STREQ(identity.delegate_alias, "Renamed signer");

  // Replaying an accepted envelope after the signers are cleared fails.
  signed_metadata_clear_signers();
  EXPECT_EQ(feedAll(e, 64), ERC7730_CATALOG_UNTRUSTED);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Catalog, RuntimeSignedDefinitionIsRuntimeTier) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Approved signer");
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(signedEnvelope(fixture, minimalProgram()), &identity),
            ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
  signed_metadata_clear_signers();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

namespace {

// The compiled-in root's private key exists only on the root KeepKey, so the
// certified fixtures are signed here under a test root that the emulator-only
// hook substitutes for it (clearsign_root_set_test_root).
struct CertifiedFixture {
  uint8_t root_key[32];
  uint8_t root_pubkey[33];
  SignedFixture delegate;
};

// Restores the compiled-in root however the test ends.
struct TestRoot {
  explicit TestRoot(const uint8_t* pubkey) {
    clearsign_root_set_test_root(pubkey);
  }
  ~TestRoot() { clearsign_root_set_test_root(nullptr); }
};

void makeCertifiedFixture(CertifiedFixture* fixture) {
  if (storage_getLocation() == FLASH_INVALID) {
    setup();
    storage_init();
  }
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  signed_metadata_clear_signers();  // no runtime signer is loaded
  memset(fixture, 0, sizeof(*fixture));
  fixture->root_key[31] = 0x52;
  fixture->delegate.key[31] = 0x44;
  ecdsa_get_public_key33(&secp256k1, fixture->root_key, fixture->root_pubkey);
  ecdsa_get_public_key33(&secp256k1, fixture->delegate.key,
                         fixture->delegate.pubkey);
}

// The delegate signs the catalog root exactly as on the runtime tier; the
// record carries its root certificate.
std::vector<uint8_t> certifiedEnvelope(
    const CertifiedFixture& fixture, const std::vector<uint8_t>& program,
    const std::vector<uint8_t>& cert,
    const std::vector<uint8_t>& purpose =
        std::vector<uint8_t>(kPurpose, kPurpose + sizeof(kPurpose) - 1)) {
  auto e = signedEnvelope(fixture.delegate, program, {}, purpose);
  std::copy(cert.begin(), cert.end(), e.begin() + certOffset(program, 0));
  return e;
}

}  // namespace

TEST(Erc7730Catalog, RootCertifiedDefinitionVerifiesWithoutRuntimeSigner) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  auto program = minimalProgram();
  auto e = certifiedEnvelope(
      fixture, program, rootCert(fixture.root_key, fixture.delegate.pubkey));
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(e, &identity), ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_KEEPKEY);
  // The alias shown is the one the root signed.
  EXPECT_STREQ(identity.delegate_alias, "KeepKey Test");
  char fingerprint[METADATA_FINGERPRINT_LEN];
  signed_metadata_pubkey_fingerprint(fixture.delegate.pubkey, fingerprint);
  EXPECT_STREQ(identity.delegate_fingerprint, fingerprint);
  EXPECT_EQ(feedAll(e, 1), ERC7730_CATALOG_COMPLETE);

  // D-007: a certified definition verifies without AdvancedMode.
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  Erc7730CatalogIdentity off{};
  ASSERT_EQ(feedIdentity(e, &off), ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(off.tier, (uint8_t)METADATA_TIER_KEEPKEY);
  EXPECT_STREQ(off.delegate_alias, "KeepKey Test");
}

TEST(Erc7730Catalog, RootCertificateDefectsAreRefused) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  const uint8_t* delegate = fixture.delegate.pubkey;
  auto program = minimalProgram();
  const char other[] = "KEEPKEY:ERC7730:CATALOH\0";
  const std::vector<std::vector<uint8_t>> refused = {
      // Signed by a key that is not the root.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.delegate.key, delegate)),
      // Delegate signature under another purpose.
      certifiedEnvelope(fixture, program, rootCert(fixture.root_key, delegate),
                        std::vector<uint8_t>(other, other + sizeof(other) - 1)),
      // Scope is not the definition's chain id.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.root_key, delegate,
                                 CLEARSIGN_USAGE_MAY_SUPPRESS_RAW, 2)),
      // No MAY_SUPPRESS_RAW.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.root_key, delegate, 0)),
      // Expired: not_after at the firmware's floor.
      certifiedEnvelope(
          fixture, program,
          rootCert(fixture.root_key, delegate, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
                   1, KK_CLEARSIGN_MIN_EXPIRY)),
      // Alias with a control byte.
      certifiedEnvelope(
          fixture, program,
          rootCert(fixture.root_key, delegate, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
                   1, KK_CLEARSIGN_MIN_EXPIRY + 1, "KeepKey\nTest")),
  };
  // With no runtime signer loaded there is nothing to fall back to, with
  // AdvancedMode on or off.
  for (bool advanced : {true, false}) {
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", advanced));
    for (size_t i = 0; i < refused.size(); i++)
      EXPECT_EQ(feedAll(refused[i], 64), ERC7730_CATALOG_UNTRUSTED)
          << i << " advanced=" << advanced;
  }
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));

  // The same defect with the delegate loaded as a runtime signer falls back
  // to the runtime tier, under the alias the user approved.
  ASSERT_TRUE(signed_metadata_store_signer(3, delegate, "Approved signer",
                                           nullptr, 0, 0, 0, false));
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(refused[0], &identity), ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
  EXPECT_STREQ(identity.delegate_alias, "Approved signer");
  // The runtime fallback is never reached without AdvancedMode.
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  EXPECT_EQ(feedAll(refused[0], 64), ERC7730_CATALOG_UNTRUSTED);
  signed_metadata_clear_signers();
}

TEST(Erc7730Catalog, ChainIdAboveUint32IsRefusedNotTruncated) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  // Chain id 2^32 + 1 truncates to the certificate's scope 1. It is refused
  // with the header, before any signature is checked, on either tier.
  auto program = minimalProgram();
  program[13] = 1;
  program[sectionOffset(program, 8) + 5 + 5 + 3] = 1;  // deployment chain id
  auto e = certifiedEnvelope(
      fixture, program, rootCert(fixture.root_key, fixture.delegate.pubkey));
  EXPECT_EQ(feedAll(e, 64), ERC7730_CATALOG_BAD_PROGRAM);
  ASSERT_TRUE(signed_metadata_store_signer(
      3, fixture.delegate.pubkey, "Approved signer", nullptr, 0, 0, 0, false));
  EXPECT_EQ(feedAll(signedEnvelope(fixture.delegate, program), 64),
            ERC7730_CATALOG_BAD_PROGRAM);
  signed_metadata_clear_signers();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Catalog, SolanaScopeCertificateNeverCertifiesEvmChain501) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  // EVM chain id 501 (header and deployment) under a root-signed scope-501
  // certificate, which the root issued for Solana.
  auto program = minimalProgram();
  const size_t deployment = sectionOffset(program, 8) + 5 + 5;
  program[16] = program[deployment + 6] = 0x01;
  program[17] = program[deployment + 7] = 0xf5;
  auto e = certifiedEnvelope(
      fixture, program,
      rootCert(fixture.root_key, fixture.delegate.pubkey,
               CLEARSIGN_USAGE_MAY_SUPPRESS_RAW, CLEARSIGN_SCOPE_SOLANA));
  EXPECT_EQ(feedAll(e, 64), ERC7730_CATALOG_UNTRUSTED);
  // The same envelope is well formed: a runtime signer the user loaded
  // verifies it, on the AdvancedMode-gated runtime tier only.
  ASSERT_TRUE(signed_metadata_store_signer(
      3, fixture.delegate.pubkey, "Approved signer", nullptr, 0, 0, 0, false));
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(e, &identity), ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
  signed_metadata_clear_signers();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Catalog, AuthenticatesMerkleProofPathsUpToDepthLimit) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Approved signer");
  auto program = minimalProgram();
  std::vector<std::vector<uint8_t>> proof;
  for (size_t i = 0; i < ERC7730_CATALOG_MAX_PROOF_DEPTH; i++) {
    // Alternate siblings above and below the running node so both orderings
    // of the sorted pair are exercised.
    proof.push_back(std::vector<uint8_t>(32, i % 2 ? 0x00 : 0xff));
    proof.back()[31] = (uint8_t)i;
  }
  for (size_t depth : {size_t{1}, size_t{2}, size_t{7},
                       size_t{ERC7730_CATALOG_MAX_PROOF_DEPTH}}) {
    std::vector<std::vector<uint8_t>> path(proof.begin(),
                                           proof.begin() + depth);
    auto e = signedEnvelope(fixture, program, path);
    EXPECT_EQ(feedAll(e, 1), ERC7730_CATALOG_COMPLETE) << depth;
    EXPECT_EQ(feedAll(e, 1024), ERC7730_CATALOG_COMPLETE) << depth;
    // Tamper with one sibling byte: the root, and so the signature, changes.
    auto tampered = e;
    tampered[10 + program.size() + 1 + 32 * (depth - 1) + 5] ^= 1;
    EXPECT_EQ(feedAll(tampered, 31), ERC7730_CATALOG_UNTRUSTED) << depth;
    // Dropping the proof leaves a signature over a different root.
    if (depth == 1) {
      auto unproven = signedEnvelope(fixture, program, path);
      unproven.erase(unproven.begin() + 10 + program.size() + 1,
                     unproven.begin() + 10 + program.size() + 1 + 32);
      unproven[10 + program.size()] = 0;
      EXPECT_EQ(feedAll(unproven, 31), ERC7730_CATALOG_UNTRUSTED);
    }
  }
  proof.push_back(std::vector<uint8_t>(32, 0x42));
  auto too_deep = signedEnvelope(fixture, program, proof);
  EXPECT_EQ(feedAll(too_deep, 64), ERC7730_CATALOG_BAD_ENVELOPE);
  signed_metadata_clear_signers();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Catalog, RejectsOutOfOrderAndDuplicateChunks) {
  auto e = envelope(minimalProgram());
  auto id = digest(e);
  Erc7730CatalogVerifier verifier;
  Erc7730CatalogIdentity identity = {};
  erc7730_catalog_begin(&verifier, id.data(), (uint32_t)e.size());
  EXPECT_EQ(erc7730_catalog_feed(&verifier, 1, e.data(), 10, &identity),
            ERC7730_CATALOG_BAD_SEQUENCE);

  erc7730_catalog_begin(&verifier, id.data(), (uint32_t)e.size());
  ASSERT_EQ(erc7730_catalog_feed(&verifier, 0, e.data(), 10, &identity),
            ERC7730_CATALOG_MORE);
  EXPECT_EQ(erc7730_catalog_feed(&verifier, 0, e.data(), 10, &identity),
            ERC7730_CATALOG_BAD_SEQUENCE);
}

// The declared id must be the envelope's own hash. The envelope here is
// validly signed, so the id comparison is the only thing that can refuse it.
TEST(Erc7730Catalog, RejectsDefinitionIdMismatch) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Approved signer");
  const auto e = signedEnvelope(fixture, minimalProgram());
  for (bool wrong : {false, true}) {
    auto id = digest(e);
    if (wrong) id[0] ^= 1;
    Erc7730CatalogVerifier verifier;
    Erc7730CatalogIdentity identity = {};
    erc7730_catalog_begin(&verifier, id.data(), (uint32_t)e.size());
    EXPECT_EQ(erc7730_catalog_feed(&verifier, 0, e.data(), e.size(), &identity),
              wrong ? ERC7730_CATALOG_UNTRUSTED : ERC7730_CATALOG_COMPLETE);
    erc7730_catalog_abort(&verifier);
  }
}

TEST(Erc7730Catalog, RejectsNonCanonicalProgramHeaderAndSections) {
  auto p = minimalProgram();
  p[8] = 1;  // unknown required flag
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);

  p = minimalProgram();
  p[178] = 8;
  p.push_back(9);  // duplicate/out-of-order section
  append32(p, 0);
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, RejectsMalformedOrAliasedAbiGraphsWhileStreaming) {
  auto p = minimalProgram();
  const size_t kFirstNode = sectionOffset(p, 2) + 5 + 2;
  const size_t kSecondNode = kFirstNode + 9;
  p[kSecondNode + 2] = 1;  // uint257 is not a legal Solidity integer width
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_BAD_PROGRAM);

  p = minimalProgram();
  p[kFirstNode + 4] = 2;  // tuple child begins beyond the two-node table
  EXPECT_EQ(feedAll(envelope(p), 19), ERC7730_CATALOG_BAD_PROGRAM);

  // root -> tuple -> uint256, each child after its parent: accepted.
  p = withAbi(minimalProgram(), {8, 0, 0, 0, 1, 0, 1, 0, 0,   // root -> node 1
                                 8, 0, 0, 0, 2, 0, 1, 0, 0,   // tuple -> node 2
                                 1, 1, 0, 0, 0, 0, 0, 0, 0},  // uint256
              3);
  EXPECT_EQ(feedAll(envelope(p), 43), ERC7730_CATALOG_UNTRUSTED);

  // The same tree with the child before its parent. Every node still has
  // exactly one parent, so only the forward-edge rule refuses it.
  p = withAbi(minimalProgram(),
              {8, 0, 0, 0, 2, 0, 1, 0, 0,   // root -> node 2
               1, 1, 0, 0, 0, 0, 0, 0, 0,   // uint256
               8, 0, 0, 0, 1, 0, 1, 0, 0},  // tuple -> node 1: backwards
              3);
  EXPECT_EQ(feedAll(envelope(p), 43), ERC7730_CATALOG_BAD_PROGRAM);

  // A tuple that is its own only parent.
  p = withAbi(minimalProgram(), {8, 0, 0, 0, 1, 0, 1, 0, 0,   // root -> node 1
                                 1, 1, 0, 0, 0, 0, 0, 0, 0,   // uint256
                                 8, 0, 0, 0, 2, 0, 1, 0, 0},  // tuple -> itself
              2);
  EXPECT_EQ(feedAll(envelope(p), 43), ERC7730_CATALOG_BAD_PROGRAM);

  // Two parents share a child: the edges all point forward, so only the
  // one-parent rule refuses it.
  p = withAbi(minimalProgram(),
              {8, 0, 0, 0, 1, 0, 2, 0, 0,   // root -> nodes 1 and 2
               8, 0, 0, 0, 2, 0, 1, 0, 0,   // tuple -> node 2 again
               1, 1, 0, 0, 0, 0, 0, 0, 0},  // uint256
              3);
  EXPECT_EQ(feedAll(envelope(p), 43), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, RecomputesSignedResourceDeclaration) {
  auto p = minimalProgram();
  p[p.size() - 22] = 1;  // claims 257 strings instead of one
  EXPECT_EQ(feedAll(envelope(p), 29), ERC7730_CATALOG_BAD_PROGRAM);

  p = minimalProgram();
  p[p.size() - 6] = 3;  // claims ABI depth three; graph depth is two
  EXPECT_EQ(feedAll(envelope(p), 29), ERC7730_CATALOG_BAD_PROGRAM);

  p = minimalProgram();
  p[p.size() - 3] = 5;  // embedded recursion above the firmware limit
  EXPECT_EQ(feedAll(envelope(p), 29), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, ValidatesCanonicalUtf8StringTableIncrementally) {
  auto p = programWithStrings({{'A'}, {'B'}, {0xe2, 0x82, 0xac}});
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);

  p = programWithStrings({{'A'}, {'A'}});
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);

  p = programWithStrings({{'B'}, {'A'}});
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);

  p = programWithStrings({{0xc0, 0x80}});  // overlong NUL
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);

  p = programWithStrings({{'A', 0, 'B'}});  // no hidden suffix on a C string
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_BAD_PROGRAM);
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);

  p = programWithStrings({{'A', 0x0a, 'B'}});  // display control character
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);
  p = programWithStrings({{'A', 0x7f}});  // DEL
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);
  p = programWithStrings({{0xf4, 0x90, 0x80, 0x80}});  // above U+10FFFF
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, ValidatesTypedPathsSlicesAndFullArraySteps) {
  // index 0 reaches the uint256 leaf: executable.
  auto p = programWithPaths({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}, 1);
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);

  // @.from, @.to, @.value and a literal are executable value sources.
  for (const auto& entries : std::vector<std::vector<uint8_t>>{
           {2, 0, 0, 1}, {2, 0, 0, 2}, {2, 0, 0, 3}, {3, 0, 0, 0}}) {
    p = programWithPaths(entries, 1);
    EXPECT_EQ(feedAll(envelope(p), 23), ERC7730_CATALOG_UNTRUSTED);
  }

  // Slices, a whole-array step on the root tuple, the other containers, a
  // container with a step and an out-of-range literal index are refused.
  const std::vector<std::vector<uint8_t>> refused = {
      {1, 2, 0xff, 0xff, 1, 0, 0, 0, 0, 3, 1, 0xff, 0xff, 0xff, 0xec},
      {1, 1, 0xff, 0xff, 2},
      {2, 0, 0, 4},
      {3, 0, 0, 64},
      {1, 2, 0xff, 0xff, 3, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0},
      {1, 2, 0xff, 0xff, 2, 2},
      {2, 1, 0, 2, 1, 0, 0, 0, 0},
  };
  for (const auto& entries : refused) {
    p = programWithPaths(entries, 1);
    EXPECT_EQ(feedAll(envelope(p), 23), ERC7730_CATALOG_BAD_PROGRAM);
  }
}

// The verifier's path step limit does not cut into the paths an ABI admits:
// the deepest one, ERC7730_ABI_MAX_DEPTH - 1 steps, passes preload. One step
// more is refused, but that does not show the limit itself: ABI depth is
// capped at ERC7730_ABI_MAX_DEPTH and each step descends one level, so the
// walk has no node left for that step and refuses the path on its own.
TEST(Erc7730Catalog, PathStepLimitAdmitsTheDeepestAbiPath) {
  // Seven nested tuples above a uint256: depth eight, the ABI maximum, and a
  // seven-step path to the leaf.
  std::vector<uint8_t> nodes;
  for (uint8_t i = 0; i < ERC7730_ABI_MAX_DEPTH - 1u; i++)
    nodes.insert(nodes.end(), {8, 0, 0, 0, (uint8_t)(i + 1), 0, 1, 0, 0});
  nodes.insert(nodes.end(), {1, 1, 0, 0, 0, 0, 0, 0, 0});
  for (uint8_t steps : {(uint8_t)(ERC7730_ABI_MAX_DEPTH - 1u),
                        (uint8_t)ERC7730_ABI_MAX_DEPTH}) {
    std::vector<uint8_t> entries = {1, steps, 0xff, 0xff};
    for (uint8_t i = 0; i < steps; i++)
      entries.insert(entries.end(), {1, 0, 0, 0, 0});
    const auto p =
        withAbi(programWithPaths(entries, 1), nodes, ERC7730_ABI_MAX_DEPTH);
    EXPECT_EQ(feedAll(envelope(p), 23), steps < ERC7730_ABI_MAX_DEPTH
                                            ? ERC7730_CATALOG_UNTRUSTED
                                            : ERC7730_CATALOG_BAD_PROGRAM)
        << (int)steps;
  }
}

TEST(Erc7730Catalog, ValidatesCanonicalLiteralsAndConditions) {
  std::vector<uint8_t> literals = {
      1, 0, 1, 1,                    // uint 1
      3, 0, 1, 0xaa,                 // bytes aa
      9, 0, 6, 0,    2, 0, 0, 0, 1,  // set {literal 0, literal 1}
  };
  auto p = programWithTable(4, literals, 3);
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);

  literals = {1, 0, 2, 0, 1};  // non-minimal unsigned integer
  p = programWithTable(4, literals, 1);
  EXPECT_EQ(feedAll(envelope(p), 13), ERC7730_CATALOG_BAD_PROGRAM);

  literals = {9, 0, 4, 0, 1, 0, 1, 1, 0, 1, 7};
  p = programWithTable(4, literals, 2);  // set 0 refers forward to literal 1
  EXPECT_EQ(feedAll(envelope(p), 13), ERC7730_CATALOG_BAD_PROGRAM);

  // The runtime executes only condition opcode 3, "optional", and always
  // shows the field; every opcode that could hide a field is refused.
  p = programWithTable(5, {}, 0);
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);
  p = programWithTable(5, {3, 0xff, 0xff, 0xff, 0xff, 0, 0, 0}, 1);
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);
  for (uint8_t opcode : {1, 2}) {
    p = programWithTable(5, {opcode, 0xff, 0xff, 0xff, 0xff, 0, 0, 0}, 1);
    EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_BAD_PROGRAM)
        << (int)opcode;
  }
}

TEST(Erc7730Catalog, ValidatesFormatterOperandsAndDisplayProgram) {
  const std::vector<uint8_t> path = {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0};
  auto p = programWithPaths(path, 1);
  // raw(value=path 0)
  const std::vector<uint8_t> formatter = {1, 0, 1, 1, 1, 0, 0};
  p = replaceTable(p, 6, formatter, 1);
  const std::vector<uint8_t> display = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // intent
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  // field
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // end
  };
  p = replaceTable(p, 7, display, 3);
  EXPECT_EQ(feedAll(envelope(p), 1), ERC7730_CATALOG_UNTRUSTED);

  auto bad_formatter = formatter;
  bad_formatter[4] = 3;
  bad_formatter[6] = 1;  // value operand claims a missing string index
  p = programWithPaths(path, 1);
  p = replaceTable(p, 6, bad_formatter, 1);
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);

  // The same operand with its source left a path: index 1 of one path. Only
  // the index bound can refuse this one.
  bad_formatter = formatter;
  bad_formatter[6] = 1;
  p = programWithPaths(path, 1);
  p = replaceTable(p, 6, bad_formatter, 1);
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);

  p = programWithPaths(path, 1);
  p = replaceTable(p, 6, formatter, 1);
  auto bad_display = display;
  bad_display[18] = 1;  // end instruction has a non-absent operand
  p = replaceTable(p, 7, bad_display, 3);
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, BindsSignedDeploymentsExactly) {
  auto p = minimalProgram();
  const size_t binding = sectionOffset(p, 8) + 5;
  // count(2), record header(3), chain(8), then address.
  p[binding + 2 + 3 + 8] = 0x22;
  EXPECT_EQ(feedAll(envelope(p), 37), ERC7730_CATALOG_BAD_PROGRAM);

  p = minimalProgram();
  const size_t first = sectionOffset(p, 8) + 5 + 2;
  std::vector<uint8_t> record(p.begin() + first, p.begin() + first + 31);
  std::vector<uint8_t> records = record;
  records.insert(records.end(), record.begin(), record.end());
  p = replaceTable(p, 8, records, 2);
  EXPECT_EQ(feedAll(envelope(p), 37), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, RejectsOversizedAndTruncatedEnvelopes) {
  uint8_t id[32] = {0};
  Erc7730CatalogVerifier verifier;
  Erc7730CatalogIdentity identity = {};
  erc7730_catalog_begin(&verifier, id, UINT32_MAX);
  const uint8_t byte = 0;
  EXPECT_EQ(erc7730_catalog_feed(&verifier, 0, &byte, 1, &identity),
            ERC7730_CATALOG_BAD_SEQUENCE);

  auto e = envelope(minimalProgram());
  e.pop_back();
  EXPECT_EQ(feedAll(e, 64), ERC7730_CATALOG_BAD_ENVELOPE);
}

TEST(Erc7730Catalog, PreloadSlotFailsClosedAndCanRestartAtOffsetZero) {
  auto e = envelope(minimalProgram());
  auto id = digest(e);
  uint32_t next = 99;
  bool complete = true;
  erc7730_catalog_clear_preload();

  ASSERT_EQ(erc7730_catalog_preload_chunk(id.data(), 0, (uint32_t)e.size(),
                                          e.data(), 23, &next, &complete),
            ERC7730_CATALOG_MORE);
  EXPECT_EQ(next, 23u);
  EXPECT_FALSE(complete);

  EXPECT_EQ(erc7730_catalog_preload_chunk(id.data(), 24, (uint32_t)e.size(),
                                          e.data() + 23, 10, &next, &complete),
            ERC7730_CATALOG_BAD_SEQUENCE);
  Erc7730CatalogIdentity identity = {};
  EXPECT_FALSE(erc7730_catalog_preloaded(&identity));

  EXPECT_EQ(erc7730_catalog_preload_chunk(id.data(), 0, (uint32_t)e.size(),
                                          e.data(), e.size(), &next, &complete),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_FALSE(erc7730_catalog_preloaded(&identity));
}

namespace {

std::vector<uint8_t> unhex(const char* hex);

class Erc7730ReplayCache : public ::testing::Test {
 protected:
  CertifiedFixture signer{};
  uint8_t id[32]{};
  uint32_t total = 0;

  void SetUp() override {
    erc7730_catalog_clear_preload();
    makeCertifiedFixture(&signer);
    clearsign_root_set_test_root(signer.root_pubkey);
  }

  void TearDown() override {
    erc7730_catalog_clear_preload();
    clearsign_root_set_test_root(nullptr);
    signed_metadata_clear_signers();
    EXPECT_TRUE(storage_setPolicy("AdvancedMode", false));
  }

  std::vector<uint8_t> certify(const std::vector<uint8_t>& p) {
    return certifiedEnvelope(signer, p,
                             rootCert(signer.root_key, signer.delegate.pubkey));
  }

  // Pad with sorted, unused strings, leaving the signed intent unchanged.
  std::vector<uint8_t> boundaryProgram(size_t target) {
    std::vector<std::vector<uint8_t>> strings{{'T', 'e', 's', 't'}};
    const size_t base = envelope(minimalProgram()).size();
    if (target <= base + 2) return {};
    size_t extra = target - base;
    while (extra > ERC7730_PROGRAM_MAX_STRING_LENGTH + 2) {
      strings.emplace_back(100, 'a' + strings.size());
      extra -= 102;  // Each string has a two-byte length prefix.
    }
    strings.emplace_back(extra - 2, 'a' + strings.size());
    return programWithStrings(strings);
  }

  void expectNoChunk(uint32_t offset, uint32_t length) {
    size_t n = 99;
    EXPECT_EQ(nullptr, erc7730_catalog_cached_chunk(offset, length, &n));
    EXPECT_EQ(0u, n);
  }

  void preload(const std::vector<uint8_t>& e) {
    const auto hash = digest(e);
    uint32_t next = 0;
    bool complete = false;
    while (next < e.size()) {
      const size_t n = std::min<size_t>(137, e.size() - next);
      const uint32_t end = next + n;
      ASSERT_EQ(
          end == e.size() ? ERC7730_CATALOG_COMPLETE : ERC7730_CATALOG_MORE,
          erc7730_catalog_preload_chunk(hash.data(), next, e.size(),
                                        e.data() + next, n, &next, &complete));
      ASSERT_EQ(end, next);
      ASSERT_EQ(end == e.size(), complete);
      expectNoChunk(0, e.size());
      if (!complete)
        EXPECT_FALSE(erc7730_catalog_preloaded_replay_begin(id, &total));
    }
  }

  void replay(const std::vector<uint8_t>& e, bool cached) {
    ASSERT_TRUE(erc7730_catalog_preloaded_replay_begin(id, &total));
    ASSERT_EQ(e.size(), total);
    ASSERT_EQ(0, memcmp(id, digest(e).data(), sizeof(id)));
    uint32_t next = 0;
    bool complete = false;
    while (next < total) {
      expectNoChunk(next + 1, total);
      expectNoChunk(next, total - 1);
      if (next) expectNoChunk(0, total);
      const size_t n =
          std::min<size_t>(ERC7730_TRANSPORT_CHUNK_MAX, total - next);
      const uint8_t* data = e.data() + next;
      if (cached) {
        size_t length = 0;
        const auto* chunk = erc7730_catalog_cached_chunk(next, total, &length);
        ASSERT_NE(nullptr, chunk);
        ASSERT_EQ(n, length);
        EXPECT_EQ(0, memcmp(chunk, data, n));
        data = chunk;
      } else {
        expectNoChunk(next, total);
      }
      const uint32_t end = next + n;
      uint32_t offset;
      const uint8_t* program;
      size_t length;
      ASSERT_EQ(end == total ? ERC7730_CATALOG_COMPLETE : ERC7730_CATALOG_MORE,
                erc7730_catalog_preloaded_replay_feed(id, next, total, data, n,
                                                      &next, &complete, &offset,
                                                      &program, &length));
      ASSERT_EQ(end, next);
      ASSERT_EQ(end == total, complete);
    }
    expectNoChunk(0, total);
    Erc7730CatalogIdentity accepted{};
    ASSERT_TRUE(erc7730_catalog_preloaded(&accepted));
    EXPECT_EQ(0, memcmp(accepted.definition_id, id, sizeof(id)));
  }
};

TEST_F(Erc7730ReplayCache, CertifiedBoundaryReplaysExactOrderedChunks) {
  const auto e = certify(boundaryProgram(ERC7730_REPLAY_CACHE_BYTES));
  ASSERT_EQ(ERC7730_REPLAY_CACHE_BYTES, e.size());
  auto input = e;
  ASSERT_NO_FATAL_FAILURE(preload(input));
  std::fill(input.begin(), input.end(), 0);
  ASSERT_NO_FATAL_FAILURE(replay(e, true));
  ASSERT_NO_FATAL_FAILURE(replay(e, true));
  erc7730_catalog_clear_preload();
  EXPECT_FALSE(erc7730_catalog_preloaded_replay_begin(id, &total));
}

TEST_F(Erc7730ReplayCache, FailedReplacementCannotRestorePriorCache) {
  auto e = certify(minimalProgram());
  ASSERT_NO_FATAL_FAILURE(preload(e));
  ASSERT_TRUE(erc7730_catalog_preloaded_replay_begin(id, &total));
  size_t n = 0;
  ASSERT_NE(nullptr, erc7730_catalog_cached_chunk(0, total, &n));

  e[e.size() - 2] ^= 1;  // Corrupt the signature and recompute the envelope ID.
  const auto hash = digest(e);
  uint32_t next = 0;
  bool complete = false;
  ASSERT_EQ(ERC7730_CATALOG_MORE,
            erc7730_catalog_preload_chunk(hash.data(), 0, total, e.data(),
                                          total - 1, &next, &complete));
  expectNoChunk(0, total);
  EXPECT_FALSE(erc7730_catalog_preloaded_replay_begin(id, &total));
  ASSERT_EQ(ERC7730_CATALOG_UNTRUSTED,
            erc7730_catalog_preload_chunk(hash.data(), total - 1, total,
                                          &e.back(), 1, &next, &complete));
  EXPECT_FALSE(complete);
  expectNoChunk(0, total);
  EXPECT_FALSE(erc7730_catalog_preloaded_replay_begin(id, &total));
}

TEST_F(Erc7730ReplayCache, CorruptReplayClearsTheAuthenticatedSlot) {
  const auto e = certify(minimalProgram());
  ASSERT_NO_FATAL_FAILURE(preload(e));
  ASSERT_TRUE(erc7730_catalog_preloaded_replay_begin(id, &total));
  size_t n;
  const auto* chunk = erc7730_catalog_cached_chunk(0, total, &n);
  ASSERT_NE(nullptr, chunk);
  ASSERT_EQ(e.size(), n);
  std::vector<uint8_t> corrupted(chunk, chunk + n);
  corrupted[n - 2] ^= 1;  // Delegate signature
  uint32_t next, offset;
  bool complete;
  const uint8_t* program;
  size_t length;
  EXPECT_EQ(ERC7730_CATALOG_UNTRUSTED,
            erc7730_catalog_preloaded_replay_feed(
                id, 0, total, corrupted.data(), n, &next, &complete, &offset,
                &program, &length));
  EXPECT_FALSE(complete);
  EXPECT_EQ(nullptr, program);
  EXPECT_EQ(0u, length);
  expectNoChunk(0, total);
  EXPECT_FALSE(erc7730_catalog_preloaded_replay_waiting(id, &next, &total));
  EXPECT_FALSE(erc7730_catalog_preloaded_replay_begin(id, &total));
}

TEST_F(Erc7730ReplayCache, OversizeAndRuntimeDefinitionsRequireHostReplay) {
  const auto large = certify(boundaryProgram(ERC7730_REPLAY_CACHE_BYTES + 1));
  ASSERT_EQ(ERC7730_REPLAY_CACHE_BYTES + 1, large.size());
  ASSERT_NO_FATAL_FAILURE(preload(large));
  ASSERT_NO_FATAL_FAILURE(replay(large, false));

  ASSERT_NO_FATAL_FAILURE(preload(certify(minimalProgram())));
  SignedFixture runtime;
  loadRuntimeSigner(&runtime, "Runtime signer");
  const auto small = signedEnvelope(runtime, minimalProgram());
  ASSERT_LT(small.size(), ERC7730_REPLAY_CACHE_BYTES);
  ASSERT_NO_FATAL_FAILURE(preload(small));
  ASSERT_NO_FATAL_FAILURE(replay(small, false));
}

TEST_F(Erc7730ReplayCache, RevokedBodyRefusedUnderNewProofAndSigners) {
  // Original withheld 1inch cancellation program on Ethereum mainnet.
  auto p = unhex(
      "433737330102000100000000000000000001111111125421ca6dc452d289314280a0f8"
      "842a65c3cf804300000000000000000000000000000000000000000000000000000000"
      "6626696469ffad9c74da99b76f5d5fb3b7bae72f9ca3d7e6f369a735c34b6630ad99f0"
      "1f8f87d432c0e2f4ffe92e6c5611aa7ec3e5811e4721a8045a20cf0c98e3b0c44298fc"
      "1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855000000010000000000"
      "0000000701000000290002001743616e63656c20616c6c206c696d6974206f72646572"
      "73000c4f7264657273206d616b65720200000014000208000000010001000001006000"
      "000000000003000000060001020000010600000009000101000101010000070000001a"
      "000301000000ffffffff040000010000ffff0a00ffffffffffff080000002100010100"
      "1c0000000000000001111111125421ca6dc452d289314280a0f8842a65090000001600"
      "020002000100000000000100030001020000000017");
  EXPECT_EQ(ERC7730_CATALOG_BAD_PROGRAM, feedAll(certify(p), 1));
  SignedFixture runtime;
  loadRuntimeSigner(&runtime, "Runtime signer");
  const std::vector<std::vector<uint8_t>> proof{std::vector<uint8_t>(32, 42)};
  EXPECT_EQ(ERC7730_CATALOG_BAD_PROGRAM,
            feedAll(signedEnvelope(runtime, p, proof), 37));

  // A re-signed, distinct leaf for the same selector remains admissible.
  p[70] ^= 1;  // Source hash
  EXPECT_EQ(ERC7730_CATALOG_COMPLETE, feedAll(certify(p), 1));
  EXPECT_EQ(ERC7730_CATALOG_COMPLETE,
            feedAll(signedEnvelope(runtime, p, proof), 37));
}

}  // namespace

TEST(Erc7730Catalog, CalldataIdentityMatchesExactLookupTuple) {
  Erc7730CatalogIdentity identity{};
  identity.kind = ERC7730_DEFINITION_CALLDATA;
  identity.chain_id = 1;
  for (size_t i = 0; i < sizeof(identity.contract_address); ++i) {
    identity.contract_address[i] = static_cast<uint8_t>(i + 1);
  }
  identity.selector_or_type_hash[0] = 0xa9;
  identity.selector_or_type_hash[1] = 0x05;
  identity.selector_or_type_hash[2] = 0x9c;
  identity.selector_or_type_hash[3] = 0xbb;
  const uint8_t selector[4] = {0xa9, 0x05, 0x9c, 0xbb};

  EXPECT_TRUE(erc7730_catalog_matches_calldata(
      &identity, 1, identity.contract_address, selector));

  Erc7730CatalogIdentity changed = identity;
  changed.kind = ERC7730_DEFINITION_EIP712;
  EXPECT_FALSE(erc7730_catalog_matches_calldata(
      &changed, 1, identity.contract_address, selector));
  changed = identity;
  changed.selector_or_type_hash[31] = 1;
  EXPECT_FALSE(erc7730_catalog_matches_calldata(
      &changed, 1, identity.contract_address, selector));

  uint8_t other_address[20];
  memcpy(other_address, identity.contract_address, sizeof(other_address));
  other_address[19] ^= 1;
  EXPECT_FALSE(
      erc7730_catalog_matches_calldata(&identity, 1, other_address, selector));
  EXPECT_FALSE(erc7730_catalog_matches_calldata(
      &identity, 10, identity.contract_address, selector));

  // No deployment record may name the zero address, so a zero header
  // contract can never describe a transaction, not even one sent to 0x0.
  memset(identity.contract_address, 0, sizeof(identity.contract_address));
  EXPECT_FALSE(erc7730_catalog_matches_calldata(
      &identity, 1, identity.contract_address, selector));
}

TEST(Erc7730Catalog, CertifiedWildcardRemainsAnAnnotation) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  auto program = minimalProgram();
  program[18] = 0;
  memcpy(program.data() + 38, "\x6a\x76\x12\x02", 4);
  auto e = certifiedEnvelope(
      fixture, program, rootCert(fixture.root_key, fixture.delegate.pubkey));
  Erc7730CatalogIdentity identity{};
  ASSERT_EQ(feedIdentity(e, &identity), ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
  // KeepKey signed it, so it needs no AdvancedMode.
  EXPECT_TRUE(identity.root_signed);

  // The same words from a signer the user loaded still do.
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(signed_metadata_store_signer(
      3, fixture.delegate.pubkey, "Approved signer", nullptr, 0, 0, 0, false));
  identity = {};
  ASSERT_EQ(feedIdentity(signedEnvelope(fixture.delegate, program), &identity),
            ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
  EXPECT_FALSE(identity.root_signed);
  signed_metadata_clear_signers();
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

/* A zero header contract describes a call at any address, but only for the
 * Safe's own functions and the ERC-4626 four.
 * setDomainVerifier(bytes32,address) is the extensible fallback handler's,
 * reached through every Safe. */
TEST(Erc7730Catalog, AnyAddressCoversSafeSettingsAndNothingElse) {
  Erc7730CatalogIdentity identity{};
  identity.kind = ERC7730_DEFINITION_CALLDATA;
  identity.chain_id = 1;
  uint8_t safe[20];
  memset(safe, 0x5a, sizeof(safe));
  const uint8_t covered[][4] = {{0x6a, 0x76, 0x12, 0x02},
                                {0x0d, 0x58, 0x2f, 0x13},
                                {0xf0, 0x8a, 0x03, 0x23},
                                {0x33, 0x65, 0x58, 0x2c},
                                {0x6e, 0x55, 0x3f, 0x65}};
  for (const auto& selector : covered) {
    memcpy(identity.selector_or_type_hash, selector, 4);
    EXPECT_TRUE(erc7730_catalog_matches_calldata(&identity, 1, safe, selector));
    EXPECT_FALSE(
        erc7730_catalog_matches_calldata(&identity, 10, safe, selector));
  }
  /* Never any-address: transfer(address,uint256), which names its contract,
   * and selectors outside the list, among them near misses (0x3365582d is
   * one bit from setDomainVerifier, 0x95ea7b30 approve shifted a nibble). */
  const uint8_t refused[][4] = {{0xa9, 0x05, 0x9c, 0xbb},
                                {0x0d, 0x0d, 0x98, 0x00},
                                {0x33, 0x65, 0x58, 0x2d},
                                {0x95, 0xea, 0x7b, 0x30}};
  for (const auto& selector : refused) {
    memcpy(identity.selector_or_type_hash, selector, 4);
    EXPECT_FALSE(
        erc7730_catalog_matches_calldata(&identity, 1, safe, selector));
  }
}

TEST(Erc7730Catalog, Eip712IdentityMatchesOnlyDeviceProvenFacts) {
  Erc7730CatalogIdentity identity{};
  identity.kind = ERC7730_DEFINITION_EIP712;
  identity.chain_id = 1;
  memset(identity.contract_address, 0x11, sizeof(identity.contract_address));
  memset(identity.selector_or_type_hash, 0x22,
         sizeof(identity.selector_or_type_hash));

  uint8_t contract[20];
  uint8_t type_hash[32];
  memset(contract, 0x11, sizeof(contract));
  memset(type_hash, 0x22, sizeof(type_hash));
  EXPECT_TRUE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, true, type_hash));
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 2, contract, true, type_hash));
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, false, type_hash));
  contract[0] ^= 1;
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, true, type_hash));
  contract[0] ^= 1;
  type_hash[0] ^= 1;
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, true, type_hash));

  // A zero ("domain-wide") header contract still needs a verifyingContract;
  // the replay loader then requires it to be a signed deployment.
  memset(identity.contract_address, 0, sizeof(identity.contract_address));
  type_hash[0] ^= 1;
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, nullptr, false, type_hash));
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, false, type_hash));
  EXPECT_TRUE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, true, type_hash));
  identity.kind = ERC7730_DEFINITION_CALLDATA;
  EXPECT_FALSE(
      erc7730_catalog_matches_eip712(&identity, 1, contract, true, type_hash));
}

TEST(Erc7730Catalog, ExtractsProgramOnlyFromEnvelopeReplayChunks) {
  Erc7730CatalogIdentity identity{};
  identity.program_length = ERC7730_PROGRAM_HEADER_SIZE;
  std::vector<uint8_t> bytes(256);
  for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = (uint8_t)i;
  uint32_t offset = 99;
  const uint8_t* data = reinterpret_cast<const uint8_t*>(1);
  size_t length = 99;

  ASSERT_TRUE(erc7730_catalog_program_chunk(&identity, 0, bytes.data(), 12,
                                            &offset, &data, &length));
  EXPECT_EQ(offset, 0u);
  ASSERT_EQ(length, 2u);
  EXPECT_EQ(data, bytes.data() + 10);

  ASSERT_TRUE(erc7730_catalog_program_chunk(
      &identity, 12, bytes.data(), bytes.size(), &offset, &data, &length));
  EXPECT_EQ(offset, 2u);
  ASSERT_EQ(length, ERC7730_PROGRAM_HEADER_SIZE - 2u);
  EXPECT_EQ(data, bytes.data());

  ASSERT_TRUE(
      erc7730_catalog_program_chunk(&identity, 10 + ERC7730_PROGRAM_HEADER_SIZE,
                                    bytes.data(), 1, &offset, &data, &length));
  EXPECT_EQ(length, 0u);
  EXPECT_EQ(data, nullptr);

  EXPECT_FALSE(erc7730_catalog_program_chunk(
      &identity, UINT32_MAX, bytes.data(), 2, &offset, &data, &length));
}

TEST(Erc7730Catalog, ReplayIsContiguousAndFailsClosedBeforeAuthentication) {
  const auto program = minimalProgram();
  const auto signed_envelope = envelope(program);
  const auto id = digest(signed_envelope);
  Erc7730CatalogIdentity expected{};
  memcpy(expected.definition_id, id.data(), id.size());
  expected.program_length = (uint32_t)program.size();
  expected.envelope_length = (uint32_t)signed_envelope.size();
  Erc7730CatalogReplay replay;
  erc7730_catalog_replay_begin(&replay, &expected);
  EXPECT_LE(sizeof(replay), 1024u);

  Erc7730CatalogIdentity accepted{};
  uint32_t program_offset = 99;
  const uint8_t* program_data = reinterpret_cast<const uint8_t*>(1);
  size_t program_length = 99;
  ASSERT_EQ(erc7730_catalog_replay_feed(
                &replay, id.data(), 0, (uint32_t)signed_envelope.size(),
                signed_envelope.data(), 11, &program_offset, &program_data,
                &program_length, &accepted),
            ERC7730_CATALOG_MORE);
  EXPECT_EQ(program_offset, 0u);
  ASSERT_EQ(program_length, 1u);
  EXPECT_EQ(*program_data, program[0]);

  EXPECT_EQ(erc7730_catalog_replay_feed(
                &replay, id.data(), 12, (uint32_t)signed_envelope.size(),
                signed_envelope.data() + 11, 1, &program_offset, &program_data,
                &program_length, &accepted),
            ERC7730_CATALOG_BAD_SEQUENCE);
  EXPECT_EQ(program_length, 0u);
  EXPECT_EQ(program_data, nullptr);

  erc7730_catalog_replay_begin(&replay, &expected);
  EXPECT_EQ(erc7730_catalog_replay_feed(
                &replay, id.data(), 0, (uint32_t)signed_envelope.size(),
                signed_envelope.data(), signed_envelope.size(), &program_offset,
                &program_data, &program_length, &accepted),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(program_length, 0u);
  EXPECT_EQ(program_data, nullptr);
}

namespace {

bool loadProgram(const std::vector<uint8_t>& p, uint64_t chain_id,
                 const uint8_t* contract) {
  Erc7730ProgramLoader loader{};
  erc7730_program_loader_begin(&loader, p.size());
  if (contract &&
      !erc7730_program_loader_require_deployment(&loader, chain_id, contract))
    return false;
  for (size_t offset = 0; offset < p.size(); offset += 13) {
    if (!erc7730_program_loader_feed(&loader, offset, p.data() + offset,
                                     std::min<size_t>(13, p.size() - offset)))
      return false;
  }
  Erc7730AbiProgram abi{};
  return erc7730_program_loader_complete(&loader, &abi);
}

std::vector<uint8_t> deployment(uint8_t chain, uint8_t address_byte) {
  std::vector<uint8_t> record = {1, 0, 28, 0, 0, 0, 0, 0, 0, 0, chain};
  record.resize(record.size() + 20, address_byte);
  return record;
}

}  // namespace

TEST(Erc7730Catalog, TypedDataMustUseListedSignedDeployment) {
  // Two deployments, sorted by payload: chain 1 at 0x11.., chain 1 at 0x22..
  auto p = minimalProgram();
  std::vector<uint8_t> records = deployment(1, 0x11);
  auto second = deployment(1, 0x22);
  records.insert(records.end(), second.begin(), second.end());
  p = replaceTable(p, 8, records, 2);
  p[18] = 0;  // zero ("domain-wide") header contract
  EXPECT_EQ(feedAll(envelope(p), 7), ERC7730_CATALOG_UNTRUSTED);

  uint8_t listed[20];
  memset(listed, 0x22, sizeof(listed));
  EXPECT_TRUE(loadProgram(p, 1, listed));
  memset(listed, 0x11, sizeof(listed));
  EXPECT_TRUE(loadProgram(p, 1, listed));

  uint8_t unlisted[20];
  memset(unlisted, 0x22, sizeof(unlisted));
  unlisted[19] = 0x23;
  EXPECT_FALSE(loadProgram(p, 1, unlisted));
  memset(unlisted, 0x33, sizeof(unlisted));
  EXPECT_FALSE(loadProgram(p, 1, unlisted));
  // Listed address, but on a chain no deployment names.
  EXPECT_FALSE(loadProgram(p, 2, listed));
  // Calldata replay does not ask for a deployment and is unaffected.
  EXPECT_TRUE(loadProgram(p, 0, nullptr));

  // The requirement must precede the first program byte.
  Erc7730ProgramLoader loader{};
  erc7730_program_loader_begin(&loader, p.size());
  ASSERT_TRUE(erc7730_program_loader_feed(&loader, 0, p.data(), 1));
  EXPECT_FALSE(erc7730_program_loader_require_deployment(&loader, 1, listed));
  EXPECT_TRUE(loader.failed);
}

TEST(Erc7730Catalog, IssuanceEpochFloorIsEnforced) {
  auto p = minimalProgram();
  p[170] = p[171] = p[172] = 0;
  p[173] = 0;
  p[174] = p[175] = p[176] = p[177] = 0;
  p[170] = (uint8_t)(ERC7730_MIN_ISSUANCE_EPOCH >> 24);
  p[171] = (uint8_t)(ERC7730_MIN_ISSUANCE_EPOCH >> 16);
  p[172] = (uint8_t)(ERC7730_MIN_ISSUANCE_EPOCH >> 8);
  p[173] = (uint8_t)ERC7730_MIN_ISSUANCE_EPOCH;
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_UNTRUSTED);
  if (ERC7730_MIN_ISSUANCE_EPOCH != 0) {
    const uint32_t below = ERC7730_MIN_ISSUANCE_EPOCH - 1u;
    p[170] = (uint8_t)(below >> 24);
    p[171] = (uint8_t)(below >> 16);
    p[172] = (uint8_t)(below >> 8);
    p[173] = (uint8_t)below;
    EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);
  }
  // Issuance below the signed revocation epoch is refused.
  p = minimalProgram();
  p[173] = 2;
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, VerifierEnforcesReplayReaderDisplayLimit) {
  auto displayProgram = [](uint16_t count) {
    std::vector<uint8_t> display = {1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff};
    for (uint16_t i = 0; i + 2u < count; i++)
      display.insert(display.end(), {4, 0, 0, 0, 0, 0, 0xff, 0xff});
    display.insert(display.end(), {10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff});
    return replaceTable(rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}), 7,
                        display, count);
  };
  auto reads = [](const std::vector<uint8_t>& p, uint16_t count) {
    Erc7730ProgramDisplay display{};
    const size_t payload = 2u + 8u * count;
    erc7730_program_display_begin(&display, payload, 0);
    return erc7730_program_display_feed(
        &display, 0, p.data() + sectionOffset(p, 7) + 5, payload);
  };
  auto p = displayProgram(ERC7730_PROGRAM_MAX_DISPLAY_INSTRUCTIONS);
  EXPECT_EQ(feedAll(envelope(p), 97), ERC7730_CATALOG_UNTRUSTED);
  EXPECT_TRUE(reads(p, ERC7730_PROGRAM_MAX_DISPLAY_INSTRUCTIONS));
  p = displayProgram(ERC7730_PROGRAM_MAX_DISPLAY_INSTRUCTIONS + 1);
  EXPECT_FALSE(reads(p, ERC7730_PROGRAM_MAX_DISPLAY_INSTRUCTIONS + 1));
  EXPECT_EQ(feedAll(envelope(p), 97), ERC7730_CATALOG_BAD_PROGRAM);

  // An executable definition with no display instruction cannot replay.
  p = replaceTable(minimalProgram(), 7, {}, 0);
  EXPECT_EQ(feedAll(envelope(p), 31), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, VerifierEnforcesReplayReaderLiteralLengths) {
  auto reads = [](const std::vector<uint8_t>& p) {
    const size_t section = sectionOffset(p, 4);
    const uint32_t length = ((uint32_t)p[section + 1] << 24) |
                            ((uint32_t)p[section + 2] << 16) |
                            ((uint32_t)p[section + 3] << 8) | p[section + 4];
    Erc7730ProgramLiteral literal{};
    erc7730_program_literal_begin(&literal, length, 0);
    return erc7730_program_literal_feed(&literal, 0, p.data() + section + 5,
                                        length);
  };
  std::vector<uint8_t> literal = {3, 0x01, 0x02};
  literal.resize(3 + ERC7730_LITERAL_MAX_LENGTH, 0xaa);
  auto p = programWithTable(4, literal, 1);
  EXPECT_TRUE(reads(p));
  EXPECT_EQ(feedAll(envelope(p), 61), ERC7730_CATALOG_UNTRUSTED);

  literal = {3, 0x01, 0x03};
  literal.resize(3 + ERC7730_LITERAL_MAX_LENGTH + 1, 0xaa);
  p = programWithTable(4, literal, 1);
  EXPECT_FALSE(reads(p));
  EXPECT_EQ(feedAll(envelope(p), 61), ERC7730_CATALOG_BAD_PROGRAM);

  // An empty bytes literal (e.g. a "0x" salt) is not a replayable literal.
  literal = {3, 0, 0};
  p = programWithTable(4, literal, 1);
  EXPECT_FALSE(reads(p));
  EXPECT_EQ(feedAll(envelope(p), 5), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, VerifierRejectsDuplicateDomainFieldLikeLoader) {
  auto base = programWithTable(4, {1, 0, 1, 7}, 1);  // literal 0 = uint 7
  base[18] = 0;  // zero header contract; the deployment below is 0x11..11
  const auto deployed = deployment(1, 0x11);
  auto withConstraints = [&](const std::vector<uint8_t>& constraints,
                             uint16_t count) {
    std::vector<uint8_t> records = deployed;
    records.insert(records.end(), constraints.begin(), constraints.end());
    return replaceTable(base, 8, records, (uint16_t)(count + 1u));
  };
  // name == literal 0, version absent: distinct fields.
  auto p = withConstraints({2, 0, 4, 1, 1, 0, 0, 2, 0, 4, 2, 2, 0xff, 0xff}, 2);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
  EXPECT_TRUE(loadProgram(p, 0, nullptr));

  // name == literal 0 and name absent: contradictory duplicate field.
  p = withConstraints({2, 0, 4, 1, 1, 0, 0, 2, 0, 4, 1, 2, 0xff, 0xff}, 2);
  EXPECT_FALSE(loadProgram(p, 0, nullptr));
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
}

// Typed data with no contract (verifyingContract 0x0: Hyperliquid's off-chain
// exchange) may list the zero deployment, and only when the definition also
// pins the domain name to a signed string. Calldata still can never name 0x0.
TEST(Erc7730Catalog, ZeroDeploymentIsTypedDataBoundToItsDomainName) {
  // Literal 0: a string literal naming string 0 ("Test").
  auto typed = programWithTable(4, {4, 0, 2, 0, 0}, 1);
  typed[7] = ERC7730_DEFINITION_EIP712;
  for (size_t i = 38; i < 70; i++) typed[i] = 0x5a;  // a type hash
  typed[18] = 0;  // zero ("domain-wide") header contract
  const auto zero = deployment(1, 0x00);
  auto with = [&](const std::vector<uint8_t>& program,
                  const std::vector<uint8_t>& constraints, uint16_t count) {
    std::vector<uint8_t> records = zero;
    records.insert(records.end(), constraints.begin(), constraints.end());
    return replaceTable(program, 8, records, (uint16_t)(count + 1u));
  };
  // name == literal 0, version absent: pinned, accepted.
  auto p = with(typed, {2, 0, 4, 1, 1, 0, 0, 2, 0, 4, 2, 2, 0xff, 0xff}, 2);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
  // The replay loader then requires the zero verifyingContract to be listed.
  uint8_t none[20] = {0};
  EXPECT_TRUE(loadProgram(p, 1, none));
  none[19] = 1;
  EXPECT_FALSE(loadProgram(p, 1, none));
  // No domain constraint at all: refused.
  p = replaceTable(typed, 8, zero, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // Version pinned but no name: refused.
  p = with(typed, {2, 0, 4, 2, 1, 0, 0}, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // Name required to be absent (operation 2), not pinned: refused.
  p = with(typed, {2, 0, 4, 1, 2, 0xff, 0xff}, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // A calldata definition can never list the zero deployment, even with a
  // domain-shaped record beside it.
  auto calldata = typed;
  calldata[7] = ERC7730_DEFINITION_CALLDATA;
  for (size_t i = 38; i < 70; i++) calldata[i] = i < 42 ? 0xaa : 0;
  p = with(calldata, {2, 0, 4, 1, 1, 0, 0}, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // A listed nonzero deployment beside a zero one still needs the name pin.
  std::vector<uint8_t> both = deployment(1, 0x00);
  const auto listed = deployment(1, 0x11);
  both.insert(both.end(), listed.begin(), listed.end());
  p = replaceTable(typed, 8, both, 2);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // Block 6 evm-decode.5: the name bound to a literal that is no string (the
  // integer 7) pins nothing: the runtime never matches a name to it, so the
  // definition is refused here rather than at every signature.
  auto integer = typed;
  integer = replaceTable(integer, 4, {1, 0, 1, 7}, 1);
  p = with(integer, {2, 0, 4, 1, 1, 0, 0, 2, 0, 4, 2, 2, 0xff, 0xff}, 2);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // The same integer literal beside a listed nonzero deployment needs no pin.
  p = replaceTable(integer, 8, listed, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
}

// Phase 0 of the ERC-7730 formatter plan: the preload verifier and the
// runtime consult one capability table, so every shape the runtime cannot
// execute is refused before the first screen. Each refusal below is paired
// with the runtime check that would have refused it mid-review.
TEST(Erc7730Catalog, PreloadRefusesDisplayInstructionsTheRuntimeCannotRun) {
  const std::vector<uint8_t> path = {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0};
  EXPECT_EQ(feedAll(envelope(rawFieldProgram(path)), 7),
            ERC7730_CATALOG_UNTRUSTED);
  const Erc7730DisplayInstruction runnable[] = {
      {1, 0, 0, UINT16_MAX, UINT16_MAX},
      {4, 0, 0, 0, UINT16_MAX},
      {10, 0, UINT16_MAX, UINT16_MAX, UINT16_MAX},
  };
  EXPECT_TRUE(erc7730_cap_display(&runnable[0], 0));
  EXPECT_TRUE(erc7730_cap_display(&runnable[1], 1));
  EXPECT_TRUE(erc7730_cap_display(&runnable[2], 2));

  struct Case {
    std::vector<uint8_t> display;
    uint16_t count;
    Erc7730DisplayInstruction refused;
    uint16_t pc;
  };
  // Interpolated intent: text (2) and value (3) parts directly after the
  // intent run; once a field has started they are refused.
  const std::vector<uint8_t> interpolated = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // intent
      2,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // "Test"
      3,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // formatter 0
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  // field
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(
      feedAll(envelope(replaceTable(rawFieldProgram(path), 7, interpolated, 5)),
              7),
      ERC7730_CATALOG_UNTRUSTED);
  // An intent part after a field. The capability predicate sees one
  // instruction at a time and accepts it; the runtime refuses it because its
  // index lies beyond the intent run the replay reader counted.
  for (uint8_t opcode : {2, 3}) {
    const std::vector<uint8_t> late = {
        1,      0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // intent
        4,      0, 0,    0,    0,    0,    0xff, 0xff,  // field
        opcode, 0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // part
        10,     0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const auto p = replaceTable(rawFieldProgram(path), 7, late, 4);
    EXPECT_EQ(feedAll(envelope(p), 7), ERC7730_CATALOG_BAD_PROGRAM)
        << (int)opcode;
    const Erc7730DisplayInstruction part = {opcode, 0, 0, UINT16_MAX,
                                            UINT16_MAX};
    EXPECT_TRUE(erc7730_cap_display(&part, 2)) << (int)opcode;
    Erc7730ProgramDisplay reader{};
    const size_t payload = 2u + late.size();
    erc7730_program_display_begin(&reader, payload, 2);
    ASSERT_TRUE(erc7730_program_display_feed(
        &reader, 0, p.data() + sectionOffset(p, 7) + 5, payload));
    EXPECT_LT(reader.intent_parts, 2) << (int)opcode;
  }
  const Case cases[] = {
      // a group end that names no group
      {{1,    0,    0,    0,    0xff, 0xff, 0xff, 0xff, 6,    0,    0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 10,   0,    0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
       3,
       {6, 0, UINT16_MAX, UINT16_MAX, UINT16_MAX},
       1},
      // opcode 9
      {{1, 0, 0,    0,    0xff, 0xff, 0xff, 0xff, 9,    0,    0xff, 0xff,
        0, 0, 0xff, 0xff, 10,   0,    0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
       3,
       {9, 0, UINT16_MAX, 0, UINT16_MAX},
       1},
      // a second intent
      {{1,    0,    0,    0,    0xff, 0xff, 0xff, 0xff, 1,    0,    0,    0,
        0xff, 0xff, 0xff, 0xff, 10,   0,    0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
       3,
       {1, 0, 0, UINT16_MAX, UINT16_MAX},
       1},
      // a field before the intent
      {{4, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff},
       2,
       {4, 0, 0, 0, UINT16_MAX},
       0},
      // an end with no intent
      {{10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
       1,
       {10, 0, UINT16_MAX, UINT16_MAX, UINT16_MAX},
       0},
  };
  for (const auto& c : cases) {
    const auto p = replaceTable(rawFieldProgram(path), 7, c.display, c.count);
    EXPECT_EQ(feedAll(envelope(p), 7), ERC7730_CATALOG_BAD_PROGRAM)
        << (int)c.refused.opcode << "@" << c.pc;
    EXPECT_FALSE(erc7730_cap_display(&c.refused, c.pc))
        << (int)c.refused.opcode << "@" << c.pc;
  }
  // A table that does not end in an end instruction. The runtime leaves the
  // review only at an end, so it would step past the last instruction, where
  // the replay reader has nothing to select.
  const std::vector<std::vector<uint8_t>> unterminated = {
      {1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff},  // intent
      {1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,   // intent
       4, 0, 0, 0, 0, 0, 0xff, 0xff},        // field
  };
  for (const auto& display : unterminated) {
    const uint16_t count = (uint16_t)(display.size() / 8u);
    const auto p = replaceTable(rawFieldProgram(path), 7, display, count);
    EXPECT_EQ(feedAll(envelope(p), 7), ERC7730_CATALOG_BAD_PROGRAM) << count;
    Erc7730ProgramDisplay reader{};
    const size_t payload = 2u + display.size();
    erc7730_program_display_begin(&reader, payload, count);
    EXPECT_FALSE(erc7730_program_display_feed(
        &reader, 0, p.data() + sectionOffset(p, 7) + 5, payload))
        << count;
  }
  // A field may carry an "optional" condition, which only ever shows it.
  const Erc7730DisplayInstruction conditional = {4, 0, 0, 0, 0};
  EXPECT_TRUE(erc7730_cap_display(&conditional, 1));
  // A plain group around the field is executable.
  const std::vector<uint8_t> group = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      5,  0, 0xff, 0xff, 0xff, 0xff, 0,    3,     //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      6,  0, 0,    1,    0xff, 0xff, 0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  auto grouped = replaceTable(rawFieldProgram(path), 7, group, 5);
  grouped[sectionOffset(grouped, 9) + 5 + 18] = 1;  // declared display depth
  EXPECT_EQ(feedAll(envelope(grouped), 7), ERC7730_CATALOG_UNTRUSTED);
}

TEST(Erc7730Catalog, PreloadRefusesFormatterKindsTheRuntimeCannotRun) {
  const std::vector<uint8_t> path = {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0};
  Erc7730Formatter formatter = {};
  formatter.argument_count = 1;
  formatter.arguments[0] = {1, 1, 0};
  formatter.kind = 1;
  EXPECT_TRUE(erc7730_cap_formatter(&formatter));
  for (uint8_t kind = 2; kind <= 15; kind++) {
    // A lone uint256 value runs as amount, date (a timestamp) or duration.
    // tokenAmount, nftName, unit and enum lack a required argument,
    // addressName needs an address, solanaAddress (15) needs a bytes32, and
    // kinds 9 and 11-14 never run.
    const bool runs = kind == 2 || kind == 5 || kind == 6;
    auto p =
        replaceTable(rawFieldProgram(path), 6, {kind, 0, 1, 1, 1, 0, 0}, 1);
    EXPECT_EQ(feedAll(envelope(p), 7),
              runs ? ERC7730_CATALOG_UNTRUSTED : ERC7730_CATALOG_BAD_PROGRAM)
        << (int)kind;
    formatter.kind = kind;
    EXPECT_EQ(erc7730_cap_formatter(&formatter),
              runs || kind == 10 || kind == 15)
        << (int)kind;
  }
  // raw with a second, signer-supplied operand is not raw.
  formatter.kind = 1;
  formatter.argument_count = 2;
  formatter.arguments[1] = {9, 3, 0};
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
  formatter.argument_count = 0;
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
}

TEST(Erc7730Catalog, SolanaAddressFormatterAcceptsOnlyAFixedBytesValue) {
  // Kind 15 shows a bytes32 as base58. The verifier knows a value's ABI leaf
  // kind (the width is checked when the value arrives), so it must accept
  // bytesN and nothing else, and no argument other than the value.
  EXPECT_TRUE(erc7730_cap_value(15, 1, ERC7730_CLASS_FIXED_BYTES));
  const uint8_t others[] = {ERC7730_CLASS_NONE,      ERC7730_CLASS_UINT,
                            ERC7730_CLASS_INT,       ERC7730_CLASS_ADDRESS,
                            ERC7730_CLASS_BOOL,      ERC7730_CLASS_BYTES,
                            ERC7730_CLASS_STRING,    ERC7730_CLASS_STRING_REF,
                            ERC7730_CLASS_UINT_SMALL};
  for (uint8_t cls : others)
    EXPECT_FALSE(erc7730_cap_value(15, 1, cls)) << (int)cls;
  for (uint8_t role = 2; role <= 23; role++)
    EXPECT_FALSE(erc7730_cap_value(15, role, ERC7730_CLASS_FIXED_BYTES))
        << (int)role;
  EXPECT_EQ(erc7730_cap_formatter_flags(15), 0u);
  EXPECT_EQ(erc7730_cap_formatter_roles(15), 2u);  // role 1 only
  // No other kind reads a fixed-bytes value as an address or an amount.
  for (uint8_t kind : {2, 3, 4, 5, 6, 7, 8, 10, 13})
    EXPECT_FALSE(erc7730_cap_value(kind, 1, ERC7730_CLASS_FIXED_BYTES))
        << (int)kind;
  EXPECT_TRUE(erc7730_cap_value(1, 1, ERC7730_CLASS_FIXED_BYTES));  // raw
  // A signer constant never stands in for the value.
  Erc7730Formatter formatter = {};
  formatter.kind = 15;
  formatter.argument_count = 1;
  formatter.arguments[0] = {1, 1, 0};
  EXPECT_TRUE(erc7730_cap_formatter(&formatter));
  formatter.arguments[0] = {1, 3, 0};  // a program string, not a path
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
  formatter.kind = 17;  // the next free kind does not exist
  formatter.arguments[0] = {1, 1, 0};
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
}

/* Kind 16 (alpha): a packed Uniswap V3 path, shown token by token. Only a
 * bytes value, only role 1, no flags. tokenAmount may name its token as an
 * end of such a path (the last under V3_PATH_LAST). */
TEST(Erc7730Catalog, UniswapV3PathFormatterAcceptsOnlyABytesValue) {
  EXPECT_TRUE(erc7730_cap_value(16, 1, ERC7730_CLASS_BYTES));
  for (uint8_t cls :
       {ERC7730_CLASS_UINT, ERC7730_CLASS_INT, ERC7730_CLASS_ADDRESS,
        ERC7730_CLASS_BOOL, ERC7730_CLASS_FIXED_BYTES, ERC7730_CLASS_STRING,
        ERC7730_CLASS_STRING_REF, ERC7730_CLASS_UINT_SMALL})
    EXPECT_FALSE(erc7730_cap_value(16, 1, cls)) << (int)cls;
  for (uint8_t role = 2; role <= 23; role++)
    EXPECT_FALSE(erc7730_cap_value(16, role, ERC7730_CLASS_BYTES)) << (int)role;
  EXPECT_EQ(erc7730_cap_formatter_flags(16), 0u);
  EXPECT_EQ(erc7730_cap_formatter_roles(16), 2u);  // role 1 only
  Erc7730Formatter formatter = {};
  formatter.kind = 16;
  formatter.argument_count = 1;
  formatter.arguments[0] = {1, 1, 0};
  EXPECT_TRUE(erc7730_cap_formatter(&formatter));
  formatter.arguments[0] = {1, 2, 0};  // a literal, not a path
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
  formatter.arguments[0] = {1, 1, 0};
  formatter.flags = ERC7730_FORMATTER_FLAG_V3_PATH_LAST;
  EXPECT_FALSE(erc7730_cap_formatter(&formatter));
  // tokenAmount: the token may be a bytes path; V3_PATH_LAST picks its end.
  EXPECT_TRUE(erc7730_cap_value(3, 2, ERC7730_CLASS_BYTES));
  EXPECT_EQ(
      erc7730_cap_formatter_flags(3) & ERC7730_FORMATTER_FLAG_V3_PATH_LAST,
      ERC7730_FORMATTER_FLAG_V3_PATH_LAST);
  EXPECT_FALSE(erc7730_cap_value(3, 1, ERC7730_CLASS_BYTES));
  EXPECT_FALSE(erc7730_cap_value(10, 1, ERC7730_CLASS_BYTES));
}

TEST(Erc7730Catalog, PreloadWalksEveryPathAgainstTheAbi) {
  // (uint256 a, uint256[3] b, address[] c, (bool) d)
  const std::vector<uint8_t> nodes = {
      8, 0, 0, 0, 1, 0, 4, 0,    0,     // 0 root
      1, 1, 0, 0, 0, 0, 0, 0,    0,     // 1 a
      9, 0, 0, 0, 5, 0, 1, 0,    3,     // 2 b: uint256[3]
      9, 0, 0, 0, 6, 0, 1, 0xff, 0xff,  // 3 c: address[]
      8, 0, 0, 0, 7, 0, 1, 0,    0,     // 4 d: (bool)
      1, 1, 0, 0, 0, 0, 0, 0,    0,     // 5 b[i]
      3, 0, 0, 0, 0, 0, 0, 0,    0,     // 6 c[i]
      4, 0, 0, 0, 0, 0, 0, 0,    0,     // 7 d.0
  };
  auto step = [](int32_t index) {
    return std::vector<uint8_t>{
        1, (uint8_t)((uint32_t)index >> 24), (uint8_t)((uint32_t)index >> 16),
        (uint8_t)((uint32_t)index >> 8), (uint8_t)index};
  };
  struct Case {
    std::vector<int32_t> steps;
    bool executable;
  };
  const Case cases[] = {
      {{0}, true},        {{4}, false},    {{-1}, false},    {{0, 0}, false},
      {{1}, false},       {{1, 2}, true},  {{1, 3}, false},  {{1, -3}, true},
      {{1, -4}, false},   {{2, 63}, true}, {{2, 64}, false}, {{2, -64}, true},
      {{2, -65}, false},  {{3}, false},    {{3, 0}, true},   {{3, 1}, false},
      {{3, 0, 0}, false},
  };
  for (const auto& c : cases) {
    std::vector<uint8_t> path = {1, (uint8_t)c.steps.size(), 0xff, 0xff};
    for (int32_t index : c.steps) {
      const auto encoded = step(index);
      path.insert(path.end(), encoded.begin(), encoded.end());
    }
    const auto p = withAbi(rawFieldProgram(path), nodes, 3);
    EXPECT_EQ(feedAll(envelope(p), 5), c.executable
                                           ? ERC7730_CATALOG_UNTRUSTED
                                           : ERC7730_CATALOG_BAD_PROGRAM)
        << c.steps.size() << ":" << c.steps[0];
  }

  // The argumentless root has no member to read.
  const auto p = withAbi(rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}),
                         {8, 0, 0, 0, 0, 0, 0, 0, 0}, 1);
  EXPECT_EQ(feedAll(envelope(p), 5), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, RuntimePathPredicateMatchesTheTable) {
  Erc7730Path path = {};
  path.source = 1;
  path.step_count = 1;
  path.steps[0].opcode = 1;
  EXPECT_TRUE(erc7730_cap_path(&path));
  path.steps[0].opcode = 2;
  EXPECT_TRUE(erc7730_cap_path(&path));
  path.steps[0].opcode = 3;
  EXPECT_FALSE(erc7730_cap_path(&path));
  // Every step is an index, so only the step count tells these two apart.
  for (uint8_t i = 0; i < ERC7730_ABI_MAX_DEPTH; i++) path.steps[i].opcode = 1;
  path.step_count = ERC7730_ABI_MAX_DEPTH - 1u;
  EXPECT_TRUE(erc7730_cap_path(&path));
  path.step_count = ERC7730_ABI_MAX_DEPTH;
  EXPECT_FALSE(erc7730_cap_path(&path));
  path.step_count = 0;
  EXPECT_FALSE(erc7730_cap_path(&path));
  path.step_count = 1;
  path.source = 3;
  EXPECT_FALSE(erc7730_cap_path(&path));
}

namespace {

// f(address token, uint256 amount) with value paths 0 = token, 1 = amount,
// 2 = literal 0 and 3 = @.to, plus `literals` and one formatter.
std::vector<uint8_t> tokenProgram(const std::vector<uint8_t>& formatter,
                                  const std::vector<uint8_t>& literals = {},
                                  uint16_t literal_count = 0) {
  const std::vector<uint8_t> paths = {
      1, 1, 0xff, 0xff, 1, 0, 0, 0, 0,  // token
      1, 1, 0xff, 0xff, 1, 0, 0, 0, 1,  // amount
      3, 0, 0,    0,                    // literal 0
      2, 0, 0,    2,                    // @.to
  };
  auto p = withAbi(rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}),
                   {8, 0, 0, 0, 1, 0, 2, 0, 0,   // (address, uint256)
                    3, 0, 0, 0, 0, 0, 0, 0, 0,   //
                    1, 1, 0, 0, 0, 0, 0, 0, 0},  //
                   2);
  p = replaceTable(p, 3, paths, 4);
  if (literal_count) p = programWithTableFrom(p, 4, literals, literal_count);
  return replaceTable(p, 6, formatter, 1);
}

}  // namespace

// 7.17: ERC-721 approve(to, tokenId) shares approve()'s selector. The identity
// says when a definition shows argument 1 (after a one-word argument 0) only
// as an nftName token id, so the allowance policy does not call it UNLIMITED.
TEST(Erc7730Catalog, IdentityNotesASecondWordShownOnlyAsATokenId) {
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "NFT signer");
  const struct {
    std::vector<uint8_t> formatters;
    uint16_t count;
    bool token_id;
  } cases[] = {
      {{4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 0}, 1, true},   // nftName([1], [0])
      {{4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 3}, 1, true},   // collection @.to
      {{3, 0, 2, 1, 1, 0, 1, 2, 1, 0, 0}, 1, false},  // tokenAmount of [1]
      {{1, 0, 1, 1, 1, 0, 1}, 1, false},              // raw [1]
      {{1, 0, 1, 1, 1, 0, 0}, 1, false},              // [1] not shown at all
      {{1, 0, 1, 1, 1, 0, 0,                          // displayed raw address
        4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 0},             // unused NFT formatter
       2,
       false},
      {{4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 0,  // nftName and raw [1]
        1, 0, 1, 1, 1, 0, 1},
       2,
       false},
  };
  for (const auto& c : cases) {
    SCOPED_TRACE(c.formatters.size());
    auto p = replaceTable(tokenProgram({1, 0, 1, 1, 1, 0, 0}), 6, c.formatters,
                          c.count);
    Erc7730CatalogIdentity identity{};
    ASSERT_EQ(feedIdentity(signedEnvelope(fixture, p), &identity),
              ERC7730_CATALOG_COMPLETE);
    EXPECT_EQ(identity.second_word_token_id, c.token_id);
  }
}

// Phase A: arguments of tokenAmount and addressName, from container and
// literal values. Every
// argument is type-checked at preload against the class the runtime needs, so
// a mistyped program is refused before the first screen. Each refusal below
// has an accepted neighbour differing only in the offending byte.
TEST(Erc7730Catalog, PreloadTypeChecksTokenAmountArguments) {
  auto result = [](const std::vector<uint8_t>& formatter,
                   const std::vector<uint8_t>& literals = {},
                   uint16_t count = 0) {
    return feedAll(envelope(tokenProgram(formatter, literals, count)), 11);
  };
  // value = amount, token = token argument
  EXPECT_EQ(result({3, 0, 2, 1, 1, 0, 1, 2, 1, 0, 0}),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(result({3, 0, 2, 1, 1, 0, 0, 2, 1, 0, 1}),
            ERC7730_CATALOG_BAD_PROGRAM);  // swapped types
  EXPECT_EQ(result({3, 0, 1, 1, 1, 0, 1}),
            ERC7730_CATALOG_BAD_PROGRAM);  // no token
  // token = @.to
  EXPECT_EQ(result({3, 0, 2, 1, 1, 0, 1, 2, 1, 0, 3}),
            ERC7730_CATALOG_UNTRUSTED);
  // token = literal address; a literal integer is not a token
  const std::vector<uint8_t> address(20, 0x11);
  std::vector<uint8_t> address_literal = {5, 0, 20};
  address_literal.insert(address_literal.end(), address.begin(), address.end());
  EXPECT_EQ(result({3, 0, 2, 1, 1, 0, 1, 2, 1, 0, 2}, address_literal, 1),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(result({3, 0, 2, 1, 1, 0, 1, 2, 1, 0, 2}, {1, 0, 1, 7}, 1),
            ERC7730_CATALOG_BAD_PROGRAM);

  // threshold (role 7) is a literal integer; message (role 8) a string
  auto literals = address_literal;
  literals.insert(literals.end(), {1, 0, 1, 9});  // literal 1 = 9
  EXPECT_EQ(result({3, 0, 4, 1, 1, 0, 1, 2, 1, 0, 0, 7, 2, 0, 1, 8, 3, 0, 0},
                   literals, 2),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(result({3, 0, 4, 1, 1, 0, 1, 2, 1, 0, 0, 7, 2, 0, 0, 8, 3, 0, 0},
                   literals, 2),
            ERC7730_CATALOG_BAD_PROGRAM);  // threshold is an address

  // native aliases (role 22): a set of at most ERC7730_CAP_ALIAS_SET_MAX
  auto aliasSet = [&](uint16_t members) {
    std::vector<uint8_t> out;
    for (uint16_t i = 0; i < members; i++)
      out.insert(out.end(), address_literal.begin(), address_literal.end());
    out.insert(out.end(),
               {9, 0, (uint8_t)(2 + 2 * members), 0, (uint8_t)members});
    for (uint16_t i = 0; i < members; i++)
      out.insert(out.end(), {0, (uint8_t)i});
    return out;
  };
  for (uint16_t members : {(uint16_t)ERC7730_CAP_ALIAS_SET_MAX,
                           (uint16_t)(ERC7730_CAP_ALIAS_SET_MAX + 1)}) {
    EXPECT_EQ(
        result({3, 0, 3, 1, 1, 0, 1, 2, 1, 0, 0, 22, 2, 0, (uint8_t)members},
               aliasSet(members), (uint16_t)(members + 1)),
        members <= ERC7730_CAP_ALIAS_SET_MAX ? ERC7730_CATALOG_UNTRUSTED
                                             : ERC7730_CATALOG_BAD_PROGRAM)
        << members;
  }
}

TEST(Erc7730Catalog, PreloadTypeChecksAddressNameAndRawLiterals) {
  EXPECT_EQ(feedAll(envelope(tokenProgram({10, 0, 1, 1, 1, 0, 0})), 9),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(feedAll(envelope(tokenProgram({10, 0, 1, 1, 1, 0, 1})), 9),
            ERC7730_CATALOG_BAD_PROGRAM);  // a uint is not an address
  EXPECT_EQ(feedAll(envelope(tokenProgram({10, 0, 1, 1, 1, 0, 3})), 9),
            ERC7730_CATALOG_UNTRUSTED);  // @.to

  // raw of a signed constant string (literal kind 4 -> string 0)
  EXPECT_EQ(
      feedAll(envelope(tokenProgram({1, 0, 1, 1, 1, 0, 2}, {4, 0, 2, 0, 0}, 1)),
              9),
      ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(
      feedAll(envelope(tokenProgram({1, 0, 1, 1, 1, 0, 2}, {3, 0, 1, 0xaa}, 1)),
              9),
      ERC7730_CATALOG_BAD_PROGRAM);  // raw bytes literals are not executed
}

// Calldata reads @.from, @.to and @.value; typed data only @.to, the domain's
// verifyingContract (7.17).
TEST(Erc7730Catalog, TypedDataHasOnlyTheToContainer) {
  const std::vector<uint8_t> two_paths = {
      1, 1, 0xff, 0xff, 1, 0, 0, 0, 0,  // token
      1, 1, 0xff, 0xff, 1, 0, 0, 0, 1,  // amount
  };
  for (uint8_t container : {1, 2, 3}) {
    auto with_container = two_paths;
    with_container.insert(with_container.end(), {2, 0, 0, container});
    for (uint8_t kind : {(uint8_t)ERC7730_DEFINITION_CALLDATA,
                         (uint8_t)ERC7730_DEFINITION_EIP712}) {
      auto control =
          replaceTable(tokenProgram({10, 0, 1, 1, 1, 0, 0}), 3, two_paths, 2);
      auto p = replaceTable(tokenProgram({10, 0, 1, 1, 1, 0, 0}), 3,
                            with_container, 3);
      control[7] = p[7] = kind;
      EXPECT_EQ(feedAll(envelope(control), 9), ERC7730_CATALOG_UNTRUSTED)
          << (int)kind;
      EXPECT_EQ(feedAll(envelope(p), 9),
                kind == ERC7730_DEFINITION_CALLDATA || container == 2
                    ? ERC7730_CATALOG_UNTRUSTED
                    : ERC7730_CATALOG_BAD_PROGRAM)
          << (int)kind << " " << (int)container;
    }
  }
}

TEST(Erc7730Catalog, DisplayReaderCountsTheInterpolatedIntentRun) {
  // intent, text, value, text, field, value-after-field, end
  const std::vector<uint8_t> display = {
      0,  7,                                      //
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      2,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      3,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      2,  0, 0,    1,    0xff, 0xff, 0xff, 0xff,  //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      3,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  Erc7730ProgramDisplay reader{};
  erc7730_program_display_begin(&reader, display.size(), 2);
  ASSERT_TRUE(
      erc7730_program_display_feed(&reader, 0, display.data(), display.size()));
  EXPECT_EQ(reader.intent_parts, 3);
}

namespace {

// Replace the string table of `p` (entries must already be sorted).
std::vector<uint8_t> withStrings(std::vector<uint8_t> p,
                                 const std::vector<std::string>& strings) {
  std::vector<uint8_t> payload;
  append16(payload, (uint16_t)strings.size());
  size_t longest = 0;
  for (const auto& value : strings) {
    append16(payload, (uint16_t)value.size());
    payload.insert(payload.end(), value.begin(), value.end());
    longest = std::max(longest, value.size());
  }
  std::vector<uint8_t> encoded;
  section(encoded, 1, payload);
  const size_t old = sectionOffset(p, 1);
  const uint32_t old_payload = ((uint32_t)p[old + 1] << 24) |
                               ((uint32_t)p[old + 2] << 16) |
                               ((uint32_t)p[old + 3] << 8) | p[old + 4];
  p.erase(p.begin() + old, p.begin() + old + 5 + old_payload);
  p.insert(p.begin() + old, encoded.begin(), encoded.end());
  const size_t resource = sectionOffset(p, 9) + 5;
  p[resource] = (uint8_t)(strings.size() >> 8);
  p[resource + 1] = (uint8_t)strings.size();
  p[resource + 20] = (uint8_t)(longest >> 8);
  p[resource + 21] = (uint8_t)longest;
  return p;
}

Erc7730CatalogResult phaseC(const std::vector<uint8_t>& formatter,
                            const std::vector<uint8_t>& literals = {},
                            uint16_t literal_count = 0) {
  // strings: 0 "Test", 1 "blockheight", 2 "kg", 3 "timestamp" (sorted)
  auto p = withStrings(tokenProgram(formatter, literals, literal_count),
                       {"Test", "blockheight", "kg", "timestamp"});
  return feedAll(envelope(p), 13);
}

}  // namespace

// Phase C: every argument of amount, nftName, date, duration, unit and enum
// is type-checked at preload, including the values the runtime interprets:
// a date encoding must be "timestamp" or "blockheight", unit decimals must
// fit a byte, and an enum map is bounded.
TEST(Erc7730Catalog, PreloadTypeChecksPhaseCArguments) {
  // amount: an integer; the fixture's @.to (path 3) is an address.
  EXPECT_EQ(phaseC({2, 0, 1, 1, 1, 0, 1}), ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC({2, 0, 1, 1, 1, 0, 3}), ERC7730_CATALOG_BAD_PROGRAM);
  // nftName: token id, collection address
  EXPECT_EQ(phaseC({4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 0}),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC({4, 0, 2, 1, 1, 0, 1, 3, 1, 0, 1}),
            ERC7730_CATALOG_BAD_PROGRAM);
  // date: the encoding names a date encoding
  EXPECT_EQ(phaseC({5, 0, 2, 1, 1, 0, 1, 9, 3, 0, 3}),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC({5, 0, 2, 1, 1, 0, 1, 9, 3, 0, 1}),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC({5, 0, 2, 1, 1, 0, 1, 9, 3, 0, 2}),
            ERC7730_CATALOG_BAD_PROGRAM);  // "kg"
  // unit: decimals (one byte), base, prefix flag
  const std::vector<uint8_t> unit = {7, 0, 4, 1, 1, 0, 1, 4, 2, 0,
                                     0, 5, 3, 0, 2, 6, 2, 0, 1};
  EXPECT_EQ(phaseC(unit, {1, 0, 1, 18, 6, 0, 1, 1}, 2),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC(unit, {1, 0, 2, 1, 0, 6, 0, 1, 1}, 2),
            ERC7730_CATALOG_BAD_PROGRAM);  // 256 decimals
  // enum: a map of at most ERC7730_CAP_ENUM_MAX entries
  auto enumMap = [](uint16_t entries) {
    std::vector<uint8_t> out;
    for (uint16_t i = 0; i < entries; i++)
      out.insert(out.end(), {1, 0, 1, (uint8_t)(i + 1)});
    out.insert(out.end(),
               {8, 0, (uint8_t)(2 + 4 * entries), 0, (uint8_t)entries});
    for (uint16_t i = 0; i < entries; i++)
      out.insert(out.end(), {0, (uint8_t)i, 0, 0});
    return out;
  };
  for (uint16_t entries :
       {(uint16_t)ERC7730_CAP_ENUM_MAX, (uint16_t)(ERC7730_CAP_ENUM_MAX + 1)}) {
    EXPECT_EQ(phaseC({8, 0, 2, 1, 1, 0, 1, 10, 2, 0, (uint8_t)entries},
                     enumMap(entries), (uint16_t)(entries + 1)),
              entries <= ERC7730_CAP_ENUM_MAX ? ERC7730_CATALOG_UNTRUSTED
                                              : ERC7730_CATALOG_BAD_PROGRAM)
        << entries;
  }
}

namespace {

// f(address[] a, address[] b); paths 0 = a.[] and 1 = b.[]; formatters
// 0 = addressName(a.[]) and 1 = addressName(b.[]); then `display`.
std::vector<uint8_t> iterationProgram(const std::vector<uint8_t>& display,
                                      uint16_t count, uint8_t depth) {
  auto p = withAbi(rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}),
                   {8, 0, 0, 0, 1, 0, 2, 0,    0,     // root
                    9, 0, 0, 0, 3, 0, 1, 0xff, 0xff,  // a: address[]
                    9, 0, 0, 0, 4, 0, 1, 0xff, 0xff,  // b: address[]
                    3, 0, 0, 0, 0, 0, 0, 0,    0,     //
                    3, 0, 0, 0, 0, 0, 0, 0,    0},    //
                   3);
  p = replaceTable(p, 3, {1, 2, 0xff, 0xff, 1, 0, 0, 0, 0, 2,   // a.[]
                          1, 2, 0xff, 0xff, 1, 0, 0, 0, 1, 2},  // b.[]
                   2);
  p = replaceTable(p, 6, {10, 0, 1, 1, 1, 0, 0, 10, 0, 1, 1, 1, 0, 1}, 2);
  p = replaceTable(p, 7, display, count);
  p[sectionOffset(p, 9) + 5 + 17] = 64;  // declares iteration
  p[sectionOffset(p, 9) + 5 + 18] = depth;
  return p;
}

const uint8_t kIntent[] = {1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff};
const uint8_t kEnd[] = {10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

std::vector<uint8_t> displays(
    std::initializer_list<std::vector<uint8_t>> body) {
  std::vector<uint8_t> out(kIntent, kIntent + 8);
  for (const auto& instruction : body)
    out.insert(out.end(), instruction.begin(), instruction.end());
  out.insert(out.end(), kEnd, kEnd + 8);
  return out;
}

}  // namespace

// 7.17: a typed-data definition opts in to the settlement review with header
// flag SETTLEMENT; only then may its fields carry a SETTLE role, one each, on
// a kind that holds the role's value. The identity carries the flag.
TEST(Erc7730Catalog, SettlementRolesNeedTheTypedDataOptIn) {
  const std::vector<uint8_t> begin_a = {7, 0, 0, 0, 0xff, 0xff, 0, 3};
  const std::vector<uint8_t> field_a = {4, 0, 0, 0, 0, 0, 0xff, 0xff};
  const std::vector<uint8_t> end = {8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff};
  const auto program = [&](uint8_t program_flags, uint8_t kind, uint8_t flags) {
    auto p = iterationProgram(displays({begin_a, field_a, end}), 5, 1);
    const uint8_t raw =
        ERC7730_FORMATTER_FLAG_SETTLE_TYPE | ERC7730_FORMATTER_FLAG_SETTLE_ID;
    const uint8_t formatter = flags & raw ? 1 : 10;
    p = replaceTable(
        p, 6, {formatter, flags, 1, 1, 1, 0, 0, 10, 0, 1, 1, 1, 0, 1}, 2);
    p[6] = program_flags;
    p[7] = kind;
    return p;
  };
  const uint8_t typed = ERC7730_DEFINITION_EIP712;
  const uint8_t calldata = ERC7730_DEFINITION_CALLDATA;
  const uint8_t on = ERC7730_PROGRAM_FLAG_SETTLEMENT;
  const uint8_t to = ERC7730_FORMATTER_FLAG_SETTLE_TO;
  const struct {
    uint8_t program_flags, kind, flags;
    Erc7730CatalogResult result;
  } cases[] = {
      {on, typed, 0, ERC7730_CATALOG_UNTRUSTED},
      {on, typed, to, ERC7730_CATALOG_UNTRUSTED},
      {on, typed, to | ERC7730_FORMATTER_FLAG_RECIPIENT,
       ERC7730_CATALOG_UNTRUSTED},
      // A role without the opt-in, two roles, a role the kind cannot hold;
      // 4 is no role (an item is given when it has no recipient).
      {0, typed, to, ERC7730_CATALOG_BAD_PROGRAM},
      {on, typed, 4, ERC7730_CATALOG_BAD_PROGRAM},
      {on, typed, ERC7730_FORMATTER_FLAG_SETTLE_TYPE,
       ERC7730_CATALOG_UNTRUSTED},
      {on, typed, ERC7730_FORMATTER_FLAG_SETTLE_ID, ERC7730_CATALOG_UNTRUSTED},
      {on, typed,
       ERC7730_FORMATTER_FLAG_SETTLE_TYPE | ERC7730_FORMATTER_FLAG_SETTLE_ID,
       ERC7730_CATALOG_BAD_PROGRAM},
      {on, typed, ERC7730_FORMATTER_FLAG_SETTLE_AMOUNT,
       ERC7730_CATALOG_BAD_PROGRAM},
      {on, typed, 0x80, ERC7730_CATALOG_BAD_PROGRAM},
      // Calldata never settles.
      {on, calldata, 0, ERC7730_CATALOG_BAD_PROGRAM},
      {0, calldata, to, ERC7730_CATALOG_BAD_PROGRAM},
  };
  for (const auto& c : cases) {
    EXPECT_EQ(feedAll(envelope(program(c.program_flags, c.kind, c.flags)), 11),
              c.result)
        << (int)c.program_flags << " " << (int)c.kind << " " << (int)c.flags;
  }
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Settle signer");
  for (uint8_t flags : {(uint8_t)0, on}) {
    Erc7730CatalogIdentity identity{};
    ASSERT_EQ(feedIdentity(signedEnvelope(fixture, program(flags, typed, 0)),
                           &identity),
              ERC7730_CATALOG_COMPLETE);
    EXPECT_EQ(identity.settlement, flags != 0);
  }
}

// 7.17: a certified definition of Seaport's OrderComponents must opt in to
// the settlement review. Without it a drainer order (an NFT for 1 wei to a
// stranger) reads as calm as a real listing under "Verified by KeepKey".
TEST(Erc7730Catalog, CertifiedSeaportOrderNeedsTheSettlementReview) {
  static const char type[] =
      "OrderComponents(address offerer,address zone,OfferItem[] offer,"
      "ConsiderationItem[] consideration,uint8 orderType,uint256 startTime,"
      "uint256 endTime,bytes32 zoneHash,uint256 salt,bytes32 "
      "conduitKey,uint256 counter)"
      "ConsiderationItem(uint8 itemType,address token,uint256 "
      "identifierOrCriteria,"
      "uint256 startAmount,uint256 endAmount,address recipient)"
      "OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,"
      "uint256 startAmount,uint256 endAmount)";
  uint8_t seaport[32];
  keccak_256(reinterpret_cast<const uint8_t*>(type), sizeof(type) - 1, seaport);
  const auto typed = [](const uint8_t* type_hash, uint8_t flags) {
    auto p = minimalProgram();
    p[6] = flags;
    p[7] = ERC7730_DEFINITION_EIP712;
    std::copy(type_hash, type_hash + 32, p.begin() + 38);
    return p;
  };
  uint8_t other[32];
  memcpy(other, seaport, 32);
  other[31] ^= 1;
  const uint8_t on = ERC7730_PROGRAM_FLAG_SETTLEMENT;
  {
    CertifiedFixture fixture;
    makeCertifiedFixture(&fixture);
    TestRoot root(fixture.root_pubkey);
    const auto cert = rootCert(fixture.root_key, fixture.delegate.pubkey);
    const struct {
      const uint8_t* type_hash;
      uint8_t flags;
      Erc7730CatalogResult result;
    } cases[] = {
        {seaport, 0, ERC7730_CATALOG_BAD_PROGRAM},
        {seaport, on, ERC7730_CATALOG_COMPLETE},
        {other, 0, ERC7730_CATALOG_COMPLETE},
    };
    for (const auto& c : cases) {
      Erc7730CatalogIdentity identity{};
      EXPECT_EQ(feedIdentity(certifiedEnvelope(
                                 fixture, typed(c.type_hash, c.flags), cert),
                             &identity),
                c.result)
          << (int)c.flags << " " << (c.type_hash == seaport);
      if (c.result == ERC7730_CATALOG_COMPLETE)
        EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_KEEPKEY);
    }
  }
  // The runtime tier is the host's own signer, shown as not verified: not
  // bound.
  SignedFixture fixture;
  loadRuntimeSigner(&fixture, "Seaport signer");
  Erc7730CatalogIdentity identity{};
  EXPECT_EQ(feedIdentity(signedEnvelope(fixture, typed(seaport, 0)), &identity),
            ERC7730_CATALOG_COMPLETE);
  EXPECT_EQ(identity.tier, (uint8_t)METADATA_TIER_RUNTIME);
}

// Block 6 p1.2: a SETTLE role reads every element of an array. A definition
// that marked Seaport's offer.[0] alone would list the first item given and
// leave the others out of "You give:"; it is refused at preload.
TEST(Erc7730Catalog, ReviewB6SettlementRolesReadEveryElement) {
  const std::vector<uint8_t> field_a = {4, 0, 0, 0, 0, 0, 0xff, 0xff};
  const std::vector<uint8_t> begin_a = {7, 0, 0, 0, 0xff, 0xff, 0, 3};
  const std::vector<uint8_t> end = {8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff};
  const uint8_t to = ERC7730_FORMATTER_FLAG_SETTLE_TO;
  for (uint8_t flags : {(uint8_t)0, to}) {
    SCOPED_TRACE((int)flags);
    // a.[0]: one element picked, shown outside any iteration.
    auto p = iterationProgram(displays({field_a}), 3, 0);
    p = replaceTable(p, 3,
                     {1, 2, 0xff, 0xff, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0,  // a.[0]
                      1, 2, 0xff, 0xff, 1, 0, 0, 0, 1, 2},             // b.[]
                     2);
    p = replaceTable(p, 6, {10, flags, 1, 1, 1, 0, 0, 10, 0, 1, 1, 1, 0, 1}, 2);
    p[6] = ERC7730_PROGRAM_FLAG_SETTLEMENT;
    p[7] = ERC7730_DEFINITION_EIP712;
    EXPECT_EQ(feedAll(envelope(p), 11),
              flags ? ERC7730_CATALOG_BAD_PROGRAM : ERC7730_CATALOG_UNTRUSTED);
    // Control: a.[], every element, in an iteration.
    p = iterationProgram(displays({begin_a, field_a, end}), 5, 1);
    p = replaceTable(p, 6, {10, flags, 1, 1, 1, 0, 0, 10, 0, 1, 1, 1, 0, 1}, 2);
    p[6] = ERC7730_PROGRAM_FLAG_SETTLEMENT;
    p[7] = ERC7730_DEFINITION_EIP712;
    EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
  }
}

// Phase D: an iteration walks one array, reached through tuples only, in a
// calldata or (7.17) typed-data definition; every field inside reads that
// array, and a field that iterates appears only inside an iteration.
TEST(Erc7730Catalog, PreloadChecksIterationAgainstTheArrayItWalks) {
  const std::vector<uint8_t> begin_a = {7, 0, 0, 0, 0xff, 0xff, 0, 3};
  const std::vector<uint8_t> field_a = {4, 0, 0, 0, 0, 0, 0xff, 0xff};
  const std::vector<uint8_t> field_b = {4, 0, 0, 0, 0, 1, 0xff, 0xff};
  const std::vector<uint8_t> end = {8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff};
  auto p = iterationProgram(displays({begin_a, field_a, end}), 5, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
  // 7.17: typed data iterates too (Seaport's offer[] and consideration[]),
  // under the same rules.
  p[7] = ERC7730_DEFINITION_EIP712;
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_UNTRUSTED);
  p = iterationProgram(displays({begin_a, field_b, end}), 5, 1);
  p[7] = ERC7730_DEFINITION_EIP712;
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  p = iterationProgram(displays({field_a}), 3, 0);
  p[7] = ERC7730_DEFINITION_EIP712;
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // A field inside that reads another array.
  p = iterationProgram(displays({begin_a, field_b, end}), 5, 1);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // A scalar value inside an iteration cannot be repeated for every item.
  const std::vector<uint8_t> scalar_field = {4, 0, 0, 0, 0, 2, 0xff, 0xff};
  p = iterationProgram(displays({begin_a, scalar_field, end}), 5, 1);
  p = replaceTable(p, 3, {1,    2,    0xff, 0xff, 1, 0, 0, 0, 0, 2, 1, 2,
                          0xff, 0xff, 1,    0,    0, 0, 1, 2, 2, 0, 0, 2},
                   3);
  p = replaceTable(
      p, 6, {10, 0, 1, 1, 1, 0, 0, 10, 0, 1, 1, 1, 0, 1, 10, 0, 1, 1, 1, 0, 2},
      3);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // An iterating field outside any iteration.
  p = iterationProgram(displays({field_a}), 3, 0);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // An iteration inside an iteration.
  p = iterationProgram(displays({{7, 0, 0, 0, 0xff, 0xff, 0, 5},
                                 {7, 0, 0, 1, 0xff, 0xff, 0, 4},
                                 field_b,
                                 {8, 0, 0, 2, 0xff, 0xff, 0xff, 0xff},
                                 {8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff}}),
                       7, 2);
  EXPECT_EQ(feedAll(envelope(p), 11), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, DisplayFramesPreservePathClasses) {
  const std::vector<uint8_t> begin_a = {7, 0, 0, 0, 0xff, 0xff, 0, 3};
  const std::vector<uint8_t> field_a = {4, 0, 0, 0, 0, 0, 0xff, 0xff};
  const std::vector<uint8_t> end = {8, 0, 0, 1, 0xff, 0xff, 0xff, 0xff};
  const auto program =
      iterationProgram(displays({begin_a, field_a, end}), 5, 1);
  const auto signed_envelope = envelope(program);
  const auto id = digest(signed_envelope);
  Erc7730CatalogVerifier verifier;
  Erc7730CatalogIdentity identity = {};
  erc7730_catalog_begin(&verifier, id.data(), signed_envelope.size());
  const size_t before_begin = 10u + sectionOffset(program, 7) + 5u + 2u + 8u;
  ASSERT_EQ(erc7730_catalog_feed(&verifier, 0, signed_envelope.data(),
                                 before_begin, &identity),
            ERC7730_CATALOG_MORE);
  uint8_t classes[5];
  memcpy(classes, verifier.signature, sizeof(classes));
  ASSERT_EQ(erc7730_catalog_feed(&verifier, before_begin,
                                 signed_envelope.data() + before_begin,
                                 begin_a.size(), &identity),
            ERC7730_CATALOG_MORE);
  EXPECT_EQ(memcmp(classes, verifier.signature, sizeof(classes)), 0);
  erc7730_catalog_abort(&verifier);
}

TEST(Erc7730Catalog, IterationPathsReachTheirArrayThroughTuplesOnly) {
  // (address[] x)[2] items: items.[1].x.[] indexes an array before iterating.
  const std::vector<uint8_t> nodes = {
      8, 0, 0, 0, 1, 0, 1, 0,    0,     // root
      9, 0, 0, 0, 2, 0, 1, 0,    2,     // items: (..)[2]
      8, 0, 0, 0, 3, 0, 1, 0,    0,     // (address[] x)
      9, 0, 0, 0, 4, 0, 1, 0xff, 0xff,  // x
      3, 0, 0, 0, 0, 0, 0, 0,    0};    // address
  auto indexed = withAbi(programWithPaths({1, 4, 0xff, 0xff, 1, 0, 0, 0, 0, 1,
                                           0, 0, 0,    1,    1, 0, 0, 0, 0, 2},
                                          1),
                         nodes, 5);
  EXPECT_EQ(feedAll(envelope(indexed), 11), ERC7730_CATALOG_BAD_PROGRAM);
  // items.[].x.[0]: iterating the outer array, then indexing, is fine.
  auto outer = withAbi(programWithPaths({1, 4, 0xff, 0xff, 1, 0, 0, 0, 0, 2,
                                         1, 0, 0,    0,    0, 1, 0, 0, 0, 0},
                                        1),
                       nodes, 5);
  EXPECT_EQ(feedAll(envelope(outer), 11), ERC7730_CATALOG_UNTRUSTED);
}

// Audit remediation (Phases 0-E): shapes that preloaded and then failed
// mid-review, or took a fact from the wrong source, are now decided at
// preload. Each refusal sits next to its accepted neighbour.
TEST(Erc7730Catalog, OnlyARawFieldShowsASignerConstant) {
  // A formatter shows a value the device decodes. amount(literal) of one or
  // two bytes is refused; amount(the uint256 argument) and raw(literal) run.
  for (const auto& literal : std::vector<std::vector<uint8_t>>{
           {1, 0, 1, 0x05}, {1, 0, 2, 0x03, 0xe8}}) {
    EXPECT_EQ(
        feedAll(envelope(tokenProgram({2, 0, 1, 1, 1, 0, 2}, literal, 1)), 9),
        ERC7730_CATALOG_BAD_PROGRAM)
        << literal.size();
    EXPECT_EQ(
        feedAll(envelope(tokenProgram({1, 0, 1, 1, 1, 0, 2}, literal, 1)), 9),
        ERC7730_CATALOG_UNTRUSTED)
        << literal.size();
  }
  EXPECT_EQ(feedAll(envelope(tokenProgram({2, 0, 1, 1, 1, 0, 1})), 9),
            ERC7730_CATALOG_UNTRUSTED);
}

TEST(Erc7730Catalog, AnEnumMapsADecodedValueNeverAConstant) {
  // literal 0 = 256 (the constant, also the map's key); literal 1 = a
  // one-entry map. Path 2 is literal 0, path 1 the uint256 argument. Two
  // bytes give the constant the class of a decoded uint256, so only the
  // signer-constant rule tells the two programs apart.
  const std::vector<uint8_t> literals = {1, 0, 2, 1, 0,  //
                                         8, 0, 6, 0, 1, 0, 0, 0, 0};
  EXPECT_EQ(feedAll(envelope(tokenProgram({8, 0, 2, 1, 1, 0, 1, 10, 2, 0, 1},
                                          literals, 2)),
                    11),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(feedAll(envelope(tokenProgram({8, 0, 2, 1, 1, 0, 2, 10, 2, 0, 1},
                                          literals, 2)),
                    11),
            ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, SignerTextAndDecimalsFitTheScreenAtPreload) {
  const std::string fits(ERC7730_CAP_SIGNER_TEXT_MAX, 'L');
  const std::string long_text(ERC7730_CAP_SIGNER_TEXT_MAX + 1u, 'L');
  // A field label (string 0 of rawFieldProgram's display).
  const std::vector<uint8_t> path = {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0};
  EXPECT_EQ(feedAll(envelope(withStrings(rawFieldProgram(path), {fits})), 9),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(
      feedAll(envelope(withStrings(rawFieldProgram(path), {long_text})), 9),
      ERC7730_CATALOG_BAD_PROGRAM);
  // unit decimals 77 runs; 78 is refused.
  const std::vector<uint8_t> unit = {7, 0, 4, 1, 1, 0, 1, 4, 2, 0,
                                     0, 5, 3, 0, 2, 6, 2, 0, 1};
  EXPECT_EQ(phaseC(unit, {1, 0, 1, 77, 6, 0, 1, 1}, 2),
            ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(phaseC(unit, {1, 0, 1, 78, 6, 0, 1, 1}, 2),
            ERC7730_CATALOG_BAD_PROGRAM);
  // Signer text inside a value's screen: a unit base, a threshold message
  // and an enum label. String 2 is the text under test; strings sort, and
  // "k..." falls between "blockheight" and "timestamp".
  const std::string fits_k(ERC7730_CAP_SIGNER_TEXT_MAX, 'k');
  const std::string long_k(ERC7730_CAP_SIGNER_TEXT_MAX + 1u, 'k');
  auto signerText = [](const std::vector<uint8_t>& formatter,
                       const std::vector<uint8_t>& literals, uint16_t count,
                       const std::string& text) {
    return feedAll(
        envelope(withStrings(tokenProgram(formatter, literals, count),
                             {"Test", "blockheight", text, "timestamp"})),
        13);
  };
  const std::vector<uint8_t> threshold = {3, 0, 4, 1, 1, 0, 1, 2, 1, 0,
                                          0, 7, 2, 0, 0, 8, 3, 0, 2};
  const std::vector<uint8_t> enumeration = {8, 0, 2, 1, 1, 0, 1, 10, 2, 0, 1};
  const std::vector<uint8_t> label_map = {1, 0, 1, 1,  //
                                          8, 0, 6, 0, 1, 0, 0, 0, 2};
  for (const auto& text : {fits_k, long_k}) {
    const auto expected = text.size() <= ERC7730_CAP_SIGNER_TEXT_MAX
                              ? ERC7730_CATALOG_UNTRUSTED
                              : ERC7730_CATALOG_BAD_PROGRAM;
    EXPECT_EQ(signerText(unit, {1, 0, 1, 18, 6, 0, 1, 1}, 2, text), expected)
        << "unit base " << text.size();
    EXPECT_EQ(signerText(threshold, {1, 0, 1, 5}, 1, text), expected)
        << "threshold message " << text.size();
    EXPECT_EQ(signerText(enumeration, label_map, 2, text), expected)
        << "enum label " << text.size();
  }
}

namespace {

// f(address to, bytes data): paths 0 = to, 1 = data, 2 = literal 0, 3 = @.to.
std::vector<uint8_t> embeddedProgram(const std::vector<uint8_t>& formatter,
                                     const std::vector<uint8_t>& display = {},
                                     uint16_t display_count = 0) {
  auto p = withAbi(rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}),
                   {8, 0, 0, 0, 1, 0, 2, 0, 0,   // (address, bytes)
                    3, 0, 0, 0, 0, 0, 0, 0, 0,   //
                    6, 0, 0, 0, 0, 0, 0, 0, 0},  //
                   2);
  p = replaceTable(p, 3, {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0,  // to
                          1, 1, 0xff, 0xff, 1, 0, 0, 0, 1,  // data
                          3, 0, 0,    0,                    // literal 0
                          2, 0, 0,    2},                   // @.to
                   4);
  std::vector<uint8_t> address = {5, 0, 20};
  address.resize(23, 0x22);
  p = programWithTableFrom(p, 4, address, 1);
  p = replaceTable(p, 6, formatter, 1);
  if (display_count) p = replaceTable(p, 7, display, display_count);
  return p;
}

}  // namespace

TEST(Erc7730Catalog, EmbeddedCallsTakeTheirCalleeFromCalldata) {
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({13, 0, 2, 1, 1, 0, 1, 15, 1, 0, 0})),
              9),
      ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({13, 0, 2, 1, 1, 0, 1, 15, 1, 0, 3})),
              9),
      ERC7730_CATALOG_UNTRUSTED);  // @.to
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({13, 0, 2, 1, 1, 0, 1, 15, 1, 0, 2})),
              9),
      ERC7730_CATALOG_BAD_PROGRAM);  // a signer constant
  // Nor its authority (role 18, literal 0 is an address). The value (role
  // 17) is checked the same way; the fixture has no numeric literal path.
  EXPECT_EQ(feedAll(envelope(embeddedProgram(
                        {13, 0, 3, 1, 1, 0, 1, 15, 1, 0, 0, 18, 1, 0, 0})),
                    9),
            ERC7730_CATALOG_UNTRUSTED);  // authority from calldata
  EXPECT_EQ(feedAll(envelope(embeddedProgram(
                        {13, 0, 3, 1, 1, 0, 1, 15, 1, 0, 0, 18, 1, 0, 2})),
                    9),
            ERC7730_CATALOG_BAD_PROGRAM);  // a signer constant
  // Typed data never runs embedded calls.
  auto typed = embeddedProgram({13, 0, 2, 1, 1, 0, 1, 15, 1, 0, 0});
  auto typed_paths = replaceTable(
      typed, 3,
      {1, 1, 0xff, 0xff, 1, 0, 0, 0, 0, 1, 1, 0xff, 0xff, 1, 0, 0, 0, 1}, 2);
  typed_paths[7] = ERC7730_DEFINITION_EIP712;
  EXPECT_EQ(feedAll(envelope(typed_paths), 9), ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, AnEmbeddedCallIsNeverAnIntentPart) {
  const std::vector<uint8_t> formatter = {13, 0, 2, 1, 1, 0, 1, 15, 1, 0, 0};
  const std::vector<uint8_t> as_field = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(feedAll(envelope(embeddedProgram(formatter, as_field, 3)), 9),
            ERC7730_CATALOG_UNTRUSTED);
  const std::vector<uint8_t> as_intent = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      3,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(feedAll(envelope(embeddedProgram(formatter, as_intent, 4)), 9),
            ERC7730_CATALOG_BAD_PROGRAM);
}

TEST(Erc7730Catalog, ASignerConstantIsNeverAnIntentValue) {
  // "Intent value i of n" names a value the device decoded. raw(literal 0,
  // a signed address) may be a field but not an intent value; raw(to), read
  // from calldata, may be both.
  const std::vector<uint8_t> as_intent = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      3,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({1, 0, 1, 1, 1, 0, 0}, as_intent, 4)),
              9),
      ERC7730_CATALOG_UNTRUSTED);
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({1, 0, 1, 1, 1, 0, 2}, as_intent, 4)),
              9),
      ERC7730_CATALOG_BAD_PROGRAM);
  const std::vector<uint8_t> as_field = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  //
      4,  0, 0,    0,    0,    0,    0xff, 0xff,  //
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(
      feedAll(envelope(embeddedProgram({1, 0, 1, 1, 1, 0, 2}, as_field, 3)), 9),
      ERC7730_CATALOG_UNTRUSTED);
}

TEST(Erc7730Catalog, GroupFramesPreservePathClasses) {
  const std::vector<uint8_t> group = {
      1,    0,    0,    0,    0xff, 0xff, 0xff, 0xff, 5,    0,
      0xff, 0xff, 0xff, 0xff, 0,    3,    4,    0,    0,    0,
      0,    0,    0xff, 0xff, 6,    0,    0,    1,    0xff, 0xff,
      0xff, 0xff, 10,   0,    0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  auto program = replaceTable(
      rawFieldProgram({1, 1, 0xff, 0xff, 1, 0, 0, 0, 0}), 7, group, 5);
  program[sectionOffset(program, 9) + 5 + 18] = 1;
  const auto signed_envelope = envelope(program);
  const auto id = digest(signed_envelope);
  Erc7730CatalogVerifier verifier;
  Erc7730CatalogIdentity identity = {};
  erc7730_catalog_begin(&verifier, id.data(), signed_envelope.size());
  const size_t before_begin = 10u + sectionOffset(program, 7) + 5u + 2u + 8u;
  ASSERT_EQ(erc7730_catalog_feed(&verifier, 0, signed_envelope.data(),
                                 before_begin, &identity),
            ERC7730_CATALOG_MORE);
  uint8_t classes[5];
  memcpy(classes, verifier.signature, sizeof(classes));
  ASSERT_EQ(
      erc7730_catalog_feed(&verifier, before_begin,
                           signed_envelope.data() + before_begin, 8, &identity),
      ERC7730_CATALOG_MORE);
  EXPECT_EQ(memcmp(classes, verifier.signature, sizeof(classes)), 0);
  erc7730_catalog_abort(&verifier);
}

TEST(Erc7730Catalog, ValidatesNestedGroupControlFlowAndRejectsBadReturns) {
  auto p = minimalProgram();
  const std::vector<uint8_t> display = {
      1,  0, 0,    0,    0xff, 0xff, 0xff, 0xff,  // intent
      5,  0, 0xff, 0xff, 0xff, 0xff, 0,    4,     // outer begin -> pc 4
      5,  0, 0xff, 0xff, 0xff, 0xff, 0,    3,     // inner begin -> pc 3
      6,  0, 0,    2,    0xff, 0xff, 0xff, 0xff,  // inner end -> pc 2
      6,  0, 0,    1,    0xff, 0xff, 0xff, 0xff,  // outer end -> pc 1
      10, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // end
  };
  p = replaceTable(p, 7, display, 6);
  p[sectionOffset(p, 9) + 5 + 18] = 2;
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_UNTRUSTED);

  auto malformed = display;
  malformed[3 * 8 + 3] = 1;  // inner end returns to the outer begin
  p = replaceTable(minimalProgram(), 7, malformed, 6);
  p[sectionOffset(p, 9) + 5 + 18] = 2;
  EXPECT_EQ(feedAll(envelope(p), 17), ERC7730_CATALOG_BAD_PROGRAM);
}

// D-007 through the FSM: what a host sees for a definition on each tier, with
// AdvancedMode on and off. The device signs only after every screen is
// accepted; the run reads the signature frame the host would receive.
bool kkconfirm_preload(int nYes, int nNo);
int kkconfirm_drain(void);
void kkconfirm_capture_start(void);
std::vector<std::string> kkconfirm_capture_finish(void);
bool kkconfirm_readResponse(uint16_t expected, const pb_field_t* fields,
                            void* result);

namespace {

constexpr int kScreenBudget = 12;

struct ScopedWallet {
  std::vector<uint8_t> bytes = std::vector<uint8_t>(FLASH_TOTAL_SIZE, 0xff);
  uint8_t* previous = emulator_flash_base;
  ScopedWallet() {
    emulator_flash_base = bytes.data();
    // The first preload of the process initialises the board, fsm and USB,
    // which resets storage: do it before the wallet is loaded, so a test
    // passes alone as it does after another suite (as HiveScreens::SetUp).
    EXPECT_TRUE(kkconfirm_preload(0, 0));
    storage_init();
    storage_setMnemonic("all all all all all all all all all all all all");
  }
  ~ScopedWallet() {
    fsm_abort_workflows();
    erc7730_catalog_clear_preload();
    signed_metadata_clear_signers();
    storage_reset();
    emulator_flash_base = previous;
  }
};

struct SignRun {
  FailureType code = (FailureType)0;
  std::string message;
  int screens = 0;
  bool signature = false;
  int wire_chunks = 0;
  bool first_request = false;
  std::vector<uint8_t> signed_hash;
  std::vector<std::string> bodies, titles;
};

std::vector<uint8_t> word(uint8_t low) {
  std::vector<uint8_t> w(32, 0);
  w[31] = low;
  return w;
}

// The cache runs at dispatch cleanup, after the original handler unwinds.
// Exercise that path with the normal decode buffer ownership and session gate.
template <typename T, typename Handler>
void signingMessage(bool dispatch, MessageType type, Handler handler,
                    T* message) {
  if (!dispatch) return handler(message);
  auto* buffer = msg_acquire_decode_buffer();
  ASSERT_NE(nullptr, buffer);
  static_assert(sizeof(T) <= MAX_DECODE_SIZE, "oversized test message");
  memcpy(buffer, message, sizeof(T));
  const bool allowed = keepkey_before_message_dispatch(type);
  if (allowed) handler(reinterpret_cast<T*>(buffer));
  keepkey_after_message_dispatch();
  msg_release_decode_buffer();
  EXPECT_TRUE(allowed);
}

void preloadDefinition(const std::vector<uint8_t>& e, bool dispatch) {
  const auto id = digest(e);
  for (size_t offset = 0; offset < e.size();) {
    EthereumClearSignDefinition chunk{};
    chunk.definition_id.size = 32;
    memcpy(chunk.definition_id.bytes, id.data(), 32);
    chunk.offset = (uint32_t)offset;
    chunk.total_length = (uint32_t)e.size();
    chunk.data.size = (pb_size_t)std::min<size_t>(ERC7730_TRANSPORT_CHUNK_MAX,
                                                  e.size() - offset);
    memcpy(chunk.data.bytes, e.data() + offset, chunk.data.size);
    signingMessage(dispatch,
                   MessageType_MessageType_EthereumClearSignDefinition,
                   fsm_msgEthereumClearSignDefinition, &chunk);
    if (fsm_test_lastFailureCode() != 0) break;
    offset += chunk.data.size;
  }
}

// Preloads `e`, then signs a call of its program's selector with
// `args` on `chain`. `tamper_signing_pass` changes one byte the host sends on
// the final, signing pass. `interrupt`, when set, runs once in place of the
// host's answer to the first definition chunk the device asks for. The first
// `accept` pages are approved and the next one is declined.
SignRun signWithDefinition(
    const std::vector<uint8_t>& e, const std::vector<uint8_t>& args,
    uint64_t chain = 1, bool tamper_signing_pass = false, bool dispatch = false,
    std::function<void(const EthereumClearSignDefinitionChunk&)> interrupt = {},
    int accept = kScreenBudget) {
  SignRun run;
  fsm_test_clearLastFailure();
  EXPECT_TRUE(kkconfirm_preload(accept, 0));
  kkconfirm_capture_start();
  const auto id = digest(e);

  preloadDefinition(e, dispatch);

  if (fsm_test_lastFailureCode() == 0) {
    EthereumSignTx tx{};
    const uint32_t path[5] = {0x8000002c, 0x8000003c, 0x80000000, 0, 0};
    memcpy(tx.address_n, path, sizeof(path));
    tx.address_n_count = 5;
    tx.has_chain_id = true;
    tx.chain_id = chain;
    tx.has_nonce = tx.has_gas_price = tx.has_gas_limit = true;
    tx.nonce.size = tx.gas_price.size = tx.gas_limit.size = 1;
    tx.nonce.bytes[0] = 0;
    tx.gas_price.bytes[0] = 1;
    tx.gas_limit.bytes[0] = 0x80;
    tx.has_to = true;
    tx.to.size = 20;
    tx.to.bytes[0] = 0x11;
    tx.has_data_length = tx.has_data_initial_chunk = true;
    tx.data_length = 4 + (uint32_t)args.size();
    tx.data_initial_chunk.size = 4;
    const char magic[] = {'C', '7', '7', '3'};
    const auto program = std::search(e.begin(), e.end(), magic, magic + 4);
    memcpy(tx.data_initial_chunk.bytes, &*program + 38, 4);
    signingMessage(dispatch, MessageType_MessageType_EthereumSignTx,
                   fsm_msgEthereumSignTx, &tx);
  }

  Erc7730Workflow* workflow = erc7730_workflow_state();
  for (int guard = 0; guard < 256 && fsm_test_lastFailureCode() == 0; guard++) {
    uint8_t id_wanted[32];
    uint32_t offset = 0, total = 0;
    size_t remaining = 0;
    if (erc7730_workflow_waiting(workflow, id_wanted, &offset, &total)) {
      if (guard == 0 && offset == 0 && total == e.size() &&
          memcmp(id_wanted, id.data(), 32) == 0)
        run.first_request = true;
      run.wire_chunks++;
      EthereumClearSignDefinitionChunk chunk{};
      chunk.definition_id.size = 32;
      memcpy(chunk.definition_id.bytes, id_wanted, 32);
      chunk.offset = offset;
      chunk.total_length = total;
      chunk.data.size = (pb_size_t)std::min<size_t>(ERC7730_TRANSPORT_CHUNK_MAX,
                                                    total - offset);
      memcpy(chunk.data.bytes, e.data() + offset, chunk.data.size);
      if (interrupt) {
        interrupt(chunk);
        interrupt = {};
        continue;
      }
      signingMessage(dispatch,
                     MessageType_MessageType_EthereumClearSignDefinitionChunk,
                     fsm_msgEthereumClearSignDefinitionChunk, &chunk);
    } else if (erc7730_workflow_calldata_waiting(workflow, &remaining)) {
      const size_t at = workflow->outer_received;
      EthereumTxAck ack{};
      ack.has_data_chunk = true;
      ack.data_chunk.size = (pb_size_t)std::min<size_t>(remaining, 1024);
      memcpy(ack.data_chunk.bytes, args.data() + at, ack.data_chunk.size);
      if (tamper_signing_pass && workflow->signing_pass)
        ack.data_chunk.bytes[ack.data_chunk.size - 1] ^= 1;
      signingMessage(dispatch, MessageType_MessageType_EthereumTxAck,
                     fsm_msgEthereumTxAck, &ack);
    } else {
      break;
    }
  }

  run.code = fsm_test_lastFailureCode();
  run.message = fsm_test_lastFailureMessage();
  run.bodies = kkconfirm_capture_finish();
  run.titles = kkconfirm_captured_titles();
  run.screens = kScreenBudget - kkconfirm_drain() / 2;
  if (run.code == 0) {
    for (int i = 0; i < 64 && !run.signature; i++) {
      EthereumTxRequest response{};
      if (!kkconfirm_readResponse(MessageType_MessageType_EthereumTxRequest,
                                  EthereumTxRequest_fields, &response))
        break;
      run.signature = response.has_signature_r && response.has_signature_s;
      if (run.signature && response.has_hash)
        run.signed_hash.assign(response.hash.bytes,
                               response.hash.bytes + response.hash.size);
    }
  }
  fsm_abort_workflows();
  erc7730_catalog_clear_preload();
  return run;
}

bool shows(const SignRun& run, const char* text) {
  for (const auto& body : run.bodies)
    if (body.find(text) != std::string::npos) return true;
  return false;
}

}  // namespace

TEST(Erc7730Certified, SignsWithoutAdvancedModeAndShowsItsScreens) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  auto e =
      certifiedEnvelope(fixture, minimalProgram(),
                        rootCert(fixture.root_key, fixture.delegate.pubkey));
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const SignRun run = signWithDefinition(e, word(42));
  EXPECT_EQ(run.code, (FailureType)0) << run.message;
  EXPECT_TRUE(run.signature);
  // Provenance, the program's intent, then the device's own amount and fee
  // screens. No raw-data review.
  EXPECT_TRUE(shows(run, "KeepKey Test (")) << run.screens;
  EXPECT_TRUE(shows(run, "describes this transaction."));
  EXPECT_TRUE(shows(run, "Test"));
  EXPECT_FALSE(shows(run, "NOT verified by KeepKey"));
  EXPECT_TRUE(shows(run, "Send request to 0x1100"));
  EXPECT_EQ(run.screens, 4);
  EXPECT_EQ(run.bodies.size(), 4u);

  // AdvancedMode on changes nothing for a certified definition.
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  const SignRun advanced = signWithDefinition(e, word(42));
  EXPECT_EQ(advanced.code, (FailureType)0) << advanced.message;
  EXPECT_TRUE(advanced.signature);
  EXPECT_EQ(advanced.bodies, run.bodies);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Certified, CachedDispatchKeepsHostProofAndReview) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  const auto e =
      certifiedEnvelope(fixture, minimalProgram(),
                        rootCert(fixture.root_key, fixture.delegate.pubkey));
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  ASSERT_LE(e.size(), ERC7730_TRANSPORT_CHUNK_MAX);
  const SignRun wire = signWithDefinition(e, word(42));
  ASSERT_TRUE(wire.signature) << wire.message;
  const SignRun local = signWithDefinition(e, word(42), 1, false, true);
  ASSERT_TRUE(local.signature) << local.message;
  EXPECT_TRUE(local.first_request);
  EXPECT_GE(local.wire_chunks, 1);
  EXPECT_LT(local.wire_chunks, wire.wire_chunks);
  EXPECT_EQ(wire.bodies, local.bodies);
  EXPECT_EQ(wire.screens, local.screens);
  ASSERT_EQ(32u, wire.signed_hash.size());
  EXPECT_EQ(wire.signed_hash, local.signed_hash);

  const SignRun changed = signWithDefinition(e, word(42), 1, true, true);
  EXPECT_EQ("ERC-7730 calldata does not match definition", changed.message);
  EXPECT_FALSE(changed.signature);
}

// A message through the dispatch gate, as signingMessage() sends it; the
// handler runs only if the gate lets it through. True when it did.
template <typename T, typename Handler>
bool dispatched(MessageType type, Handler handler, T* message) {
  auto* buffer = msg_acquire_decode_buffer();
  EXPECT_NE(nullptr, buffer);
  if (!buffer) return false;
  memcpy(buffer, message, sizeof(T));
  const bool allowed = keepkey_before_message_dispatch(type);
  if (allowed) handler(reinterpret_cast<T*>(buffer));
  keepkey_after_message_dispatch();
  msg_release_decode_buffer();
  return allowed;
}

// The cached replay ends with its session. After a Cancel, or an EthereumTxAck
// the device did not ask for, the definition chunk it had asked for is
// refused as stale and nothing is signed. A transport reset alone ends
// nothing: the replay goes on and signs exactly what it would have.
TEST(Erc7730Certified, CachedReplayEndsWithItsSession) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  const auto e =
      certifiedEnvelope(fixture, minimalProgram(),
                        rootCert(fixture.root_key, fixture.delegate.pubkey));
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const SignRun local = signWithDefinition(e, word(42), 1, false, true);
  ASSERT_TRUE(local.signature) << local.message;

  auto stale = [](const EthereumClearSignDefinitionChunk& asked) {
    EthereumClearSignDefinitionChunk chunk = asked;
    EXPECT_FALSE(
        dispatched(MessageType_MessageType_EthereumClearSignDefinitionChunk,
                   fsm_msgEthereumClearSignDefinitionChunk, &chunk));
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    EXPECT_EQ(ERC7730_WORKFLOW_IDLE, erc7730_workflow_state()->phase);
  };
  const SignRun cancelled = signWithDefinition(
      e, word(42), 1, false, true,
      [&](const EthereumClearSignDefinitionChunk& asked) {
        Cancel cancel{};
        dispatched(MessageType_MessageType_Cancel, fsm_msgCancel, &cancel);
        stale(asked);
      });
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, cancelled.code);
  EXPECT_FALSE(cancelled.signature);

  const SignRun unasked = signWithDefinition(
      e, word(42), 1, false, true,
      [&](const EthereumClearSignDefinitionChunk& asked) {
        EthereumTxAck ack{};
        ack.has_data_chunk = true;
        ack.data_chunk.size = 1;
        EXPECT_FALSE(dispatched(MessageType_MessageType_EthereumTxAck,
                                fsm_msgEthereumTxAck, &ack));
        stale(asked);
      });
  EXPECT_EQ(FailureType_Failure_UnexpectedMessage, unasked.code);
  EXPECT_FALSE(unasked.signature);

  const SignRun interrupted = signWithDefinition(
      e, word(42), 1, false, true,
      [](const EthereumClearSignDefinitionChunk&) { msg_transport_reset(); });
  ASSERT_TRUE(interrupted.signature) << interrupted.message;
  EXPECT_EQ(local.bodies, interrupted.bodies);
  EXPECT_EQ(local.signed_hash, interrupted.signed_hash);
}

TEST(Erc7730Certified, RuntimeSignerStaysOnTheAdvancedModePath) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  ScopedWallet wallet;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(signed_metadata_store_signer(
      3, fixture.delegate.pubkey, "Approved signer", nullptr, 0, 0, 0, false));
  auto e = signedEnvelope(fixture.delegate, minimalProgram());

  // AdvancedMode on: the 7.15 review, raw-data review included.
  const SignRun on = signWithDefinition(e, word(42));
  EXPECT_EQ(on.code, (FailureType)0) << on.message;
  EXPECT_TRUE(on.signature);
  EXPECT_TRUE(shows(on, "NOT verified by KeepKey"));
  EXPECT_EQ("Runtime signer", on.titles.at(0));
  // Signer, warning, intent, amount, fee and the calldata's Keccak-256.
  EXPECT_EQ(on.screens, 6);
  ASSERT_EQ(on.bodies.size(), 6u);
  EXPECT_EQ(on.bodies.back().size(), 64u);

  // AdvancedMode off: refused, naming AdvancedMode, before any screen.
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const SignRun off = signWithDefinition(e, word(42));
  EXPECT_EQ(off.code, FailureType_Failure_Other);
  EXPECT_EQ(off.message, "AdvancedMode required for ERC-7730");
  EXPECT_EQ(off.screens, 0);
  EXPECT_FALSE(off.signature);
}

// Starting and continuing check the policy themselves, not only the load. At
// the load a loaded signer's signature does not even verify with it off.
TEST(Erc7730Certified, EveryEntryRefusesARuntimeDefinition) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  ScopedWallet wallet;
  // Turning the policy off also forgets the signers the user loaded.
  // Storing one directly afterwards leaves only the gate under test.
  auto policy = [&](bool enabled) {
    return storage_setPolicy("AdvancedMode", enabled) &&
           signed_metadata_store_signer(3, fixture.delegate.pubkey,
                                        "Approved signer", nullptr, 0, 0, 0,
                                        false);
  };
  const auto e = signedEnvelope(fixture.delegate, minimalProgram());
  const std::string refusal = "AdvancedMode required for ERC-7730";

  // Loading.
  ASSERT_TRUE(policy(false));
  fsm_test_clearLastFailure();
  preloadDefinition(e, false);
  EXPECT_EQ(refusal, fsm_test_lastFailureMessage());
  Erc7730CatalogIdentity identity;
  EXPECT_FALSE(erc7730_catalog_preloaded(&identity));

  // Starting a transaction or typed data with one already loaded.
  for (bool typed : {false, true}) {
    SCOPED_TRACE(typed);
    ASSERT_TRUE(policy(true));
    fsm_test_clearLastFailure();
    preloadDefinition(e, false);
    ASSERT_TRUE(erc7730_catalog_preloaded(&identity));
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
    if (typed) {
      EthereumSignTypedData start{};
      strcpy(start.primary_type, "Mail");
      fsm_msgEthereumSignTypedData(&start);
    } else {
      EthereumSignTx tx{};
      tx.has_chain_id = true;
      tx.chain_id = 1;
      fsm_msgEthereumSignTx(&tx);
    }
    EXPECT_EQ(refusal, fsm_test_lastFailureMessage());
    EXPECT_FALSE(erc7730_catalog_preloaded(&identity));
    fsm_abort_workflows();
  }

  // Continuing a review.
  ASSERT_TRUE(policy(true));
  const SignRun run = signWithDefinition(
      e, word(42), 1, false, false,
      [](const EthereumClearSignDefinitionChunk& chunk) {
        ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
        fsm_msgEthereumClearSignDefinitionChunk(&chunk);
      });
  EXPECT_EQ(refusal, run.message);
  EXPECT_FALSE(run.signature);
}

TEST(Erc7730Certified, AnyAddressNeedsNoAdvancedModeAndKeepsTheRawReview) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  auto program = minimalProgram();
  program[18] = 0;
  memcpy(program.data() + 38, "\x6e\x55\x3f\x65", 4);  // ERC-4626 deposit
  auto e = certifiedEnvelope(
      fixture, program, rootCert(fixture.root_key, fixture.delegate.pubkey));
  for (bool advanced : {false, true}) {
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", advanced));
    const SignRun run = signWithDefinition(e, word(42));
    EXPECT_TRUE(run.signature) << advanced << run.message;
    EXPECT_TRUE(shows(run, "Unknown contract. Its behavior is NOT verified."));
    EXPECT_EQ("Definition signer", run.titles.at(0));
    EXPECT_FALSE(shows(run, "describes this transaction."));
    // The calldata's Keccak-256, after the one-off warning in default mode.
    EXPECT_EQ(run.bodies.back().size(), 64u);
    EXPECT_EQ(shows(run, "Selector 0x6E553F65"), !advanced);
    // One byte changed after the review is never signed.
    EXPECT_FALSE(signWithDefinition(e, word(42), 1, true).signature);
    // Nor is anything after a declined page, whichever page it is.
    for (int page = 0; page < run.screens; page++) {
      const SignRun declined =
          signWithDefinition(e, word(42), 1, false, false, {}, page);
      EXPECT_EQ(FailureType_Failure_ActionCancelled, declined.code) << page;
      EXPECT_FALSE(declined.signature) << page;
    }
  }
  // A signer the user loaded gets no such exception.
  signed_metadata_clear_signers();
  ASSERT_TRUE(signed_metadata_store_signer(
      3, fixture.delegate.pubkey, "Approved signer", nullptr, 0, 0, 0, false));
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  const SignRun off =
      signWithDefinition(signedEnvelope(fixture.delegate, program), word(42));
  EXPECT_EQ(off.message, "AdvancedMode required for ERC-7730");
  EXPECT_EQ(off.screens, 0);
  EXPECT_FALSE(off.signature);
  signed_metadata_clear_signers();
}

TEST(Erc7730Certified, UnverifiedCertificatesStayOnTheAdvancedModePath) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  const uint8_t* delegate = fixture.delegate.pubkey;
  auto program = minimalProgram();
  const std::vector<std::vector<uint8_t>> refused = {
      // Not signed by the root.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.delegate.key, delegate)),
      // Expired.
      certifiedEnvelope(
          fixture, program,
          rootCert(fixture.root_key, delegate, CLEARSIGN_USAGE_MAY_SUPPRESS_RAW,
                   1, KK_CLEARSIGN_MIN_EXPIRY)),
      // Scoped to another chain.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.root_key, delegate,
                                 CLEARSIGN_USAGE_MAY_SUPPRESS_RAW, 2)),
      // No MAY_SUPPRESS_RAW.
      certifiedEnvelope(fixture, program,
                        rootCert(fixture.root_key, delegate, 0)),
  };
  for (size_t i = 0; i < refused.size(); i++) {
    // Without AdvancedMode: the 7.15 refusal, which names AdvancedMode.
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
    const SignRun off = signWithDefinition(refused[i], word(42));
    EXPECT_EQ(off.code, FailureType_Failure_Other) << i;
    EXPECT_EQ(off.message, "AdvancedMode required for ERC-7730") << i;
    EXPECT_EQ(off.screens, 0) << i;
    EXPECT_FALSE(off.signature) << i;
    // With AdvancedMode: the definition is refused as before.
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
    const SignRun on = signWithDefinition(refused[i], word(42));
    EXPECT_EQ(on.message, "Invalid certified ERC-7730 definition") << i;
    EXPECT_FALSE(on.signature) << i;
  }
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

TEST(Erc7730Certified, CertifiedDefinitionStillBindsChainAndCalldata) {
  CertifiedFixture fixture;
  makeCertifiedFixture(&fixture);
  TestRoot root(fixture.root_pubkey);
  ScopedWallet wallet;
  auto e =
      certifiedEnvelope(fixture, minimalProgram(),
                        rootCert(fixture.root_key, fixture.delegate.pubkey));
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));

  // Another chain than the definition's.
  const SignRun chain = signWithDefinition(e, word(42), 2);
  EXPECT_EQ(chain.message, "ERC-7730 definition does not match transaction");
  EXPECT_EQ(chain.screens, 0);
  EXPECT_FALSE(chain.signature);

  // Calldata the program's ABI does not describe (a trailing word).
  auto extra = word(42);
  const auto more = word(7);
  extra.insert(extra.end(), more.begin(), more.end());
  const SignRun calldata = signWithDefinition(e, extra);
  EXPECT_EQ(calldata.message, "ERC-7730 calldata does not match definition");
  EXPECT_EQ(calldata.screens, 0);
  EXPECT_FALSE(calldata.signature);

  // Bytes changed on the signing pass after the review.
  const SignRun swapped = signWithDefinition(e, word(42), 1, true);
  EXPECT_EQ(swapped.message, "ERC-7730 calldata does not match definition");
  EXPECT_FALSE(swapped.signature);
}

// 7.17 (D-020): embedded calls nested up to ERC7730_EMBED_MAX_DEPTH and inside
// iterations, an embedded call with no data, and descriptor-level constraints
// (RECIPIENT, TX_VALUE), each run through the FSM over REAL calldata: mainnet
// transactions and Desktop request captures (erc7730_embedded_vectors.h,
// scripts/erc7730/gen_embedded_vectors.py). By default a test root certifies
// the definitions. Runtime signer cases explicitly enable AdvancedMode.

#include "erc7730_embedded_vectors.h"

void kk_test_set_poll_hook(std::function<void()> hook);
void kk_test_set_message_hook(std::function<void(MessageType, const void*)>);

namespace {

// Whole hex pairs only: a stray or partial digit is a fixture error.
std::vector<uint8_t> unhex(const char* hex) {
  std::vector<uint8_t> out;
  const size_t length = strlen(hex);
  if (length % 2) {
    ADD_FAILURE() << "Odd-length hex fixture of " << length << " digits";
    return out;
  }
  for (size_t i = 0; i < length; i += 2) {
    if (!isxdigit((unsigned char)hex[i]) ||
        !isxdigit((unsigned char)hex[i + 1])) {
      ADD_FAILURE() << "Invalid hex pair at " << i;
      return {};
    }
    char byte[3] = {hex[i], hex[i + 1], 0};
    out.push_back((uint8_t)strtoul(byte, nullptr, 16));
  }
  return out;
}

const e7730v::Tx& realTx(const char* name) {
  for (const auto& tx : e7730v::kTxs)
    if (strcmp(tx.name, name) == 0) return tx;
  ADD_FAILURE() << name;
  return e7730v::kTxs[0];
}

struct EmbeddedEntry {
  std::vector<uint8_t> envelope;
  std::vector<uint8_t> id;
  std::vector<uint8_t> contract;
  std::vector<uint8_t> selector;
};

struct EmbeddedCatalog {
  CertifiedFixture fixture;
  bool certified = true;
  std::vector<EmbeddedEntry> entries;

  void add(const char* name) {
    for (const auto& p : e7730v::kPrograms) {
      if (strcmp(p.name, name) != 0) continue;
      add(unhex(p.hex));
      return;
    }
    ADD_FAILURE() << name;
  }
  void add(const std::vector<uint8_t>& program) {
    // The contract (bytes 18..37) and selector (38..41) of the program header.
    if (program.size() < 42) {
      ADD_FAILURE() << "Program of " << program.size() << " bytes";
      return;
    }
    EmbeddedEntry entry;
    entry.envelope =
        certified ? certifiedEnvelope(
                        fixture, program,
                        rootCert(fixture.root_key, fixture.delegate.pubkey))
                  : signedEnvelope(fixture.delegate, program);
    entry.id = digest(entry.envelope);
    entry.contract.assign(program.begin() + 18, program.begin() + 38);
    entry.selector.assign(program.begin() + 38, program.begin() + 42);
    entries.push_back(entry);
  }
  const EmbeddedEntry* byId(const uint8_t* id) const {
    for (const auto& e : entries)
      if (memcmp(e.id.data(), id, 32) == 0) return &e;
    return nullptr;
  }
  const EmbeddedEntry* byLookup(const uint8_t* contract,
                                const uint8_t* selector) const {
    for (const auto& e : entries)
      if (memcmp(e.contract.data(), contract, 20) == 0 &&
          memcmp(e.selector.data(), selector, 4) == 0)
        return &e;
    return nullptr;
  }
};

struct EmbeddedRun {
  FailureType code = (FailureType)0;
  std::string message;
  bool signature = false;
  // A transaction's r, s and big-endian uint32 v, or a typed-data
  // signature's 65 bytes (r, s, v) as the device sent them.
  std::vector<uint8_t> sig;
  std::vector<std::string> titles;
  std::vector<std::string> bodies;
  std::vector<uint32_t> depths;  // recursion_depth of each inner lookup

  void captureSignature(const EthereumTxRequest& r) {
    if (!r.has_signature_r && !r.has_signature_s && !r.has_signature_v &&
        !r.has_signature_der)
      return;
    ASSERT_TRUE(r.has_signature_r && r.has_signature_s && r.has_signature_v);
    ASSERT_EQ(32u, r.signature_r.size);
    ASSERT_EQ(32u, r.signature_s.size);
    ASSERT_FALSE(signature);
    signature = true;
    sig.assign(r.signature_r.bytes, r.signature_r.bytes + r.signature_r.size);
    sig.insert(sig.end(), r.signature_s.bytes,
               r.signature_s.bytes + r.signature_s.size);
    append32(sig, r.signature_v);
  }

  void captureTypedSignature(const EthereumTypedDataSignature& r) {
    ASSERT_FALSE(signature) << "A second signature";
    ASSERT_EQ(65u, r.signature.size);
    signature = true;
    sig.assign(r.signature.bytes, r.signature.bytes + r.signature.size);
  }

  bool shows(const std::string& text) const {
    for (const auto& b : bodies)
      if (b.find(text) != std::string::npos) return true;
    return false;
  }
};

bool chunkFrom(const EmbeddedEntry& entry, uint32_t offset, uint32_t length,
               EthereumClearSignDefinitionChunk* chunk) {
  if (entry.id.size() != 32 || offset >= entry.envelope.size() || length == 0 ||
      length > ERC7730_TRANSPORT_CHUNK_MAX) {
    ADD_FAILURE() << "Invalid definition request at " << offset << " for "
                  << length << " bytes";
    return false;
  }
  *chunk = {};
  chunk->definition_id.size = 32;
  memcpy(chunk->definition_id.bytes, entry.id.data(), 32);
  chunk->offset = offset;
  chunk->total_length = (uint32_t)entry.envelope.size();
  const size_t left = entry.envelope.size() - offset;
  // The first lookup can request a full chunk before the total is known.
  chunk->data.size = (pb_size_t)std::min<size_t>(length, left);
  memcpy(chunk->data.bytes, entry.envelope.data() + offset, chunk->data.size);
  return true;
}

bool calldataChunk(const std::vector<uint8_t>& args, size_t at,
                   size_t remaining, EthereumTxAck* ack) {
  if (at >= args.size() || remaining == 0 || remaining > args.size() - at) {
    ADD_FAILURE() << "Invalid calldata request at " << at << " for "
                  << remaining << " bytes";
    return false;
  }
  ack->has_data_chunk = true;
  ack->data_chunk.size =
      (pb_size_t)std::min(remaining, sizeof(ack->data_chunk.bytes));
  memcpy(ack->data_chunk.bytes, args.data() + at, ack->data_chunk.size);
  return true;
}

// Preloads `outer`, signs `tx` (its calldata replaced by `data` when given),
// and answers every definition the device asks for from `catalog`: by id, or
// by (callee, selector) for an inner call, with "none" when it has none.
// The first `accept` pages are approved and the next one is declined.
EmbeddedRun signEmbedded(const EmbeddedCatalog& catalog, const char* outer,
                         const e7730v::Tx& tx,
                         const std::vector<uint8_t>* data = nullptr,
                         const char* value = nullptr, int accept = 96) {
  EmbeddedRun run;
  const auto calldata = data ? *data : unhex(tx.data);
  if (calldata.size() < 4) {
    ADD_FAILURE() << "Missing calldata selector";
    return run;
  }
  const std::vector<uint8_t> args(calldata.begin() + 4, calldata.end());
  const auto to = unhex(tx.to);
  if (to.size() != 20) {
    ADD_FAILURE() << "Callee of " << to.size() << " bytes";
    return run;
  }
  std::string hex_value = value ? value : tx.value;
  hex_value = hex_value.substr(2);
  if (hex_value.size() % 2) hex_value = "0" + hex_value;
  auto amount = unhex(hex_value.c_str());
  while (!amount.empty() && amount[0] == 0) amount.erase(amount.begin());
  if (amount.size() > sizeof(EthereumSignTx{}.value.bytes)) {
    ADD_FAILURE() << "Value of " << amount.size() << " bytes";
    return run;
  }
  fsm_test_clearLastFailure();
  if (!kkconfirm_preload(accept, 0)) {
    ADD_FAILURE() << "Confirmation preload failed";
    return run;
  }
  bool pending = false;
  EthereumClearSignDefinitionRequest request{};
  kk_test_set_message_hook([&](MessageType id, const void* msg) {
    if (id == MessageType_MessageType_EthereumClearSignDefinitionRequest) {
      request = *(const EthereumClearSignDefinitionRequest*)msg;
      pending = true;
      if (request.has_recursion_depth)
        run.depths.push_back(request.recursion_depth);
    } else if (id == MessageType_MessageType_EthereumTxRequest) {
      run.captureSignature(*static_cast<const EthereumTxRequest*>(msg));
    }
  });
  kkconfirm_capture_start();

  const EmbeddedEntry* first = nullptr;
  for (const auto& p : e7730v::kPrograms) {
    if (strcmp(p.name, outer) != 0) continue;
    const auto program = unhex(p.hex);
    const auto contract = unhex(p.contract);
    if (program.size() >= 42 && contract.size() == 20)
      first = catalog.byLookup(contract.data(), program.data() + 38);
  }
  // A program outside the generated vectors: the one for this call.
  if (!first) first = catalog.byLookup(to.data(), calldata.data());
  EXPECT_NE(first, nullptr) << outer;
  for (uint32_t offset = 0; first && offset < first->envelope.size();) {
    EthereumClearSignDefinitionChunk part;
    if (!chunkFrom(*first, offset, ERC7730_TRANSPORT_CHUNK_MAX, &part)) break;
    EthereumClearSignDefinition chunk{};
    chunk.definition_id.size = 32;
    memcpy(chunk.definition_id.bytes, part.definition_id.bytes, 32);
    chunk.offset = part.offset;
    chunk.total_length = part.total_length;
    chunk.data.size = part.data.size;
    memcpy(chunk.data.bytes, part.data.bytes, part.data.size);
    fsm_msgEthereumClearSignDefinition(&chunk);
    if (fsm_test_lastFailureCode() != 0) break;
    offset += part.data.size;
  }

  if (fsm_test_lastFailureCode() == 0) {
    EthereumSignTx sign{};
    const uint32_t path[5] = {0x8000002c, 0x8000003c, 0x80000000, 0, 0};
    memcpy(sign.address_n, path, sizeof(path));
    sign.address_n_count = 5;
    sign.has_chain_id = true;
    sign.chain_id = (uint32_t)tx.chain;
    sign.has_nonce = sign.has_gas_price = sign.has_gas_limit = true;
    sign.nonce.size = sign.gas_price.size = sign.gas_limit.size = 1;
    sign.nonce.bytes[0] = 0;
    sign.gas_price.bytes[0] = 1;
    sign.gas_limit.bytes[0] = 0x80;
    sign.has_to = true;
    sign.to.size = 20;
    memcpy(sign.to.bytes, to.data(), 20);
    sign.has_value = true;
    sign.value.size = (pb_size_t)amount.size();
    if (!amount.empty()) memcpy(sign.value.bytes, amount.data(), amount.size());
    sign.has_data_length = sign.has_data_initial_chunk = true;
    sign.data_length = (uint32_t)calldata.size();
    sign.data_initial_chunk.size = 4;
    memcpy(sign.data_initial_chunk.bytes, calldata.data(), 4);
    fsm_msgEthereumSignTx(&sign);
  }

  Erc7730Workflow* workflow = erc7730_workflow_state();
  for (int guard = 0; guard < 4096 && fsm_test_lastFailureCode() == 0;
       guard++) {
    uint8_t id_wanted[32];
    uint32_t offset = 0, total = 0;
    size_t remaining = 0;
    if (workflow->phase == ERC7730_WORKFLOW_FETCH && pending) {
      pending = false;
      const EmbeddedEntry* entry =
          request.has_definition_id
              ? catalog.byId(request.definition_id.bytes)
              : catalog.byLookup(request.contract_address.bytes,
                                 request.selector_or_type_hash.bytes);
      EthereumClearSignDefinitionChunk chunk{};
      if (entry) {
        if (!chunkFrom(*entry, request.offset, request.length, &chunk)) break;
      } else {
        chunk.definition_id.size = 32;  // none: an empty chunk
      }
      fsm_msgEthereumClearSignDefinitionChunk(&chunk);
    } else if (erc7730_workflow_waiting(workflow, id_wanted, &offset, &total)) {
      pending = false;
      const EmbeddedEntry* entry = catalog.byId(id_wanted);
      if (!entry) break;
      EthereumClearSignDefinitionChunk chunk;
      if (!chunkFrom(*entry, offset, ERC7730_TRANSPORT_CHUNK_MAX, &chunk))
        break;
      fsm_msgEthereumClearSignDefinitionChunk(&chunk);
    } else if (erc7730_workflow_calldata_waiting(workflow, &remaining)) {
      const size_t at = workflow->outer_received;
      EthereumTxAck ack{};
      if (!calldataChunk(args, at, remaining, &ack)) break;
      fsm_msgEthereumTxAck(&ack);
    } else {
      break;
    }
  }
  run.code = fsm_test_lastFailureCode();
  run.message = fsm_test_lastFailureMessage();
  run.bodies = kkconfirm_capture_finish();
  run.titles = kkconfirm_captured_titles();
  kk_test_set_message_hook({});
  fsm_abort_workflows();
  erc7730_catalog_clear_preload();
  kkconfirm_drain();
  return run;
}

std::string dump(const EmbeddedRun& run) {
  std::string out = run.message + "\n";
  for (size_t i = 0; i < run.bodies.size(); i++)
    out += "[" + (i < run.titles.size() ? run.titles[i] : "?") + "] " +
           run.bodies[i] + "\n";
  return out;
}

// Each confirmation as (title, text): the pages the board pager split one
// confirmation into ("Title 1/3" ...) are joined back. Pages of one
// confirmation share its title and total and come in order; anything else is
// a failure, not a join.
std::vector<std::pair<std::string, std::string>> screens(
    const EmbeddedRun& run) {
  std::vector<std::pair<std::string, std::string>> out;
  EXPECT_EQ(run.titles.size(), run.bodies.size()) << "Titles and bodies";
  unsigned next = 0, total = 0;  // the page expected next, of `total`
  for (size_t i = 0; i < run.bodies.size() && i < run.titles.size(); i++) {
    std::string title = run.titles[i];
    unsigned page = 0, pages = 0;
    const size_t space = title.rfind(' ');
    if (space != std::string::npos &&
        sscanf(title.c_str() + space + 1, "%u/%u", &page, &pages) == 2 &&
        page >= 1 && page <= pages) {
      title.resize(space);
    } else {
      page = pages = 0;
    }
    if (next != 0) {
      EXPECT_TRUE(page == next && pages == total && title == out.back().first)
          << "Expected page " << next << "/" << total << " of \""
          << out.back().first << "\", got \"" << run.titles[i] << "\"";
    } else {
      EXPECT_LE(page, 1u) << "Page without its first: " << run.titles[i];
    }
    if (next != 0 && page == next && pages == total &&
        title == out.back().first)
      out.back().second += run.bodies[i];
    else
      out.emplace_back(title, run.bodies[i]);
    next = page != 0 && page < pages ? page + 1 : 0;
    total = pages;
  }
  EXPECT_EQ(0u, next) << "Missing page " << next << "/" << total;
  return out;
}

std::vector<std::string> titlesOf(const EmbeddedRun& run) {
  std::vector<std::string> out;
  for (const auto& s : screens(run)) out.push_back(s.first);
  return out;
}

bool hasScreen(const EmbeddedRun& run, const std::string& title,
               const std::string& text) {
  for (const auto& s : screens(run))
    if (s.first == title && s.second == text) return true;
  return false;
}

std::vector<uint8_t> withByte(const std::vector<uint8_t>& data, size_t at,
                              uint8_t value) {
  auto out = data;
  out[at] = value;
  return out;
}

struct EmbeddedTest : public ::testing::Test {
  EmbeddedCatalog catalog;
  static void SetUpTestCase() {
    // Receive a frame from the test client before the first definition reply,
    // even when this suite runs alone and no button has been pressed yet.
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    ASSERT_EQ(0, kkconfirm_drain());
  }
  void SetUp() override {
    // The first preload of the process initialises the board, fsm and USB:
    // prime it here so each case passes alone (as HiveScreens::SetUp).
    ASSERT_TRUE(kkconfirm_preload(0, 0));
    makeCertifiedFixture(&catalog.fixture);
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  }
  void TearDown() override { clearsign_root_set_test_root(nullptr); }
};

}  // namespace

TEST(EmbeddedTransport, BoundsDefinitionAndCalldataReplays) {
  EmbeddedEntry entry;
  entry.id.resize(32);
  entry.envelope = {0xa1, 0xb2};
  EthereumClearSignDefinitionChunk part{};
  ASSERT_TRUE(chunkFrom(entry, 1, ERC7730_TRANSPORT_CHUNK_MAX, &part));
  EXPECT_EQ(1u, part.data.size);
  EXPECT_EQ(0xb2, part.data.bytes[0]);
  EXPECT_NONFATAL_FAILURE(chunkFrom(entry, 2, 1, &part),
                          "Invalid definition request");
  EXPECT_NONFATAL_FAILURE(chunkFrom(entry, UINT32_MAX, 1, &part),
                          "Invalid definition request");
  EXPECT_NONFATAL_FAILURE(chunkFrom(entry, 0, 0, &part),
                          "Invalid definition request");
  EXPECT_NONFATAL_FAILURE(
      chunkFrom(entry, 0, ERC7730_TRANSPORT_CHUNK_MAX + 1, &part),
      "Invalid definition request");
  EmbeddedEntry short_id = entry;
  short_id.id.resize(31);
  EXPECT_NONFATAL_FAILURE(chunkFrom(short_id, 0, 1, &part),
                          "Invalid definition request");

  // More is asked for than one chunk holds: the chunk is full, and holds
  // exactly the bytes from the requested offset.
  EthereumTxAck ack{};
  std::vector<uint8_t> args(sizeof(ack.data_chunk.bytes) + 2);
  for (size_t i = 0; i < args.size(); i++) args[i] = (uint8_t)(i * 7 + 3);
  ASSERT_TRUE(calldataChunk(args, 1, args.size() - 1, &ack));
  ASSERT_EQ(sizeof(ack.data_chunk.bytes), ack.data_chunk.size);
  EXPECT_TRUE(std::equal(ack.data_chunk.bytes,
                         ack.data_chunk.bytes + ack.data_chunk.size,
                         args.begin() + 1));
  EXPECT_NONFATAL_FAILURE(calldataChunk(args, 1, args.size(), &ack),
                          "Invalid calldata request");
  EXPECT_NONFATAL_FAILURE(calldataChunk(args, SIZE_MAX, 1, &ack),
                          "Invalid calldata request");
  EXPECT_NONFATAL_FAILURE(calldataChunk(args, 0, 0, &ack),
                          "Invalid calldata request");
}

TEST(EmbeddedTransport, HexFixturesAreWholePairs) {
  EXPECT_EQ(std::vector<uint8_t>({0x0a, 0xbc}), unhex("0aBC"));
  EXPECT_TRUE(unhex("").empty());
  std::vector<uint8_t> out;
  EXPECT_NONFATAL_FAILURE(out = unhex("abc"), "Odd-length hex");
  EXPECT_TRUE(out.empty());
  EXPECT_NONFATAL_FAILURE(out = unhex("0g"), "Invalid hex pair at 0");
  EXPECT_TRUE(out.empty());
  EXPECT_NONFATAL_FAILURE(out = unhex("00 1"), "Invalid hex pair at 2");
  EXPECT_TRUE(out.empty());
  EmbeddedCatalog catalog;
  EXPECT_NONFATAL_FAILURE(catalog.add(std::vector<uint8_t>(41)),
                          "Program of 41 bytes");
  EXPECT_TRUE(catalog.entries.empty());
}

// A reply carrying only a DER signature is a signature too.
static void captureDerOnlyReply() {
  EmbeddedRun run;
  EthereumTxRequest r{};
  r.has_signature_der = true;
  r.signature_der.size = 70;
  run.captureSignature(r);
}

// A typed-data signature is 65 bytes, and only one is sent.
static void captureTypedSignature(pb_size_t size, int count) {
  EmbeddedRun run;
  EthereumTypedDataSignature r{};
  r.signature.size = size;
  for (int i = 0; i < count; i++) run.captureTypedSignature(r);
}

TEST(EmbeddedTransport, EverySignatureShapeIsObserved) {
  EXPECT_FATAL_FAILURE(captureDerOnlyReply(), "has_signature_r");
  EXPECT_FATAL_FAILURE(captureTypedSignature(0, 1), "r.signature.size");
  EXPECT_FATAL_FAILURE(captureTypedSignature(64, 1), "r.signature.size");
  EXPECT_FATAL_FAILURE(captureTypedSignature(65, 2), "A second signature");
  EmbeddedRun run;
  EthereumTypedDataSignature r{};
  r.signature.size = 65;
  r.signature.bytes[64] = 0x1b;
  run.captureTypedSignature(r);
  ASSERT_TRUE(run.signature);
  ASSERT_EQ(65u, run.sig.size());
  EXPECT_EQ(0x1b, run.sig[64]);
}

TEST(EmbeddedTransport, ScreensJoinOnlyTheOrderedPagesOfOneConfirmation) {
  EmbeddedRun run;
  run.titles = {"Send 1/2", "Send 2/2", "Transaction"};
  run.bodies = {"a", "b", "c"};
  EXPECT_EQ((std::vector<std::pair<std::string, std::string>>{
                {"Send", "ab"}, {"Transaction", "c"}}),
            screens(run));
  const std::vector<std::vector<std::string>> broken = {
      {"Send 1/2", "Different 2/2", "Transaction"},  // another title
      {"Send 1/2", "Send 2/3", "Send 3/3"},          // another total
      {"Send 1/3", "Send 3/3", "Transaction"},       // a page skipped
      {"Send 2/2", "Transaction", "Other"},          // no first page
      {"Send 1/2", "Different 3/3", "Transaction"},  // not a next page
      {"Send 1/2", "Transaction", "Other"},          // interrupted
      {"Send 1/2", "Send 2/2", "Send 2/2"},          // a page repeated
      {"Transaction", "Other", "Send 1/2"},          // never finished
  };
  for (const auto& titles : broken) {
    SCOPED_TRACE(titles[0] + ", " + titles[1] + ", " + titles[2]);
    run.titles = titles;
    EXPECT_NONFATAL_FAILURE(screens(run), "");
  }
  run.titles = {"Send 1/2", "Send 2/2"};
  EXPECT_NONFATAL_FAILURE(screens(run), "Titles and bodies");
}

TEST(EmbeddedTransport, KeepsTheEntireRecoveryValue) {
  EmbeddedRun run;
  EthereumTxRequest r{};
  run.captureSignature(r);
  EXPECT_FALSE(run.signature);
  r.has_signature_r = r.has_signature_s = r.has_signature_v = true;
  r.signature_r.size = r.signature_s.size = 32;
  r.signature_v = 0x12345678;
  run.captureSignature(r);
  ASSERT_TRUE(run.signature);
  std::vector<uint8_t> expected(64, 0);
  expected.insert(expected.end(), {0x12, 0x34, 0x56, 0x78});
  EXPECT_EQ(expected, run.sig);
}

// G14: the real Safe creation (tx 0x8f5df072...), with the registry's
// SafeProxyFactory and Safe setup() formats. setup() embeds the module call
// (to, data) = (0, empty): nothing is called, which the device states without
// any definition (7.17), instead of refusing the whole creation.
TEST_F(EmbeddedTest, SafeCreationShowsItsOwnersAndThreshold) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_factory");
  catalog.add("safe_setup");
  const auto& tx = realTx("safe_create");
  const EmbeddedRun run = signEmbedded(catalog, "safe_factory", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_EQ(titlesOf(run),
            (std::vector<std::string>{
                "Verified by KeepKey", "Contract action", "Signer field",
                "Signer field", "Verified by KeepKey", "Inner action",
                "Inner field 1 of 2", "Inner field 2 of 2", "Inner field",
                "Inner field", "Inner field", "Inner field", "Inner field",
                "Send", "Transaction"}))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Contract action", "Create Safe"));
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Account setup:\nTo "
                        "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762\n"
                        "Function 0xb63e800d\nData 388 bytes"));
  EXPECT_TRUE(hasScreen(run, "Inner action", "Setup Safe"));
  EXPECT_TRUE(hasScreen(run, "Inner field 1 of 2",
                        "Signer:\n0xe4f420A0786451a10bf2Fd4702E9b76632c08109"));
  EXPECT_TRUE(hasScreen(run, "Inner field 2 of 2",
                        "Signer:\n0x3Ef438C34cE51A697a24247fe033C4562C94F0Fd"));
  EXPECT_TRUE(hasScreen(run, "Inner field", "Threshold:\n1"));
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Fallback handler:\n0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99"));
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Payment receiver:\n0x0000000000000000000000000000000000000000"));
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Module:\nTo 0x0000000000000000000000000000000000000000\nNo data"));
  EXPECT_EQ(run.depths, std::vector<uint32_t>{1});

  // A module call to a contract, with no data, is not "nothing": setup()
  // DELEGATECALLs it. Named and refused (`to` is argument word 2 of setup(),
  // whose arguments start at byte 4 + 128 + 4 of the calldata).
  const auto module = withByte(unhex(tx.data), 4 + 132 + 95, 0x01);
  const EmbeddedRun refused =
      signEmbedded(catalog, "safe_factory", tx, &module);
  EXPECT_EQ(refused.code, FailureType_Failure_Other) << dump(refused);
  EXPECT_EQ(refused.message, "DELEGATECALL cannot be clear-signed");
  EXPECT_FALSE(refused.signature);
}

// G14 as Safe{Wallet} creates a 1.4.1 Safe (tx 0x08c3fb8c...): setup()'s
// module call DELEGATECALLs SafeToL2Setup.setupToL2(SafeL2), which runs as
// the new Safe. Both are Safe's own deployments, pinned on chain 1, so the
// device says what it does, calmly, and signs: no DELEGATECALL warning, and
// no definition of the callee is asked for or shown.
TEST_F(EmbeddedTest, SafeCreationWithSafeToL2SetupSigns) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  for (const char* name :
       {"safe_factory", "safe_setup_141", "safe_to_l2_setup"})
    catalog.add(name);
  const auto& tx = realTx("safe_create_l2_setup");
  const EmbeddedRun run = signEmbedded(catalog, "safe_factory", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Inner action", "Setup Safe"));
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Module:\nTo 0xBD89A1CE4DDe368FFAB0eC35506eEcE0b1fFdc54\n"
      "Safe's SafeToL2Setup: off Ethereum, your Safe runs Safe's SafeL2 "
      "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762"))
      << dump(run);
  EXPECT_FALSE(run.shows("full authority")) << dump(run);
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Fallback handler:\n0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99"));
  EXPECT_TRUE(hasScreen(
      run, "Inner field",
      "Payment receiver:\n0x5afe7A11E7000000000000000000000000000000"));
  EXPECT_FALSE(run.shows("Use L2 singleton"));
  EXPECT_EQ(run.depths, std::vector<uint32_t>{1});
}

// Each control changes one byte or replaces the full 20-byte address.
// Only setupToL2(a pinned SafeL2) on the pinned SafeToL2Setup bypasses
// the DELEGATECALL screen and refusal. Byte offsets in the real calldata:
// `to`'s word 200..231, `data` 584..619 (selector, then the SafeL2 word).
TEST_F(EmbeddedTest, AnyOtherSetupModuleIsStillADelegatecall) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  for (const char* name :
       {"safe_factory", "safe_setup_141", "safe_to_l2_setup"})
    catalog.add(name);
  const auto& tx = realTx("safe_create_l2_setup");
  const auto data = unhex(tx.data);
  ASSERT_EQ(data.size(), 676u);
  ASSERT_EQ(data[212], 0xbd);
  ASSERT_EQ(data[584], 0xfe);
  ASSERT_EQ(data[600], 0x29);
  // SafeL2 1.4.1 -> Safe 1.4.1 (pinned, but not as an L2 singleton).
  auto l1 = data;
  const uint8_t safe141[20] = {0x41, 0x67, 0x5c, 0x09, 0x9f, 0x32, 0x34,
                               0x1b, 0xf8, 0x4b, 0xfc, 0x53, 0x82, 0xaf,
                               0x53, 0x4d, 0xf5, 0xc7, 0x46, 0x1a};
  memcpy(l1.data() + 600, safe141, 20);
  const std::vector<std::pair<const char*, std::vector<uint8_t>>> mutants = {
      {"to not SafeToL2Setup", withByte(data, 231, data[231] ^ 1)},
      {"selector not setupToL2", withByte(data, 584, 0xef)},
      {"dirty address word", withByte(data, 588, 0x01)},
      {"argument not a SafeL2", withByte(data, 619, data[619] ^ 1)},
      {"argument is the L1 Safe", l1},
  };
  for (const auto& m : mutants) {
    const EmbeddedRun run =
        signEmbedded(catalog, "safe_factory", tx, &m.second);
    EXPECT_EQ(run.code, FailureType_Failure_Other) << m.first << dump(run);
    EXPECT_EQ(run.message, "DELEGATECALL cannot be clear-signed") << m.first;
    EXPECT_FALSE(run.signature) << m.first;
    EXPECT_TRUE(run.shows("as the Safe, with its full authority."))
        << m.first << dump(run);
    EXPECT_FALSE(run.shows("SafeToL2Setup:")) << m.first;
  }
  // A dirty `to` word is no address at all: refused before any module screen.
  const auto dirty = withByte(data, 200, 0x01);
  const EmbeddedRun run = signEmbedded(catalog, "safe_factory", tx, &dirty);
  EXPECT_EQ(run.message, "ERC-7730 calldata does not match definition")
      << dump(run);
  EXPECT_FALSE(run.signature);
  EXPECT_FALSE(run.shows("SafeToL2Setup:"));
  EXPECT_FALSE(run.shows("full authority")) << dump(run);
  for (const auto& title : run.titles)
    EXPECT_EQ(std::string::npos, title.find("DELEGATECALL")) << dump(run);
}

// G13: a real Safe execTransaction (tx 0x1084535e...) of an ERC-20 transfer,
// with the registry's execTransaction format bound to that Safe.
TEST_F(EmbeddedTest, SafeExecOfATokenTransferNamesTheRecipient) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_a");
  catalog.add("token_transfer");
  const EmbeddedRun run =
      signEmbedded(catalog, "safe_exec_a", realTx("safe_exec_transfer"));
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Transaction:\nTo "
                        "0x8292Bb45bf1Ee4d140127049757C2E0fF06317eD\n"
                        "Function 0xa9059cbb\nData 68 bytes\nValue 0 Wei\nAs "
                        "0xE9619c0450Fd890E28a5baA09Ab2e83e6A02C3fD"))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Inner action", "Send"));
  // RECIPIENT: the token goes to someone other than the signing account.
  EXPECT_TRUE(hasScreen(run, "Inner field",
                        "To:\n0xbd757963C857c884153d24B4589A94F45762e7D5\n"
                        "NOT this wallet"))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Inner field",
                        "Amount:\n894300000000000000\nunknown token\n"
                        "0x8292Bb45bf1Ee4d140127049757C2E0fF06317eD"));
  // The addressName without the flag only marks the signer.
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Execution signer:\n"
                        "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8\n"
                        "(this wallet)"));
}

// The Safe's inner approve(max) spends the Safe's funds, not the signer's: the
// warning says so. The inner definition is the token_transfer program with its
// selector changed to approve(); the ABI types are the same.
TEST_F(EmbeddedTest, SafeExecInnerUnlimitedApproveNamesTheSafesFunds) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_a");
  const uint8_t approve[4] = {0x09, 0x5e, 0xa7, 0xb3};
  for (const auto& p : e7730v::kPrograms) {
    if (strcmp(p.name, "token_transfer") != 0) continue;
    auto program = unhex(p.hex);
    ASSERT_GE(program.size(), 42u);
    memcpy(program.data() + 38, approve, 4);
    catalog.add(program);
    break;
  }
  ASSERT_EQ(2u, catalog.entries.size());
  const auto& tx = realTx("safe_exec_transfer");
  auto data = unhex(tx.data);
  // The inner call's selector, then its amount word: 2^256-1.
  ASSERT_EQ(data[356], 0xa9);
  memcpy(data.data() + 356, approve, 4);
  memset(data.data() + 356 + 36, 0xff, 32);
  const EmbeddedRun run = signEmbedded(catalog, "safe_exec_a", tx, &data);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(
      run, "UNLIMITED approval",
      "Allow 0xbd757963C857c884153d24B4589A94F45762e7D5 to spend ALL the "
      "Safe's 0x8292Bb45bf1Ee4d140127049757C2E0fF06317eD"))
      << dump(run);
  EXPECT_FALSE(run.shows("ALL your")) << dump(run);
}

// G13: a real Safe execTransaction sending ETH with no data (tx
// 0xeae0a9cc...): a CALL with no data only moves the value, all of which the
// device shows without an inner definition. A DELEGATECALL is still refused.
TEST_F(EmbeddedTest, SafeSendOfEthNeedsNoInnerDefinition) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_b");
  const auto& tx = realTx("safe_exec_native");
  const EmbeddedRun run = signEmbedded(catalog, "safe_exec_b", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Transaction:\nTo "
                        "0xb47CFCf8181D36117142b83D31BBBF63B1b250fE\nNo data\n"
                        "Value 1.765246451935994706 ETH\nAs "
                        "0x0DA96062099823ae487aeb33DA6331B8B5001c48"))
      << dump(run);
  EXPECT_TRUE(run.depths.empty());

  // operation = 1 (argument word 3): the empty call runs `to`'s code as the
  // Safe.
  const auto delegate = withByte(unhex(tx.data), 4 + 127, 1);
  const EmbeddedRun refused =
      signEmbedded(catalog, "safe_exec_b", tx, &delegate);
  EXPECT_EQ(refused.message, "DELEGATECALL cannot be clear-signed")
      << dump(refused);
  EXPECT_FALSE(refused.signature);
}

TEST_F(EmbeddedTest, ASafeExecShowsTheSignedValueWhateverTheDefinitionSays) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_b_no_value");
  const auto& tx = realTx("safe_exec_native");
  const EmbeddedRun run = signEmbedded(catalog, "safe_exec_b_no_value", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  const auto pages = screens(run);
  EXPECT_TRUE(std::any_of(pages.begin(), pages.end(), [](const auto& page) {
    return page.first == "Signer field" &&
           page.second.find("Value 1.765246451935994706 ETH\n") !=
               std::string::npos;
  })) << dump(run);
}

// G13: a Safe calling itself (tx 0x5e3b4323...: the Safe executes
// addOwnerWithThreshold on its own address). The inner callee is the
// transaction's `to`, so the registry format bound to that Safe binds the
// inner call too; no proxy rule is involved.
TEST_F(EmbeddedTest, ASafeCallingItselfIsBoundToThatSafe) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_c");
  catalog.add("safe_add_owner");
  const auto& tx = realTx("safe_exec_self");
  const EmbeddedRun run = signEmbedded(catalog, "safe_exec_c", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Transaction:\nTo "
                        "0x7EF04d8026b553D7AB16C6D4f91878F5345E142b\n"
                        "Function 0x0d582f13\nData 68 bytes\nValue 0 Wei\nAs "
                        "0x7EF04d8026b553D7AB16C6D4f91878F5345E142b"))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Inner action", "Add signer"));
  EXPECT_TRUE(hasScreen(run, "Inner field",
                        "Signer:\n0x1C41D4fAA2419a062EEA24A2c663cD7ac82EeE6f"));
  EXPECT_TRUE(hasScreen(run, "Inner field", "New threshold:\n1"));
  EXPECT_EQ(run.depths, std::vector<uint32_t>{1});

  // The same call made to another address, and a host that answers with this
  // Safe's definition anyway: the device binds the inner definition to the
  // callee in the signed calldata, and refuses.
  auto elsewhere = unhex(tx.data);
  elsewhere[4 + 31] ^= 0x01;
  catalog.entries.back().contract.assign(elsewhere.begin() + 16,
                                         elsewhere.begin() + 36);
  const EmbeddedRun refused =
      signEmbedded(catalog, "safe_exec_c", tx, &elsewhere);
  EXPECT_EQ(refused.message, "ERC-7730 inner definition does not match")
      << dump(refused);
  EXPECT_FALSE(refused.signature);
  EXPECT_FALSE(refused.shows("Add signer"));
}

// A KeepKey-signed outer call lends nothing to an inner definition from a
// signer the user loaded: not on arrival, and not later in the same review.
TEST_F(EmbeddedTest, ACertifiedOuterCallDoesNotLiftTheInnerGate) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_c");
  catalog.certified = false;
  catalog.add("safe_add_owner");
  for (bool arrives_advanced : {false, true}) {
    SCOPED_TRACE(arrives_advanced);
    ASSERT_TRUE(storage_setPolicy("AdvancedMode", arrives_advanced));
    ASSERT_TRUE(signed_metadata_store_signer(3, catalog.fixture.delegate.pubkey,
                                             "Approved signer", nullptr, 0, 0,
                                             0, false));
    bool turned_off = false;
    kk_test_set_poll_hook([&] {
      if (arrives_advanced && !turned_off &&
          erc7730_workflow_state()->depth == 1)
        turned_off = storage_setPolicy("AdvancedMode", false);
    });
    const EmbeddedRun run =
        signEmbedded(catalog, "safe_exec_c", realTx("safe_exec_self"));
    kk_test_set_poll_hook(nullptr);
    EXPECT_EQ(arrives_advanced, turned_off);
    // With the policy off a loaded signer's signature does not even verify.
    EXPECT_EQ(run.message, arrives_advanced
                               ? "AdvancedMode required for ERC-7730"
                               : "Inner call cannot be clear-signed")
        << dump(run);
    EXPECT_FALSE(run.signature);
    EXPECT_EQ(arrives_advanced, hasScreen(run, "Inner action", "Add signer"));
  }
}

// An empty inner call is described only where the device knows what it does:
// no callee at all, or a Safe's CALL. The real 0x request with its route
// emptied names a callee and is refused.
TEST_F(EmbeddedTest, AnEmptyCallElsewhereIsRefused) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("zeroex_exec");
  const auto& tx = realTx("zeroex_allowance_holder");
  auto empty = unhex(tx.data);
  empty.resize(4 + 6 * 32);  // the head, then a zero-length route
  std::fill(empty.end() - 32, empty.end(), 0);
  const EmbeddedRun run = signEmbedded(catalog, "zeroex_exec", tx, &empty);
  EXPECT_EQ(run.code, FailureType_Failure_Other) << dump(run);
  EXPECT_EQ(run.message, "Inner call cannot be clear-signed");
  EXPECT_FALSE(run.signature);
}

// G02: the real SwapRouter02 multicall (tx 0x27ee4abb...): each element of
// bytes[] is a call to the router, clear-signed with its own definition,
// numbered by the device.
TEST_F(EmbeddedTest, EveryMulticallStepIsClearSigned) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("router02_multicall");
  catalog.add("router02_exact_input");
  catalog.add("router02_unwrap");
  const EmbeddedRun run =
      signEmbedded(catalog, "router02_multicall", realTx("router02_multicall"));
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  const auto shown = screens(run);
  ASSERT_EQ(titlesOf(run),
            (std::vector<std::string>{
                "Verified by KeepKey", "Contract action", "Signer field",
                "Signer field 1 of 2", "Verified by KeepKey", "Inner action",
                "Inner field", "Inner field", "Inner field", "Inner field",
                "Signer field 2 of 2", "Verified by KeepKey", "Inner action",
                "Inner field", "Inner field", "Send", "Transaction"}))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Deadline:\n2026-10-29 23:35:24 UTC\n(1793316924)"));
  EXPECT_TRUE(hasScreen(run, "Signer field 1 of 2",
                        "Step:\nTo 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45\n"
                        "Function 0xb858183f\nData 292 bytes\nValue 0 Wei\nAs "
                        "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"));
  EXPECT_TRUE(
      hasScreen(run, "Inner field", "Amount in:\n9021218118690331531673"));
  EXPECT_TRUE(
      hasScreen(run, "Inner field", "Minimum out:\n3750489828061637096"));
  EXPECT_TRUE(hasScreen(run, "Signer field 2 of 2",
                        "Step:\nTo 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45\n"
                        "Function 0x49404b7c\nData 68 bytes\nValue 0 Wei\nAs "
                        "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"));
  EXPECT_TRUE(
      hasScreen(run, "Inner field", "Minimum:\n3.750489828061637096 ETH"));
  EXPECT_EQ(shown[7].second,
            "Recipient:\n0x0000000000000000000000000000000000000002");
  EXPECT_EQ(shown[14].second,
            "Recipient:\n0xB3ddeC0cCC5C3ba733FCdf5a15f98c95Ec5a5FdB\n"
            "NOT this wallet");
  EXPECT_EQ(run.depths, (std::vector<uint32_t>{1, 1}));
}

// Calls nest two levels below the transaction (a Safe executing the real
// multicall, whose steps are level 2) and no deeper: a third level is
// refused before anything is signed and is never asked for.
TEST_F(EmbeddedTest, CallsNestTwoLevelsAndNoDeeper) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  for (const char* name : {"safe_exec_a", "safe_exec_b", "router02_multicall",
                           "router02_exact_input", "router02_unwrap"})
    catalog.add(name);
  const EmbeddedRun run =
      signEmbedded(catalog, "safe_exec_a", realTx("safe_exec_multicall"));
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_EQ(run.depths, (std::vector<uint32_t>{1, 2, 2}));
  EXPECT_TRUE(hasScreen(run, "Inner field 2 of 2",
                        "Step:\nTo 0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45\n"
                        "Function 0x49404b7c\nData 68 bytes\nValue 0 Wei\nAs "
                        "0xE9619c0450Fd890E28a5baA09Ab2e83e6A02C3fD"))
      << dump(run);
  EXPECT_TRUE(
      hasScreen(run, "Inner field",
                "Recipient:\n0xB3ddeC0cCC5C3ba733FCdf5a15f98c95Ec5a5FdB\n"
                "NOT this wallet"));
  // After both levels the outer program resumes at its next field.
  EXPECT_TRUE(hasScreen(run, "Signer field", "Gas amount:\n0"));

  const EmbeddedRun deeper =
      signEmbedded(catalog, "safe_exec_a", realTx("safe_exec_safe_multicall"));
  EXPECT_EQ(deeper.code, FailureType_Failure_Other) << dump(deeper);
  EXPECT_EQ(deeper.message, "Inner call cannot be clear-signed");
  EXPECT_FALSE(deeper.signature);
  EXPECT_EQ(deeper.depths, (std::vector<uint32_t>{1, 2}));
}

// A Safe below the transaction reads its own operation word: Safe A executing
// Safe B's DELEGATECALL of the real transfer is named and refused at Safe B.
TEST_F(EmbeddedTest, AnInnerSafeDelegatecallIsRefused) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  for (const char* name : {"safe_exec_a", "safe_exec_b", "token_transfer"})
    catalog.add(name);
  const EmbeddedRun run = signEmbedded(catalog, "safe_exec_a",
                                       realTx("safe_exec_safe_delegatecall"));
  EXPECT_EQ(run.message, "DELEGATECALL cannot be clear-signed") << dump(run);
  EXPECT_FALSE(run.signature);
  EXPECT_TRUE(run.shows("as the Safe, with its full authority."));
  EXPECT_EQ(run.depths, std::vector<uint32_t>{1});
}

// G06: the swaps.pro 0x request: AllowanceHolder.exec of Settler.execute,
// whose slippage struct says what is bought and for whom.
TEST_F(EmbeddedTest, ZeroExSwapNamesWhatIsBoughtAndForWhom) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("zeroex_exec");
  catalog.add("zeroex_settler");
  const auto& tx = realTx("zeroex_allowance_holder");
  const EmbeddedRun run = signEmbedded(catalog, "zeroex_exec", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Inner field", "Sell:\n10 ETH")) << dump(run);
  EXPECT_TRUE(
      hasScreen(run, "Inner field", "Receive at least:\n22632.193356 USDC"));
  // The capture's account is not this test wallet.
  EXPECT_TRUE(hasScreen(run, "Inner field",
                        "Recipient:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
                        "\nNOT this wallet"));

  // The same request paying out to the signing account.
  static const uint8_t signer[20] = {0x73, 0xd0, 0x38, 0x5f, 0x4d, 0x8e, 0x00,
                                     0xc5, 0xe6, 0x50, 0x4c, 0x60, 0x30, 0xf4,
                                     0x7b, 0xf6, 0x21, 0x27, 0x36, 0xa8};
  auto mine = unhex(tx.data);
  memcpy(mine.data() + 4 + 196 + 12, signer, 20);
  const EmbeddedRun own = signEmbedded(catalog, "zeroex_exec", tx, &mine);
  ASSERT_EQ(own.code, (FailureType)0) << dump(own);
  ASSERT_TRUE(own.signature) << dump(own);
  EXPECT_TRUE(hasScreen(own, "Inner field",
                        "Recipient:\n0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"
                        "\n(this wallet)"));
}

// G07: the swaps.pro CoW EthFlow order. Its definition states the order
// sells exactly the transaction's ETH (TX_VALUE): the device checks it, shows
// the amount as the sale, and the certified review drops the "Send 10 ETH to
// <contract>" screen; the fee screen still states the 10 ETH.
TEST_F(EmbeddedTest, CowOrderSellsExactlyTheTransactionValue) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("cow_ethflow");
  const auto& tx = realTx("cow_ethflow");
  const EmbeddedRun run = signEmbedded(catalog, "cow_ethflow", tx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_EQ(titlesOf(run), (std::vector<std::string>{
                               "Verified by KeepKey", "Contract action",
                               "Signer field", "Signer field", "Signer field",
                               "Signer field", "Signer field", "Transaction"}))
      << dump(run);
  EXPECT_TRUE(hasScreen(run, "Signer field", "Sell:\n10 ETH"));
  EXPECT_TRUE(
      hasScreen(run, "Signer field", "Receive at least:\n23072.465013 USDC"));
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Valid until:\n2026-10-29 22:00:00 UTC\n(1793311200)"));
  EXPECT_TRUE(hasScreen(run, "Signer field",
                        "Receiver:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
                        "\nNOT this wallet"));
  // No Send screen: the fee screen names the contract that receives the ETH.
  EXPECT_TRUE(
      run.shows("Send 10 ETH to "
                "0xbA3cB449bD2B4ADddBc894D8697F5170800EAdeC from your "
                "wallet"))
      << dump(run);

  // Any other value is refused when the field is reached.
  const EmbeddedRun other =
      signEmbedded(catalog, "cow_ethflow", tx, nullptr, "0x8ac7230489e80001");
  EXPECT_EQ(other.code, FailureType_Failure_SyntaxError) << dump(other);
  EXPECT_EQ(other.message, "ERC-7730 value does not match the call");
  EXPECT_FALSE(other.signature);

  // Block 6 tests-docs.6: the Transaction page is the last consent once the
  // Send screen is dropped. Declining it signs nothing.
  int before = 0;
  while (before < (int)run.titles.size() &&
         run.titles[before].compare(0, 11, "Transaction") != 0)
    before++;
  ASSERT_LT(before, (int)run.titles.size()) << dump(run);
  const EmbeddedRun declined =
      signEmbedded(catalog, "cow_ethflow", tx, nullptr, nullptr, before);
  EXPECT_EQ(declined.code, FailureType_Failure_ActionCancelled)
      << dump(declined);
  EXPECT_FALSE(declined.signature);
  EXPECT_EQ(declined.bodies.size(), (size_t)before + 1) << dump(declined);

  // The compact review signs what the runtime tier's full review signs.
  EmbeddedCatalog runtime;
  runtime.fixture = catalog.fixture;
  runtime.certified = false;
  runtime.add("cow_ethflow");
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(signed_metadata_store_signer(3, catalog.fixture.delegate.pubkey,
                                           "Approved signer", nullptr, 0, 0, 0,
                                           false));
  const EmbeddedRun full = signEmbedded(runtime, "cow_ethflow", tx);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  ASSERT_EQ(full.code, (FailureType)0) << dump(full);
  EXPECT_TRUE(
      hasScreen(full, "Send",
                "Send 10 ETH to 0xbA3cB449bD2B4ADddBc894D8697F5170800EAdeC"))
      << dump(full);
  ASSERT_TRUE(full.signature);
  EXPECT_EQ(run.sig, full.sig);
}

// Block 6 tests-docs.6: ERC-721 approve(to, tokenId) shares approve()'s
// selector. A KeepKey-certified definition that shows the second word as an
// nftName token id lifts the UNLIMITED warning an ENS-style id of 2^255 or
// more would get; the runtime tier never does. Both sign the same bytes.
TEST_F(EmbeddedTest, ReviewB6CertifiedNftApprovalOfAHighTokenId) {
  // compile_calldata("approve(address to,uint256 tokenId)", chain 1, the
  // collection): Operator (addressName), Token (nftName, collection @.to).
  static const char kNftApprove[] =
      "433737330102000100000000000000000001387c41b0b2f1128de44db1bcf8baad085f"
      "26392c095ea7b30000000000000000000000000000000000000000000000000000000"
      "0c3c6fbb4afcb074b28066982502c78c6b580de1827f15dc594b9e30600593aa6ad99"
      "f01f8f87d432c0e2f4ffe92e6c5611aa7ec3e5811e4721a8045a20cf0c98e3b0c4429"
      "8fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550000000100000000"
      "000000000701000000200003000b417070726f7665204e465400084f70657261746f72"
      "0005546f6b656e020000001d000308000000010002000003000000000000000001010000"
      "0000000000030000001800030101ffff01000000000101ffff01000000010200000206"
      "0000001400020a00010101000004000201010001030100020700000022000401000000"
      "ffffffff040000010000ffff040000020001ffff0a00ffffffffffff08000000210001"
      "01001c0000000000000001387c41b0b2f1128de44db1bcf8baad085f26392c09000000"
      "160003000300030000000000020004000102000000000b";
  // approve(0x1111...1111, 2^255 + 1001) on the collection.
  static const e7730v::Tx kTx = {
      "nft_approve",
      "test",
      1,
      "387c41b0b2f1128de44db1bcf8baad085f26392c",
      "0x0",
      "095ea7b300000000000000000000000011111111111111111111111111111111111111"
      "1180000000000000000000000000000000000000000000000000000000000003e9"};
  const auto program = unhex(kNftApprove);
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add(program);
  const EmbeddedRun run = signEmbedded(catalog, "nft_approve", kTx);
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  ASSERT_TRUE(run.signature) << dump(run);
  const std::vector<std::string> titles = titlesOf(run);
  ASSERT_FALSE(titles.empty()) << dump(run);
  EXPECT_EQ(titles[0], "Token approval") << dump(run);
  EXPECT_EQ(std::count(titles.begin(), titles.end(), "Verified by KeepKey"), 1);
  EXPECT_EQ(0, std::count(titles.begin(), titles.end(), "UNLIMITED approval"))
      << dump(run);
  EXPECT_TRUE(
      run.shows("57896044618658097711785492504343953926634992332820282"
                "019728792003956564820969"))
      << dump(run);

  EmbeddedCatalog runtime;
  runtime.fixture = catalog.fixture;
  runtime.certified = false;
  runtime.add(program);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(signed_metadata_store_signer(3, catalog.fixture.delegate.pubkey,
                                           "Approved signer", nullptr, 0, 0, 0,
                                           false));
  const EmbeddedRun warned = signEmbedded(runtime, "nft_approve", kTx);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
  ASSERT_EQ(warned.code, (FailureType)0) << dump(warned);
  const auto warned_titles = titlesOf(warned);
  ASSERT_FALSE(warned_titles.empty()) << dump(warned);
  EXPECT_EQ(warned_titles.front(), "UNLIMITED approval") << dump(warned);
  ASSERT_TRUE(warned.signature);
  EXPECT_EQ(run.sig, warned.sig);
}

// On the runtime tier the same definition annotates only: the amount screen
// and the raw-data review stay (AdvancedMode).
TEST_F(EmbeddedTest, ARuntimeSignerNeverDropsTheAmountScreen) {
  ScopedWallet wallet;
  catalog.certified = false;
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  ASSERT_TRUE(signed_metadata_store_signer(3, catalog.fixture.delegate.pubkey,
                                           "Approved signer", nullptr, 0, 0, 0,
                                           false));
  catalog.add("cow_ethflow");
  const EmbeddedRun run =
      signEmbedded(catalog, "cow_ethflow", realTx("cow_ethflow"));
  ASSERT_EQ(run.code, (FailureType)0) << dump(run);
  EXPECT_TRUE(run.signature);
  EXPECT_TRUE(hasScreen(run, "Signer field", "Sell:\n10 ETH"));
  EXPECT_TRUE(hasScreen(
      run, "Send", "Send 10 ETH to 0xbA3cB449bD2B4ADddBc894D8697F5170800EAdeC"))
      << dump(run);
  // Keccak-256 of the complete cow_ethflow calldata, including its selector.
  EXPECT_TRUE(hasScreen(
      run, "Ethereum Data Hash",
      "1FD3070A956729AFEA12D0A3C4E1860DC1942C70ABBF1398780479C348652968"))
      << dump(run);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));
}

// An inner transfer() or approve() that the device reads itself is a token
// call only as a top-level one is (ethereum.c): to a contract, moving no
// native value. 0xEeee..EEeE is the usual stand-in for the chain's coin, not
// a contract, so nothing may read as sending or approving "ETH" there. Both
// are refused as any inner call the device cannot read.
TEST_F(EmbeddedTest, AnInnerTokenCallIsReadOnlyAsAtTopLevel) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_a");
  const auto& tx = realTx("safe_exec_transfer");
  const auto transfer = unhex(tx.data);
  ASSERT_EQ(transfer[356], 0xa9);
  auto approve = transfer;
  const uint8_t selector[4] = {0x09, 0x5e, 0xa7, 0xb3};
  memcpy(approve.data() + 356, selector, 4);
  auto unlimited = approve;
  memset(unlimited.data() + 356 + 36, 0xff, 32);

  // Controls: with no inner definition the device reads each itself.
  const EmbeddedRun sent = signEmbedded(catalog, "safe_exec_a", tx);
  ASSERT_EQ(sent.code, (FailureType)0) << dump(sent);
  EXPECT_TRUE(sent.signature);
  EXPECT_TRUE(hasScreen(sent, "Token transfer",
                        "Sends 894300000000000000\nunknown token\n"
                        "0x8292Bb45bf1Ee4d140127049757C2E0fF06317eD\n"
                        "To 0xbd757963C857c884153d24B4589A94F45762e7D5"))
      << dump(sent);
  const EmbeddedRun approved =
      signEmbedded(catalog, "safe_exec_a", tx, &approve);
  ASSERT_EQ(approved.code, (FailureType)0) << dump(approved);
  EXPECT_TRUE(approved.signature);
  const auto titles = titlesOf(approved);
  EXPECT_EQ(1, std::count(titles.begin(), titles.end(),
                          std::string("Token approval")))
      << dump(approved);
  const EmbeddedRun all = signEmbedded(catalog, "safe_exec_a", tx, &unlimited);
  ASSERT_EQ(all.code, (FailureType)0) << dump(all);
  EXPECT_TRUE(all.signature);
  EXPECT_TRUE(hasScreen(
      all, "UNLIMITED approval",
      "Allow 0xbd757963C857c884153d24B4589A94F45762e7D5 to spend ALL the "
      "Safe's 0x8292Bb45bf1Ee4d140127049757C2E0fF06317eD"))
      << dump(all);

  for (const auto& base : {transfer, approve, unlimited}) {
    auto placeholder = base;
    memset(placeholder.data() + 16, 0xee, 20);  // `to`, argument word 0
    auto valued = base;
    valued[4 + 63] = 1;  // `value`, argument word 1: 1 wei
    for (const auto* data : {&placeholder, &valued}) {
      const EmbeddedRun run = signEmbedded(catalog, "safe_exec_a", tx, data);
      EXPECT_EQ(run.code, FailureType_Failure_Other) << dump(run);
      EXPECT_EQ(run.message, "Inner call cannot be clear-signed");
      EXPECT_FALSE(run.signature);
      EXPECT_FALSE(run.shows(" ETH")) << dump(run);
      for (const auto& title : titlesOf(run)) {
        EXPECT_NE(title, "Token transfer") << dump(run);
        EXPECT_NE(title, "Token approval") << dump(run);
        EXPECT_NE(title, "UNLIMITED approval") << dump(run);
      }
    }
  }
}

namespace {

// The first raw page whose title starts with `title`, or -1.
int pageOf(const EmbeddedRun& run, const std::string& title) {
  for (size_t i = 0; i < run.titles.size(); i++)
    if (run.titles[i].compare(0, title.size(), title) == 0) return (int)i;
  return -1;
}

}  // namespace

// Declining a page the device words itself, for an inner call no definition
// describes, ends the review there and signs nothing.
TEST_F(EmbeddedTest, DecliningADeviceReadTokenCallSignsNothing) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("safe_exec_a");
  const auto& tx = realTx("safe_exec_transfer");
  const auto transfer = unhex(tx.data);
  auto approve = transfer;
  const uint8_t selector[4] = {0x09, 0x5e, 0xa7, 0xb3};
  memcpy(approve.data() + 356, selector, 4);
  const std::vector<std::pair<const std::vector<uint8_t>*, const char*>> cases =
      {{&transfer, "Token transfer"}, {&approve, "Token approval"}};
  for (const auto& c : cases) {
    const EmbeddedRun all = signEmbedded(catalog, "safe_exec_a", tx, c.first);
    ASSERT_TRUE(all.signature) << c.second << dump(all);
    const int page = pageOf(all, c.second);
    ASSERT_GE(page, 0) << c.second << dump(all);
    const EmbeddedRun run =
        signEmbedded(catalog, "safe_exec_a", tx, c.first, nullptr, page);
    EXPECT_EQ(run.code, FailureType_Failure_ActionCancelled)
        << c.second << dump(run);
    EXPECT_FALSE(run.signature) << c.second;
    ASSERT_EQ(run.titles.size(), (size_t)page + 1u) << c.second << dump(run);
    EXPECT_EQ(pageOf(run, c.second), page) << c.second;
  }
}

// ── SafeTx typed data under a certified Safe definition ──
namespace {

// SafeTx for the Safe 0x11..11 on chain 1, with the Safe definition of
// deps/python-keepkey/tests/test_msg_ethereum_erc7730_safe.py (SAFE_DESCRIPTOR:
// calldata of `data`, calleePath "to", amountPath "value", spenderPath
// "@.to"), compiled by keepkeylib.erc7730_compiler.compile_eip712.
const char kSafeTxProgram[] =
    "433737330102000200000000000000000001111111111111111111111111111111111111"
    "1111bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8d1b4"
    "46dee9a35deeceeda27bc8dc647ba1529bc0c5db02f7f308bd8e0891189fad99f01f8f87"
    "d432c0e2f4ffe92e6c5611aa7ec3e5811e4721a8045a20cf0c98b9bcefe09d6c151a5ea8"
    "a400f5cd4ca4677853c00f0316e9e850f159d27134490000000100000000000000000801"
    "0000003300030018417070726f76652053616665207472616e73616374696f6e00095361"
    "66652063616c6c000a53616665206e6f6e63650200000065000b0800000001000a000003"
    "000000000000000001010000000000000006000000000000000001000800000000000001"
    "010000000000000001010000000000000001010000000000000003000000000000000003"
    "0000000000000000010100000000000000030000002a00050101ffff01000000020101ff"
    "ff01000000000101ffff0100000001020000020101ffff0100000009040000001d000207"
    "0001010500141111111111111111111111111111111111111111060000001c00020d0004"
    "010100000f0100011101000212010003010001010100040700000022000401000000ffff"
    "ffff040000010000ffff040000020001ffff0a00ffffffffffff080000002f000301001c"
    "000000000000000111111111111111111111111111111111111111110200040301000002"
    "00040401000109000000160003000b000500020000000200040003020000010018";
// The same with amountPath "gasPrice" and spenderPath "refundReceiver": a
// defective definition, whose two leaves the device's own values replace.
const char kSafeTxGasRolesProgram[] =
    "433737330102000200000000000000000001111111111111111111111111111111111111"
    "1111bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d860d4"
    "1cdf208d96ee42022739b00d55cb3584e864bd8ad2eae6f528b92ee34097ad99f01f8f87"
    "d432c0e2f4ffe92e6c5611aa7ec3e5811e4721a8045a20cf0c98b9bcefe09d6c151a5ea8"
    "a400f5cd4ca4677853c00f0316e9e850f159d27134490000000100000000000000000801"
    "0000003300030018417070726f76652053616665207472616e73616374696f6e00095361"
    "66652063616c6c000a53616665206e6f6e63650200000065000b0800000001000a000003"
    "000000000000000001010000000000000006000000000000000001000800000000000001"
    "010000000000000001010000000000000001010000000000000003000000000000000003"
    "0000000000000000010100000000000000030000002f00050101ffff01000000020101ff"
    "ff01000000000101ffff01000000060101ffff01000000080101ffff0100000009040000"
    "001d0002070001010500141111111111111111111111111111111111111111060000001c"
    "00020d0004010100000f0100011101000212010003010001010100040700000022000401"
    "000000ffffffff040000010000ffff040000020001ffff0a00ffffffffffff080000002f"
    "000301001c00000000000000011111111111111111111111111111111111111111020004"
    "030100000200040401000109000000160003000b00050002000000020004000302000001"
    "0018";

enum SafeTxMember {
  kTo,
  kValue,
  kData,
  kOperation,
  kSafeTxGas,
  kBaseGas,
  kGasPrice,
  kGasToken,
  kRefundReceiver,
  kNonce
};

// The message's ten leaves, in member order, as the device hashes them.
struct SafeTx {
  std::vector<std::vector<uint8_t>> m;
  SafeTx(const std::vector<uint8_t>& to, const std::vector<uint8_t>& data)
      : m(10, std::vector<uint8_t>(32, 0)) {
    m[kTo] = to;
    m[kData] = data;
    m[kOperation] = {0};
    m[kGasToken] = m[kRefundReceiver] = std::vector<uint8_t>(20, 0);
    m[kNonce][31] = 12;
  }
};

EthereumTypedDataStructAck safeTxStruct(const char* name) {
  EthereumTypedDataStructAck ack{};
  auto add = [&ack](const char* member,
                    EthereumTypedDataStructAck_EthereumDataType type,
                    uint32_t size) {
    auto& m = ack.members[ack.members_count++];
    strcpy(m.name, member);
    m.type.data_type = type;
    m.type.has_size = size != 0;
    m.type.size = size;
  };
  const auto uint = EthereumTypedDataStructAck_EthereumDataType_UINT;
  const auto address = EthereumTypedDataStructAck_EthereumDataType_ADDRESS;
  if (strcmp(name, "EIP712Domain") == 0) {
    add("chainId", uint, 32);
    add("verifyingContract", address, 0);
  } else if (strcmp(name, "SafeTx") == 0) {
    add("to", address, 0);
    add("value", uint, 32);
    add("data", EthereumTypedDataStructAck_EthereumDataType_BYTES, 0);
    add("operation", uint, 1);
    add("safeTxGas", uint, 32);
    add("baseGas", uint, 32);
    add("gasPrice", uint, 32);
    add("gasToken", address, 0);
    add("refundReceiver", address, 0);
    add("nonce", uint, 32);
  }
  return ack;
}

// The value of a SafeTx leaf the device asks for: the domain's chainId or
// verifyingContract, or a message member. Any other request is refused
// before anything is copied.
bool safeTxLeaf(const SafeTx& tx, const Eip712Next* next,
                EthereumTypedDataValueAck* ack) {
  if (next->member_path_len != 2 || next->has_value_offset ||
      next->member_path[0] > 1 ||
      (next->member_path[0] == 0 && next->member_path[1] > 1) ||
      (next->member_path[0] == 1 && next->member_path[1] >= tx.m.size())) {
    ADD_FAILURE() << "Invalid SafeTx value request";
    return false;
  }
  const std::vector<uint8_t> leaf =
      next->member_path[0] == 1   ? tx.m[next->member_path[1]]
      : next->member_path[1] == 0 ? word(1)
                                  : std::vector<uint8_t>(20, 0x11);
  if (leaf.size() > sizeof(ack->value.bytes)) {
    ADD_FAILURE() << "SafeTx leaf of " << leaf.size() << " bytes";
    return false;
  }
  *ack = {};
  ack->value.size = (pb_size_t)leaf.size();
  if (!leaf.empty()) memcpy(ack->value.bytes, leaf.data(), leaf.size());
  return true;
}

// Signs `tx` as typed data: with `program` certified and preloaded, inner
// definitions answered from `catalog` as signEmbedded() answers them, or with
// no program streamed plainly. The first `accept` pages are approved and the
// next one is declined. `inject`, when set, runs before each host answer and
// returns true once it has sent something of its own.
EmbeddedRun signSafeTx(const EmbeddedCatalog& catalog, const char* program,
                       const SafeTx& tx, int accept = 200,
                       std::function<bool()> inject = {}) {
  EmbeddedRun run;
  EmbeddedEntry outer;
  if (program) {
    const auto bytes = unhex(program);
    outer.envelope = certifiedEnvelope(
        catalog.fixture, bytes,
        rootCert(catalog.fixture.root_key, catalog.fixture.delegate.pubkey));
    outer.id = digest(outer.envelope);
  }
  fsm_test_clearLastFailure();
  if (!kkconfirm_preload(accept, 0)) {
    ADD_FAILURE() << "Confirmation preload failed";
    return run;
  }
  bool pending = false;
  EthereumClearSignDefinitionRequest request{};
  // Either kind of signature counts: a transaction signature must not
  // escape a review that promises nothing is signed.
  kk_test_set_message_hook([&](MessageType id, const void* msg) {
    if (id == MessageType_MessageType_EthereumClearSignDefinitionRequest) {
      request = *(const EthereumClearSignDefinitionRequest*)msg;
      pending = true;
    } else if (id == MessageType_MessageType_EthereumTypedDataSignature) {
      run.captureTypedSignature(
          *static_cast<const EthereumTypedDataSignature*>(msg));
    } else if (id == MessageType_MessageType_EthereumTxRequest) {
      run.captureSignature(*static_cast<const EthereumTxRequest*>(msg));
    }
  });
  kkconfirm_capture_start();
  for (uint32_t offset = 0; program && offset < outer.envelope.size();) {
    EthereumClearSignDefinitionChunk part;
    if (!chunkFrom(outer, offset, ERC7730_TRANSPORT_CHUNK_MAX, &part)) break;
    EthereumClearSignDefinition chunk{};
    chunk.definition_id.size = 32;
    memcpy(chunk.definition_id.bytes, part.definition_id.bytes, 32);
    chunk.offset = part.offset;
    chunk.total_length = part.total_length;
    chunk.data.size = part.data.size;
    memcpy(chunk.data.bytes, part.data.bytes, part.data.size);
    fsm_msgEthereumClearSignDefinition(&chunk);
    if (fsm_test_lastFailureCode() != 0) break;
    offset += part.data.size;
  }
  if (fsm_test_lastFailureCode() == 0) {
    EthereumSignTypedData start{};
    const uint32_t path[5] = {0x8000002c, 0x8000003c, 0x80000000, 0, 0};
    memcpy(start.address_n, path, sizeof(path));
    start.address_n_count = 5;
    strcpy(start.primary_type, "SafeTx");
    start.has_metamask_v4_compat = true;
    start.metamask_v4_compat = true;
    fsm_msgEthereumSignTypedData(&start);
  }
  Erc7730Workflow* workflow = erc7730_workflow_state();
  for (int guard = 0; guard < 20000 && fsm_test_lastFailureCode() == 0;
       guard++) {
    uint8_t id_wanted[32];
    uint32_t offset = 0, total = 0;
    if (inject && inject()) {
      inject = {};
      continue;
    }
    if (workflow->phase == ERC7730_WORKFLOW_FETCH && pending) {
      pending = false;
      const EmbeddedEntry* entry =
          !request.has_definition_id
              ? catalog.byLookup(request.contract_address.bytes,
                                 request.selector_or_type_hash.bytes)
          : program &&
                  memcmp(request.definition_id.bytes, outer.id.data(), 32) == 0
              ? &outer
              : catalog.byId(request.definition_id.bytes);
      EthereumClearSignDefinitionChunk chunk{};
      if (entry) {
        if (!chunkFrom(*entry, request.offset, request.length, &chunk)) break;
      } else {
        chunk.definition_id.size = 32;  // none: an empty chunk
      }
      fsm_msgEthereumClearSignDefinitionChunk(&chunk);
    } else if (erc7730_workflow_waiting(workflow, id_wanted, &offset, &total)) {
      pending = false;
      const EmbeddedEntry* entry =
          program && memcmp(id_wanted, outer.id.data(), 32) == 0
              ? &outer
              : catalog.byId(id_wanted);
      if (!entry) break;
      EthereumClearSignDefinitionChunk chunk;
      if (!chunkFrom(*entry, offset, ERC7730_TRANSPORT_CHUNK_MAX, &chunk))
        break;
      fsm_msgEthereumClearSignDefinitionChunk(&chunk);
    } else if (eip712_stream_waiting() == EIP712_WANT_STRUCT) {
      const auto ack = safeTxStruct(eip712_stream_next()->struct_name);
      fsm_msgEthereumTypedDataStructAck(&ack);
    } else if (eip712_stream_waiting() == EIP712_WANT_VALUE) {
      EthereumTypedDataValueAck ack{};
      if (!safeTxLeaf(tx, eip712_stream_next(), &ack)) break;
      fsm_msgEthereumTypedDataValueAck(&ack);
    } else {
      break;
    }
  }
  run.code = fsm_test_lastFailureCode();
  run.message = fsm_test_lastFailureMessage();
  run.bodies = kkconfirm_capture_finish();
  run.titles = kkconfirm_captured_titles();
  kk_test_set_message_hook({});
  fsm_abort_workflows();
  erc7730_catalog_clear_preload();
  kkconfirm_drain();
  return run;
}

std::vector<uint8_t> filled(size_t length, uint8_t byte) {
  return std::vector<uint8_t>(length, byte);
}

}  // namespace

// The host side of signSafeTx answers only the leaves a SafeTx has, and
// never copies more than one value holds.
TEST(EmbeddedTransport, SafeTxValueRequestsAreBounded) {
  SafeTx tx(std::vector<uint8_t>(20, 0x22), {});
  Eip712Next next{};
  next.member_path_len = 2;
  next.member_path[0] = 1;
  next.member_path[1] = kNonce;
  EthereumTypedDataValueAck ack{};
  ASSERT_TRUE(safeTxLeaf(tx, &next, &ack));
  ASSERT_EQ(32u, ack.value.size);
  EXPECT_EQ(12, ack.value.bytes[31]);

  const auto refused = [&](const char* why, const Eip712Next& request,
                           const SafeTx& from) {
    EthereumTypedDataValueAck out{};
    bool ok = true;
    SCOPED_TRACE(why);
    EXPECT_NONFATAL_FAILURE(ok = safeTxLeaf(from, &request, &out), "SafeTx");
    EXPECT_FALSE(ok) << why;
    EXPECT_EQ(0u, out.value.size) << why;
  };
  Eip712Next bad = next;
  bad.member_path_len = 3;
  refused("deeper path", bad, tx);
  bad = next;
  bad.has_value_offset = true;
  refused("value offset", bad, tx);
  bad = next;
  bad.member_path[1] = 10;
  refused("no such member", bad, tx);
  bad = next;
  bad.member_path[0] = 0;
  bad.member_path[1] = 2;
  refused("no such domain member", bad, tx);
  bad = next;
  bad.member_path[0] = 2;
  refused("no such struct", bad, tx);
  SafeTx large = tx;
  large.m[kData].assign(sizeof(ack.value.bytes) + 1, 0x5a);
  bad = next;
  bad.member_path[1] = kData;
  refused("oversized leaf", bad, large);
}

// A Safe call's value and authority are the device's own (the signed `value`
// and the Safe), whatever leaves the definition names for them. So the leaves
// it names are not shown by that field: they stay for the last walk, and a
// definition that names gasPrice and refundReceiver cannot hide them.
TEST_F(EmbeddedTest, SafeTxLeavesTheDeviceReplacesStayInTheLastWalk) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  SafeTx tx(filled(20, 0x22), {});
  tx.m[kValue][31] = 7;
  tx.m[kBaseGas][31] = 0x50;
  const uint8_t gas_price[8] = {0x01, 0xb6, 0x9b, 0x4b,
                                0xa5, 0x74, 0x92, 0x00};  // 123456789000000000
  memcpy(tx.m[kGasPrice].data() + 24, gas_price, 8);
  tx.m[kRefundReceiver] = filled(20, 0x66);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", true));
  const EmbeddedRun plain = signSafeTx(catalog, nullptr, tx);
  ASSERT_TRUE(plain.signature) << dump(plain);
  ASSERT_TRUE(storage_setPolicy("AdvancedMode", false));

  for (const char* program : {kSafeTxProgram, kSafeTxGasRolesProgram}) {
    const EmbeddedRun run = signSafeTx(catalog, program, tx);
    ASSERT_EQ(run.code, (FailureType)0) << dump(run);
    ASSERT_TRUE(run.signature) << dump(run);
    EXPECT_EQ(run.sig, plain.sig);
    EXPECT_TRUE(run.shows("Value 7 Wei")) << dump(run);
    // Each leaf under its own name, in the last walk after the Safe call.
    const auto shown = screens(run);
    const auto call =
        std::find_if(shown.begin(), shown.end(),
                     [](const std::pair<std::string, std::string>& screen) {
                       return screen.first == "Contract action";
                     });
    ASSERT_NE(call, shown.end()) << dump(run);
    for (const char* leaf : {"gasPrice\nuint256: 123456789000000000",
                             "refundReceiver\naddress: "
                             "0x6666666666666666666666666666666666666666"})
      EXPECT_EQ(1, std::count(call, shown.end(),
                              std::make_pair(std::string("EIP-712 Message"),
                                             std::string(leaf))))
          << leaf << "\n"
          << dump(run);
  }
}

namespace {

const std::vector<uint8_t> kToken =
    unhex("8292bb45bf1ee4d140127049757c2e0ff06317ed");

// transfer(0x22..22, amount)
std::vector<uint8_t> tokenTransfer(uint8_t amount) {
  std::vector<uint8_t> call = {0xa9, 0x05, 0x9c, 0xbb};
  call.resize(68, 0);
  memset(call.data() + 16, 0x22, 20);
  call[67] = amount;
  return call;
}

}  // namespace

// Each call of a Safe batch has its own "Safe batch" page; declining it ends
// the review there and signs nothing.
TEST_F(EmbeddedTest, DecliningASafeBatchCallSignsNothing) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  std::vector<uint8_t> packed;
  for (uint8_t amount : {1, 2}) {
    const auto call = tokenTransfer(amount);
    packed.push_back(0);  // CALL
    packed.insert(packed.end(), kToken.begin(), kToken.end());
    packed.resize(packed.size() + 32, 0);  // value
    std::vector<uint8_t> length(32, 0);
    length[31] = (uint8_t)call.size();
    packed.insert(packed.end(), length.begin(), length.end());
    packed.insert(packed.end(), call.begin(), call.end());
  }
  std::vector<uint8_t> data = {0x8d, 0x80, 0xff, 0x0a};  // multiSend(bytes)
  data.resize(4 + 64, 0);
  data[4 + 31] = 32;
  data[4 + 62] = (uint8_t)(packed.size() >> 8);
  data[4 + 63] = (uint8_t)packed.size();
  data.insert(data.end(), packed.begin(), packed.end());
  data.resize(data.size() + (32 - packed.size() % 32) % 32, 0);
  SafeTx tx(unhex("a238cbeb142c10ef7ad8442c6d1f9e89e07e7761"), data);
  tx.m[kOperation] = {1};

  const EmbeddedRun all = signSafeTx(catalog, kSafeTxProgram, tx);
  ASSERT_EQ(all.code, (FailureType)0) << dump(all);
  ASSERT_TRUE(all.signature) << dump(all);
  std::vector<size_t> pages;
  for (size_t i = 0; i < all.titles.size(); i++)
    if (all.titles[i] == "Safe batch") pages.push_back(i);
  ASSERT_EQ(2u, pages.size()) << dump(all);
  for (size_t call = 0; call < pages.size(); call++) {
    const std::string body = "Call " + std::to_string(call + 1) + " of 2";
    ASSERT_LT(pages[call], all.bodies.size());
    EXPECT_EQ(body, all.bodies[pages[call]]) << dump(all);
    const EmbeddedRun run =
        signSafeTx(catalog, kSafeTxProgram, tx, (int)pages[call]);
    EXPECT_EQ(run.code, FailureType_Failure_ActionCancelled) << dump(run);
    EXPECT_FALSE(run.signature) << body;
    ASSERT_EQ(run.titles.size(), pages[call] + 1u) << dump(run);
    ASSERT_EQ(run.bodies.size(), pages[call] + 1u) << dump(run);
    EXPECT_EQ(run.titles.back(), "Safe batch");
    EXPECT_EQ(run.bodies.back(), body);
  }
}

// While a SafeTx's inner call is replayed from its typed `data`, the device
// asks only for typed-data values. An EthereumTxAck there continues nothing:
// it is refused, the review ends, and nothing is signed.
TEST_F(EmbeddedTest, AnEthereumTxAckDuringATypedInnerReplayIsRefused) {
  TestRoot root(catalog.fixture.root_pubkey);
  ScopedWallet wallet;
  catalog.add("token_transfer");
  const SafeTx tx(kToken, tokenTransfer(5));
  const EmbeddedRun control = signSafeTx(catalog, kSafeTxProgram, tx);
  ASSERT_EQ(control.code, (FailureType)0) << dump(control);
  EXPECT_TRUE(control.signature);
  EXPECT_TRUE(hasScreen(control, "Inner action", "Send")) << dump(control);

  Erc7730Workflow* workflow = erc7730_workflow_state();
  bool injected = false;
  const EmbeddedRun run = signSafeTx(catalog, kSafeTxProgram, tx, 200, [&] {
    if (!workflow->typed_root || workflow->depth == 0 ||
        workflow->phase != ERC7730_WORKFLOW_CALLDATA ||
        eip712_stream_waiting() != EIP712_WANT_VALUE)
      return false;
    injected = true;
    EthereumTxAck ack{};
    ack.has_data_chunk = true;
    ack.data_chunk.size = 1;
    EXPECT_FALSE(dispatched(MessageType_MessageType_EthereumTxAck,
                            fsm_msgEthereumTxAck, &ack));
    EXPECT_EQ(FailureType_Failure_UnexpectedMessage,
              fsm_test_lastFailureCode());
    EXPECT_EQ(ERC7730_WORKFLOW_IDLE, workflow->phase);
    EXPECT_EQ(EIP712_IDLE, eip712_stream_waiting());
    return true;
  });
  EXPECT_TRUE(injected);
  EXPECT_EQ(run.code, FailureType_Failure_UnexpectedMessage) << dump(run);
  EXPECT_FALSE(run.signature);
}
