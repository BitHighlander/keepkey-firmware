// CI side of the parser fuzz targets in fuzzer/firmware: each target's seed
// corpus (fuzzer/corpus/<parser>) is replayed, then a fixed number of seeded
// mutations of it. The targets are compiled into this binary with
// LLVMFuzzerTestOneInput renamed (unittests/firmware/CMakeLists.txt), so the
// same oracles run here and under libFuzzer. CI has no sanitizer, so each
// input ends at an inaccessible page: a read past its end faults. An oracle
// failure or a fault prints the input before the process dies.

#include "gtest/gtest.h"

#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

extern "C" int kk_fuzz_hive_parseOperations(const uint8_t*, size_t);
extern "C" int kk_fuzz_tron_parseRawTx(const uint8_t*, size_t);
extern "C" int kk_fuzz_solana_inspectTx(const uint8_t*, size_t);
extern "C" int kk_fuzz_solana_inspectTxWithHostLut(const uint8_t*, size_t);

namespace {

typedef int (*FuzzTarget)(const uint8_t*, size_t);

struct Parser {
  const char* name;
  FuzzTarget run;
};

const Parser kParsers[] = {
    {"hive_parseOperations", kk_fuzz_hive_parseOperations},
    {"tron_parseRawTx", kk_fuzz_tron_parseRawTx},
    {"solana_inspectTx", kk_fuzz_solana_inspectTx},
    {"solana_inspectTxWithHostLut", kk_fuzz_solana_inspectTxWithHostLut},
};

typedef std::vector<uint8_t> Bytes;

// Reject oversized files before allocation. Generated inputs use the same cap.
constexpr size_t kMaxInput = 8192;

bool valid_seed_size(std::streamoff size) {
  return size > 0 && size <= static_cast<std::streamoff>(kMaxInput);
}

TEST(CorpusLoader, SeedSizeBounds) {
  EXPECT_FALSE(valid_seed_size(-1));
  EXPECT_FALSE(valid_seed_size(0));
  EXPECT_TRUE(valid_seed_size(1));
  EXPECT_TRUE(valid_seed_size(8192));
  EXPECT_FALSE(valid_seed_size(8193));
}

std::vector<Bytes> load_corpus(const std::string& parser) {
  const std::string dir = std::string(KK_FUZZ_CORPUS_DIR) + "/" + parser;
  std::vector<std::string> names;
  if (DIR* d = opendir(dir.c_str())) {
    while (dirent* e = readdir(d)) {
      const std::string n = e->d_name;
      if (n.size() > 4 && n.compare(n.size() - 4, 4, ".bin") == 0)
        names.push_back(n);
    }
    closedir(d);
  }
  std::sort(names.begin(), names.end());
  std::vector<Bytes> corpus;
  for (const std::string& n : names) {
    const auto path = dir + "/" + n;
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    const std::streamoff size = f.tellg();
    if (!valid_seed_size(size)) {
      ADD_FAILURE() << path << ": expected 1.." << kMaxInput << " bytes, got "
                    << size;
      return {};
    }
    Bytes seed(size);
    if (!f.seekg(0).read(reinterpret_cast<char*>(seed.data()), size)) {
      ADD_FAILURE() << path;
      return {};
    }
    corpus.push_back(std::move(seed));
  }
  return corpus;
}

// The input under test, printed if an oracle aborts.
const char* current_parser;
const Bytes* current_input;

void report_and_die(int sig) {
  if (current_input) {
    fprintf(stderr,
            "\nfuzz oracle failed: %s input (%zu bytes): ", current_parser,
            current_input->size());
    for (uint8_t b : *current_input) fprintf(stderr, "%02x", b);
    fprintf(stderr, "\n");
  }
  signal(sig, SIG_DFL);
  raise(sig);
}

// kMaxInput bytes, page-rounded, followed by a PROT_NONE guard page.
struct GuardedBuffer {
  uint8_t* base = nullptr;
  size_t usable = 0, page = 0;
  GuardedBuffer() {
    page = (size_t)sysconf(_SC_PAGESIZE);
    usable = (kMaxInput + page - 1) / page * page;
    void* p = mmap(nullptr, usable + page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return;
    base = (uint8_t*)p;
    if (mprotect(base + usable, page, PROT_NONE) != 0) {
      munmap(base, usable + page);
      base = nullptr;
    }
  }
  ~GuardedBuffer() {
    if (base) munmap(base, usable + page);
  }
};

int run(const Parser& p, const Bytes& input) {
  static GuardedBuffer guarded;
  if (!guarded.base || input.size() > kMaxInput) return -1;
  uint8_t* at = guarded.base + guarded.usable - input.size();
  if (!input.empty()) memcpy(at, input.data(), input.size());
  current_parser = p.name;
  current_input = &input;
  const int rc = p.run(at, input.size());
  current_input = nullptr;
  return rc;
}

// xorshift64*: a fixed sequence, so a failure reproduces on every run.
struct Rng {
  uint64_t s;
  uint64_t next() {
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 2685821657736338717ULL;
  }
  size_t below(size_t n) { return n ? (size_t)(next() % n) : 0; }
};

Bytes mutate(Bytes in, Rng& rng, const std::vector<Bytes>& corpus) {
  static const uint8_t kInteresting[] = {0x00, 0x01, 0x02, 0x03, 0x10, 0x20,
                                         0x40, 0x41, 0x7f, 0x80, 0x81, 0xff};
  const size_t steps = 1 + rng.below(4);
  for (size_t i = 0; i < steps; i++) {
    const size_t at = rng.below(in.size() + 1);
    switch (rng.below(7)) {
      case 0:  // flip a bit
        if (!in.empty()) in[rng.below(in.size())] ^= 1u << rng.below(8);
        break;
      case 1:  // a boundary byte value (counts, lengths, varint edges)
        if (!in.empty())
          in[rng.below(in.size())] =
              kInteresting[rng.below(sizeof(kInteresting))];
        break;
      case 2:  // truncate
        in.resize(at);
        break;
      case 3:  // delete a run
        in.erase(in.begin() + at,
                 in.begin() + std::min(in.size(), at + 1 + rng.below(32)));
        break;
      case 4:  // insert random bytes
        for (size_t n = 1 + rng.below(8); n; n--)
          in.insert(in.begin() + std::min(at, in.size()), (uint8_t)rng.next());
        break;
      case 5: {  // duplicate a run in place
        if (in.empty()) break;
        const size_t from = rng.below(in.size());
        const size_t len =
            1 + rng.below(std::min<size_t>(64, in.size() - from));
        Bytes chunk(in.begin() + from, in.begin() + from + len);
        in.insert(in.begin() + std::min(at, in.size()), chunk.begin(),
                  chunk.end());
        break;
      }
      default: {  // splice in part of another seed
        const Bytes& other = corpus[rng.below(corpus.size())];
        if (other.empty()) break;
        const size_t from = rng.below(other.size());
        const size_t len = 1 + rng.below(other.size() - from);
        in.resize(std::min(at, in.size()));
        in.insert(in.end(), other.begin() + from, other.begin() + from + len);
        break;
      }
    }
  }
  if (in.size() > kMaxInput) in.resize(kMaxInput);
  return in;
}

struct ParserFuzz : ::testing::Test {
  const int signals[3] = {SIGABRT, SIGSEGV, SIGBUS};
  struct sigaction saved[3];
  int installed = 0;
  void SetUp() override {
    struct sigaction action = {};
    action.sa_handler = report_and_die;
    sigemptyset(&action.sa_mask);
    for (int sig : signals) {
      ASSERT_EQ(0, sigaction(sig, &action, &saved[installed]));
      ++installed;
    }
  }
  void TearDown() override {
    while (installed) {
      --installed;
      EXPECT_EQ(0, sigaction(signals[installed], &saved[installed], nullptr));
    }
  }
};

}  // namespace

TEST_F(ParserFuzz, SeedCorporaReplay) {
  for (const Parser& p : kParsers) {
    SCOPED_TRACE(p.name);
    const std::vector<Bytes> corpus = load_corpus(p.name);
    ASSERT_GE(corpus.size(), 2u) << "seed corpus missing";
    for (const Bytes& seed : corpus) EXPECT_EQ(0, run(p, seed));
    // Degenerate inputs every parser must refuse without reading anything.
    EXPECT_EQ(0, run(p, Bytes()));
    EXPECT_EQ(0, run(p, Bytes(1, 0x00)));
    EXPECT_EQ(0, run(p, Bytes(1, 0x80)));
  }
}

// A bounded, deterministic fuzz run: 50,000 mutated inputs per parser.
TEST_F(ParserFuzz, SeededMutationsKeepTheOracles) {
  const size_t kPerParser = 50000;
  for (const Parser& p : kParsers) {
    SCOPED_TRACE(p.name);
    const std::vector<Bytes> corpus = load_corpus(p.name);
    ASSERT_FALSE(corpus.empty());
    Rng rng = {0x6b6b2d666f7a7a31ULL};  // "kk-fozz1"
    for (size_t i = 0; i < kPerParser; i++) {
      const Bytes input = mutate(corpus[i % corpus.size()], rng, corpus);
      ASSERT_EQ(0, run(p, input));
    }
  }
}
