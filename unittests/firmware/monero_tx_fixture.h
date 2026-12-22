#pragma once
#include <cstdio>
#include <exception>
#include <set>
#include <string>

/* The Monero Core release every record is checked with. */
#define MONERO_TX_CORE_VERSION "v0.18.5.4"

/* Independent of the generated header so a missing fixture cannot lower
 * the requirements for the next generation. Each name is consumed once. */
class MoneroTxCorpus {
 public:
  bool consume(char kind, bool expect, const std::string& name) {
    if (kind == 'A') return expect && addresses.erase(name) == 1;
    return kind == 'T' && (expect ? transactions : rejections).erase(name) == 1;
  }

  bool complete(const std::string& core) const {
    return core == MONERO_TX_CORE_VERSION && transactions.empty() && addresses.empty() &&
           rejections.empty();
  }

 private:
  std::set<std::string> transactions{
      "1in-2out-standard",   "sweep-0-0",          "sweep-0-1",
      "sweep-1-0",           "sweep-1-1",          "sweep-2-0",
      "sweep-2-1",           "two-recipients-0",   "two-recipients-1",
      "two-recipients-2",    "sweep-own-account1", "2in-2out-subaddress",
      "1in-2out-integrated", "3in-2out-account1"};
  std::set<std::string> addresses{
      "subaddress-mainnet", "integrated-mainnet",  "own-mainnet",
      "integrated-testnet", "integrated-stagenet", "own-account1-mainnet"};
  std::set<std::string> rejections{
      "1in-tampered-clsag",      "1in-tampered-fee",
      "1in-tampered-ecdh",       "1in-tampered-output-key",
      "1in-tampered-pseudo-out", "2in-tampered-first-clsag",
      "2in-tampered-range-proof"};
};

enum class CoreResult { Accepted, Rejected, Error };

/* Only an explicit negative result can satisfy a rejection fixture. */
template <typename Verify>
CoreResult check_fixture(Verify verify, std::string& why) {
  try {
    return verify() ? CoreResult::Accepted : CoreResult::Rejected;
  } catch (const std::exception& e) {
    why = e.what();
  } catch (...) {
    why = "unknown verifier exception";
  }
  return CoreResult::Error;
}

inline bool finish_fixture(FILE* out) {
  const bool ok = !ferror(out);
  return fclose(out) == 0 && ok;
}
