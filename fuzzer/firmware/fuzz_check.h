#ifndef KEEPKEY_FUZZER_FUZZ_CHECK_H
#define KEEPKEY_FUZZER_FUZZ_CHECK_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

// Oracles shared by the parser targets. They abort instead of returning, so a
// broken invariant is a crash under libFuzzer and in the corpus replay test
// (unittests/firmware/parser_fuzz_replay.cpp), with or without a sanitizer.

static inline void fuzz_check(bool ok) {
  if (!ok) abort();
}

// A parser output that borrows from the input must lie entirely inside it:
// the screens read these bytes and the signature covers them. Every byte is
// read so a sanitizer also sees the access.
static inline void fuzz_check_slice(const uint8_t* in, size_t in_len,
                                    const uint8_t* s, size_t n) {
  if (!s) {
    fuzz_check(n == 0);
    return;
  }
  fuzz_check(s >= in && n <= in_len && (size_t)(s - in) <= in_len - n);
  volatile uint8_t sink = 0;
  for (size_t i = 0; i < n; i++) sink ^= s[i];
  (void)sink;
}

#endif
