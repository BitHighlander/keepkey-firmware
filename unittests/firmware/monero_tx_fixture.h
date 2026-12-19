#pragma once
#include <cstdio>

inline bool complete_vectors(int accepted, int addresses, int rejected) {
  return accepted == 14 && addresses == 6 && rejected == 7;
}

inline bool finish_fixture(FILE* out) {
  const bool ok = !ferror(out);
  return fclose(out) == 0 && ok;
}
