/* Compile the actual FSM here to reach its private path checks without
 * substituting an authentication key or exporting test hooks in firmware. */
#include "../../lib/firmware/fsm.c"

/* Exercise unsigned parser edge cases without a test key in the firmware. */
#include "../../lib/firmware/near_swap.c"

int test_near_scale(const char* raw, const char* formatted) {
  return scale((bytes){(const uint8_t*)raw, strlen(raw)},
               (bytes){(const uint8_t*)formatted, strlen(formatted)});
}
bool test_near_parse(const char* terms) {
  NearOrder v = {0};
  return decode_terms((bytes){(const uint8_t*)terms, strlen(terms)}, &v);
}
bool test_near_verify(const NearSwapOrder* msg) {
  NearOrder v = {0};
  return near_swap_verify(msg, &v);
}

bool test_near_path(const NearChain* chain, const uint32_t* path, size_t n,
                    InputScriptType script, char* name) {
  return near_standard_path(chain, path, n, script, name);
}

bool test_near_own(const NearChain* chain, const char* address,
                   const uint32_t* path, size_t n) {
  bool failed = false;
  char name[NEAR_NAME_SIZE];
  bool own = near_own(chain, address, path, n, InputScriptType_SPENDADDRESS,
                      name, &failed);
  fsm_clearDerivedNode();
  return own;
}
