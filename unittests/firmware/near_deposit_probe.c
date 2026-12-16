/* Exercise malformed terms after authentication without adding a test key or
 * a way to bypass authentication to the firmware. See messages_probe.c. */
#include "../../lib/firmware/near_deposit.c"

bool test_near_terms(const uint8_t* data, size_t length,
                     const uint8_t account[20], NearDepositReview* result) {
  memset(result, 0, sizeof(*result));
  return decode_terms((bytes){data, length}, account, result);
}

void test_near_units(uint64_t n, unsigned places, char out[24]) {
  format_units(n, places, out);
}

bool test_near_review_active(uint32_t elapsed) {
  return review_active(home_clock_ms() - elapsed);
}

bool test_near_payment_unchanged(const NearDepositReview* terms,
                                 const EthereumSignTx* tx) {
  return same_payment(terms, tx);
}
