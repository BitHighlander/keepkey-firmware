extern "C" {
#include "keepkey/firmware/tron.h"
}

#include "fuzz_check.h"

// Input: a TRON Transaction.raw_data (TronSignTx.raw_data).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  TronParsedTx tx;
  const TronTxType type = tron_parseRawTx(data, size, &tx);
  fuzz_check(type == tx.type);

  if (type == TRON_TX_UNVERIFIED) {
    // A failed parse keeps nothing that could reach a screen.
    fuzz_check(!tx.memo && tx.memo_len == 0 && !tx.votes && tx.vote_count == 0);
    return 0;
  }

  fuzz_check_slice(data, size, tx.memo, tx.memo_len);
  fuzz_check_slice(data, size, tx.votes, tx.votes_len);

  char text[96];
  fuzz_check(tron_addressFromBytes(tx.owner, text, sizeof(text)));

  if (type == TRON_TX_VOTE_WITNESS) {
    fuzz_check(tx.vote_count >= 1 && tx.vote_count <= TRON_MAX_VOTES);
    for (uint8_t i = 0; i < tx.vote_count; i++) {
      uint8_t address[TRON_RAW_ADDRESS_SIZE];
      uint64_t count;
      fuzz_check(tron_voteAt(&tx, i, address, &count));
    }
  }

  if (type == TRON_TX_TRC20_TRANSFER || type == TRON_TX_TRC20_APPROVE) {
    fuzz_check(tron_addressFromBytes(tx.to, text, sizeof(text)));
    fuzz_check(tron_addressFromBytes(tx.contract, text, sizeof(text)));
    fuzz_check(tron_formatTrc20Amount(
        tx.trc20_amount, tron_knownToken(tx.contract), text, sizeof(text)));
  }
  return 0;
}
