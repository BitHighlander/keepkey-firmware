#ifndef KEEPKEY_FIRMWARE_DIGIDOLLAR_H
#define KEEPKEY_FIRMWARE_DIGIDOLLAR_H

#include "keepkey/firmware/coins.h"
#include "keepkey/transport/interface.h"
#include "trezor/crypto/bip32.h"
#include "trezor/crypto/ecdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* DigiDollar mainnet address ("DD...", 52 characters): Base58Check (double
 * SHA-256) of the version bytes 52 85 followed by a 32-byte x-only key, as
 * DigiByte Core v9.26.5 encodes it (src/base58.cpp). */
#if BITCOIN_ONLY
static inline bool dd_encode_address(const uint8_t key[32], char* out,
                                     size_t out_size) {
  (void)key;
  (void)out;
  (void)out_size;
  return false;
}
static inline bool dd_address_from_node(const HDNode* node,
                                        char out[MAX_ADDR_SIZE]) {
  (void)node;
  (void)out;
  return false;
}
static inline bool dd_is_transfer(const CoinInfo* coin, uint32_t version) {
  (void)coin;
  (void)version;
  return false;
}
static inline bool dd_path_ok(const uint32_t* n, size_t count) {
  (void)n;
  (void)count;
  return false;
}
static inline void dd_sign_init(const CoinInfo* coin, uint32_t version) {
  (void)coin;
  (void)version;
}
static inline bool dd_sign_active(void) { return false; }
static inline void dd_sign_abort(void) {}
static inline bool dd_prev_meta(const TxInputType* in, uint32_t version) {
  (void)in;
  (void)version;
  return true;
}
static inline bool dd_prev_output(uint32_t index, uint32_t spent,
                                  const TxOutputBinType* out) {
  (void)index;
  (void)spent;
  (void)out;
  return true;
}
static inline bool dd_prev_done(void) { return true; }
static inline bool dd_sign_output(const CoinInfo* coin, const HDNode* root,
                                  TxOutputType* out, TxOutputBinType* bin,
                                  bool is_change, bool last) {
  (void)coin;
  (void)root;
  (void)out;
  (void)bin;
  (void)is_change;
  (void)last;
  return false;
}
static inline int dd_sign_compile(const CoinInfo* coin, const HDNode* root,
                                  TxOutputType* out, TxOutputBinType* bin) {
  (void)coin;
  (void)root;
  (void)out;
  (void)bin;
  return 0;
}
static inline bool dd_sign_review(const CoinInfo* coin, TxOutputBinType* bin) {
  (void)coin;
  (void)bin;
  return false;
}
static inline bool dd_sign_confirm(const char* fee) {
  (void)fee;
  return false;
}
static inline uint64_t dd_sign_maxfee_kb(const CoinInfo* coin) {
  return coin->network->maxfee_kb;
}
#if DEBUG_LINK
static inline void dd_test_seed_state(void) {}
static inline bool dd_test_state_is_cleared(void) { return true; }
#endif
#else
bool dd_encode_address(const uint8_t key[32], char* out, size_t out_size);
/* The key is the BIP-86 output key of the node, the same witness program as
 * its dgb1p address, never the internal key. */
bool dd_address_from_node(const HDNode* node, char out[MAX_ADDR_SIZE]);

/* A DigiByte m/86'/20'/account'/{0,1}/index path: the only keys DigiDollar
 * addresses and transfer inputs use. */
bool dd_path_ok(const uint32_t* n, size_t count);

/* DigiDollar transfer signing: SignTx for DigiByte with version 0x02000770
 * exactly (DigiByte Core's transfer, src/digidollar/txbuilder.cpp:859).
 * dd_prev_meta, dd_prev_output, dd_prev_done, dd_sign_output and
 * dd_sign_review send their own Failure when they return false; the signer
 * then only aborts. dd_sign_compile returns 0 and dd_sign_confirm returns
 * false without one: their callers send it. */
bool dd_is_transfer(const CoinInfo* coin, uint32_t version);
void dd_sign_init(const CoinInfo* coin, uint32_t version);
bool dd_sign_active(void);
void dd_sign_abort(void);

/* Proves the cents of a carrier input (has_amount, amount 0) from its
 * streamed previous transaction: meta, each output, then after its txid
 * matched. Off for any other input. */
bool dd_prev_meta(const TxInputType* in, uint32_t version);
bool dd_prev_output(uint32_t index, uint32_t spent, const TxOutputBinType* out);
bool dd_prev_done(void);

/* A DigiDollar record (the whole script, 6a first): how many amounts it
 * holds, 0 if it is not a strict transfer record; amount `want` goes to
 * *value. */
uint32_t dd_record(const uint8_t* s, uint32_t n, uint32_t want,
                   uint64_t* value);

/* Phase 1: checks and compiles one output of the transfer into `bin`. */
bool dd_sign_output(const CoinInfo* coin, const HDNode* root, TxOutputType* out,
                    TxOutputBinType* bin, bool is_change, bool last);
/* Phase 2: compiles an output again, as phase 1 did. */
int dd_sign_compile(const CoinInfo* coin, const HDNode* root, TxOutputType* out,
                    TxOutputBinType* bin);
/* After the last output: the cents must balance, then the payee, the
 * duplicate-payment check (it uses `bin`) and the change are reviewed. */
bool dd_sign_review(const CoinInfo* coin, TxOutputBinType* bin);
/* The last screen, in place of the DigiByte summary. */
bool dd_sign_confirm(const char* fee);
/* The fee rate above which the device warns, in satoshis per kB. */
uint64_t dd_sign_maxfee_kb(const CoinInfo* coin);
#if DEBUG_LINK
void dd_test_seed_state(void);
bool dd_test_state_is_cleared(void);
#endif
#endif

#endif
