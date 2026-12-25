#ifndef KEEPKEY_FIRMWARE_CONTACT_BOOK_H
#define KEEPKEY_FIRMWARE_CONTACT_BOOK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CONTACT_BOOK_LABEL_MAX 24
#define CONTACT_BOOK_NETWORK_MAX 63
#define CONTACT_BOOK_DESTINATION_MAX 255
#define CONTACT_BOOK_MAX_ENTRIES 16
#define CONTACT_BOOK_MAX_DEPTH 4

/* Destination encodings are shared by every chain. New chains add an adapter,
 * not a new address-book envelope or signature scheme. */
#define CONTACT_BOOK_DEST_EVM_ADDRESS 1
#define CONTACT_BOOK_DEST_UTXO_SCRIPT 2
#define CONTACT_BOOK_DEST_ACCOUNT_BYTES 3
#define CONTACT_BOOK_DEST_ADDRESS_TEXT 4

typedef struct {
  char network[CONTACT_BOOK_NETWORK_MAX + 1]; /* canonical CAIP-2 */
  uint8_t destination_type;
  uint8_t destination_len;
  uint8_t destination[CONTACT_BOOK_DESTINATION_MAX];
  char label[CONTACT_BOOK_LABEL_MAX + 1];
} ContactBookEntry;

typedef struct {
  uint32_t revision;
  uint8_t count;
  uint8_t root[32];
} ContactBookManifest;

/* Parse a device-attestation request, recompute its Merkle root, and expose
 * every entry for mandatory on-device review. */
bool contact_book_parse_request(
    const uint8_t* data, size_t data_len, ContactBookManifest* manifest,
    ContactBookEntry entries[CONTACT_BOOK_MAX_ENTRIES], size_t* signed_len);
void contact_book_manifest_bytes(const ContactBookManifest* manifest,
                                 uint8_t out[46]);

/* Verify a compact inclusion proof signed by this seed's attestor key and
 * retain its contact label for the next supported signing attempt. Status
 * requests and that workflow's continuations keep it; completion, refusal,
 * cancellation, locking or an unrelated operation drops it. */
bool contact_book_process_proof(const uint8_t* data, size_t data_len,
                                const uint8_t expected_pubkey[33]);
bool contact_book_match(const char* network, uint8_t destination_type,
                        const uint8_t* destination, size_t destination_len);
const char* contact_book_label(void);
void contact_book_clear(void);

/* A proof belongs to one signing attempt (including all its continuations),
 * never the next attempt after a refusal or a completed signature. */
void contact_book_begin(void);
bool contact_book_consuming(void);

/* Adds a name page only for an exact network and device-validated destination.
 * Callers must still show their complete raw destination and must propagate a
 * rejected name page as cancellation. It never enables a signing policy. */
#if BITCOIN_ONLY
static inline bool contact_book_confirm_address(const char* network,
                                                const char* address) {
  (void)network;
  (void)address;
  return true;
}
static inline bool contact_book_confirm_coin(const char* coin,
                                             const char* address) {
  (void)coin;
  (void)address;
  return true;
}
static inline bool contact_book_pay_u64(const uint8_t* token, size_t len,
                                        uint64_t amount) {
  (void)token;
  (void)len;
  (void)amount;
  return true;
}
static inline bool contact_book_covered(void) { return false; }
#else
#include "keepkey/firmware/near_swap.h"
void contact_book_store_order(const NearDeposit* deposit);
bool contact_book_is_order(void);
/* An order whose deposit is on this kind of chain. A TON token order does not
 * count: the device can sign its deposit only blind. */
bool contact_book_is_order_on(NearKind kind);
bool contact_book_is_evm_order(uint32_t chain);
/* The payment to the recipient of the next confirm call: its token (contract
 * or mint, NULL for the coin) and big-endian base units, at most 32 bytes.
 * When the order's amount is known, that call refuses another asset or amount
 * to the deposit, or a second payment of it. Without it (a token whose
 * payment key the device does not know), the coin or a second payment is
 * refused; a token payment shows the deposit page and keeps the ordinary
 * review.
 * False for oversized buffers or a missing pointer with nonzero length. */
bool contact_book_pay(const uint8_t* token, size_t len, const uint8_t* amount,
                      size_t size);
bool contact_book_pay_u64(const uint8_t* token, size_t len, uint64_t amount);
/* The next confirm call is a move that never pays the deposit: refused if its
 * recipient is the deposit. Always true. */
bool contact_book_refuse(void);
/* Clears the order and shows why; false. The request must then fail. */
bool contact_book_refuse_request(void);
/* True once after a refusal: the Failure then says the device refused. */
bool contact_book_refused(void);
/* True once, right after that call showed the deposit page for exactly the
 * order's asset and amount: the signer may then skip its own output page.
 * Shielded Zcash does not; it keeps its amount, recipient and memo review. */
bool contact_book_covered(void);
bool contact_book_confirm_evm(uint32_t chain, const uint8_t recipient[20]);
bool contact_book_confirm_ata(const uint8_t program[32], const uint8_t mint[32],
                              const uint8_t recipient[32]);
bool contact_book_confirm_address(const char* network, const char* address);
bool contact_book_confirm_coin(const char* coin, const char* address);
bool contact_book_confirm_chain(const char* family, const char* chain,
                                const char* address);
bool contact_book_confirm_chain_hash(const char* family, const uint8_t* chain,
                                     size_t chain_size, const char* address);
#endif

#endif
