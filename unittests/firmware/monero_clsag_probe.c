/* Test-only copy of the signer. Force an otherwise impractical zero challenge
 * without introducing any hook in the device or emulator. */
#include <string.h>

#include "keepkey/firmware/monero/crypto.h"
#include "monero_crypto_vectors.h"

static unsigned finals_until_zero;

static void probe_final(SHA3_CTX *ctx, unsigned char *out) {
  keccak_Final(ctx, out);
  if (finals_until_zero && --finals_until_zero == 0) memset(out, 0, 32);
}

#define keccak_Final probe_final
#define xmr_clsag_sign probe_clsag_sign
#include "../../lib/firmware/monero/crypto_clsag.c"

bool monero_clsag_probe(xmr_clsag_sig *sig, xmr_clsag_workspace *ws,
                        unsigned challenge) {
  const XmrClsagVector *v = &kXmrClsagVectors[0];
  /* One transcript and two aggregation hashes precede challenge one. */
  finals_until_zero = challenge ? 1 + 2 + challenge : 0;
  return probe_clsag_sign(sig, v->message, v->P, v->C, v->C_offset,
                          XMR_CLSAG_MAX_RING, v->l, v->p, v->z, ws, NULL, NULL);
}
