# Native JupiterZ review

Use the original transaction for website orders. Verify that the connected wallet is the taker at required signer 1. Keep the maker fee payer in slot 0. Return the transaction with only the taker signature inserted, leaving a pending or valid maker signature untouched. Do not refresh the blockhash or submit an order in the review test.

The Full device can show terms on a short press and the maker and UTC expiry on a final hold. It checks version 0, the compute price and limit, the exact Order Engine Fill, the entire five-byte exact-input extension, and every account role. A host label cannot make an order eligible.

| Input | Message bytes | Static keys | Additional conditions |
|---|---:|---:|---|
| SOL | 504 | 12 | The taker funds idempotent setup of its own USDC account. Show possible SOL rent. |
| SOL | 462 | 11 | The setup instruction and the associated account program are both absent. The destination must still be the taker's derived USDC account. |
| USDC | 495 | 12 | The maker funds and closes its derived temporary WSOL account. |

The writable non-signers can occur in any order. Each must be used once in its exact Fill role. The device re-derives both USDC accounts and the maker's WSOL account. For USDC input it also derives the temporary account. The setup destination, when present, must equal the Fill output. Signer order, read-only keys and all program identities remain fixed. The device does not query balances, account existence, live rent, the clock or the quote service.

## Required fallback

A seven-instruction Jupiter v6 RouteV2 with a transfer, sync, close and address lookups is a separate routing program. Resolving accounts on the host does not establish trusted outputs, program effects, swap limits or closure destinations on the device. Keep expanded review or refuse the request. Preserve warnings and one-shot consent. An extra debit, unrecognized program, unverified lookup, modified suffix or redirected destination must never use the two-screen Fill review.

## Testing

The [offline emulator suite](../../scripts/emulator/solana/test_jupiter_rfq.py) uses synthetic addresses, amounts and blockhashes. It checks the rendered terms, exact message signatures, rejection, cancellation and the two-step exclusion. The RouteV2 example is structural and uses an invented route plan. On a dedicated test device, check early release before the hold completes, decline at each prompt, then confirm that a retry requires fresh review. Do not use live orders.
