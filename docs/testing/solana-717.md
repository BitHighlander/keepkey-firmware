# Solana review in the 7.17 candidate

Full firmware supports blockhash refresh on eligible transactions. It can show two interactive pages for two narrowly defined swap families. Firmware selects the review from the message. No host option can request fewer prompts. Bitcoin-only does not advertise Solana support.

| Transaction | Request | Device review |
| --- | --- | --- |
| JupiterZ native SOL ↔ USDC, exact Fill layouts below | One original `SolanaSignTx` | Terms, then expiry and maker with one signing hold |
| Pinned Raydium CPMM WSOL ↔ USDC with its exact certified descriptor | `SolanaSignTx` or eligible Start and Finish | Terms, then network fee and issuer with one signing hold |
| Jupiter V6 router, extra effects or unrecognized fill | Existing transaction flow | Expanded review or refusal |

An off-chain quote can expire during any review. Check validity before requesting a signature and again before submission. Never retry a cancelled swap automatically.

## JupiterZ on the original message

In the synthetic messages (`jupiter_setup.bin`, `jupiter_existing.bin` and `jupiter_reverse.bin` in [`unittests/firmware/solana_vectors/`](../../unittests/firmware/solana_vectors/), reviewed by the `CompactSwapReview` cases in [`unittests/firmware/solana.cpp`](../../unittests/firmware/solana.cpp)) the maker is the fee payer and required signer 0. The KeepKey user is the taker at required signer 1. The user gives a short press on the terms, then holds and releases on the page with the complete maker address and absolute UTC expiry. Both pages must fit. The device has no wall clock and makes no claim about the remaining lifetime.

| User pays | Message | Terms and account effects |
| --- | --- | --- |
| SOL | 504 bytes | Pay 0.5 SOL for 70 USDC. Idempotent creation of the user's USDC account can cost additional rent if new. The message sets no numeric rent cap. |
| SOL | 462 bytes | Pay 0.5 SOL for 70 USDC without setup. The destination must still be the taker’s derived USDC account. The device cannot check whether the account exists. |
| USDC | 495 bytes | Pay 70 USDC for 0.5 SOL. The maker funds and closes the temporary wrapped SOL account to deliver native SOL. |

* Preserve the original message bytes and signature slots. Send the **bare v0 message** on the standard taker path. Check both required keys and any existing signatures. Verify the returned signature over those same bytes and place it in the taker slot. Leave the maker slot intact for the provider. Do not refresh, reorder, recompile, use message signing, add hints or attach a certificate. Start and Finish cannot authorize these two-signer orders.
* The [Order Engine](https://github.com/jup-ag/rfq-webhook-toolkit/blob/67cf7f3e6eeba5eb9c5f1dcff85cbaf3ebebeabf/programs/order-engine/src/instructions/fill.rs) is `61DFfeTKM7trxYcPQCM78bJ794ddZprZpAwAnLiwTpYH`. All three layouts use only distinct static accounts, a nonzero compute unit price followed by a nonzero compute unit limit of at most 1,400,000 units, and a single final Fill. The 504-byte layout also includes idempotent setup of the taker's USDC account immediately before Fill. The 462-byte layout omits both the setup and its program, leaving 11 keys instead of 12.
* Writable non-signers can appear in any order. Each must have exactly one matching derived role in Fill. Bind the setup destination to the same taker account, derive both USDC accounts and the maker's wrapped SOL account, and require the maker's temporary PDA for the unwrap. Signer order, privileges, read-only accounts and program identities stay fixed. Lookups, extra debits or other instructions disqualify the short review.
* Fill starts with `a860b7a35c0a28a0`. The little-endian fields are the debit, payout and signed Unix expiry. The debit and payout must both be nonzero, and the expiry must fall in 2000 through 2099 UTC (from 946684800 up to, not including, 4102444800); anything else falls back to the existing flow. The [metadata](https://github.com/jup-ag/rfq-webhook-toolkit#non-standard-payload) is pinned to `05 00 00 00 00` including two undocumented zero bytes. The screen indicates five basis points and shows the encoded amounts directly. Do not deduct the fee a second time. The maker's total fee includes 10,000 lamports for two signatures plus the priority fee rounded up to whole lamports.
* Clients must check the cluster, provider, account state, spend, payout, maker and quote deadline independently. A one-step request carries no genesis hash. A program ID alone does not attest the deployed code or future upgrades. Keep the existing host warnings and refuse an unexpected route. Test with synthetic data or a non-broadcast simulation before production use.

## Review and refresh on eligible single-signer requests

A compatible host first checks the device capability `solana-two-step-signing`. It sends `SolanaReviewStart` with the original bare message, path, genesis hash and any required proofs. The device reviews the transaction, then displays progress and returns a one-use challenge. Start cannot return a signature.

Fetch a recent blockhash and its last valid block height from the same cluster. Send `SolanaReviewFinish` with the challenge, complete updated request and identical genesis hash. Only the blockhash and any required transaction-bound lookup signature may change. The firmware rechecks the signer, certificate, display mode and committed data. The 30-second window starts when the device arms the challenge and includes the final confirmation. A cancelled, disconnected, expired or consumed review requires a new Start. Avoid intervening device queries during this exchange.

The device checks that the hash changed and is nonzero. The host must independently check the cluster, blockhash validity and remaining quote lifetime. One-step signing has no genesis field. Refresh does not renew an expired quote.

## Two review pages for direct Raydium CPMM

| User action | Required text in the test fixture |
| --- | --- |
| Short press to continue | SOLANA: RAYDIUM CPMM · Pay 0.5 WSOL · Receive at least 70 USDC · To my account |
| Hold and release to authorize | CONFIRM SWAP · Network fee up to 0.000005 SOL · Described by Solana TEST ONLY 563A4F5C · certified by KeepKey |

The second page is the sole signing hold. Two-step signing puts the refresh between pages. A non-interactive progress screen can appear. Both pages must fit before the first is offered. WSOL means wrapped SOL held in a token account. The fixture does no wrapping or unwrapping.

### Raydium client contract

The synthetic requests `raydium_request.bin` and `raydium_reverse.bin` in [`unittests/firmware/solana_vectors/`](../../unittests/firmware/solana_vectors/) show the exact layout and program addresses; the `CompactSwapReview` cases in [`unittests/firmware/solana.cpp`](../../unittests/firmware/solana.cpp) review them. They use offline keys and a public test issuer. Never submit these examples.

* Use a bare v0 message of exactly 579 bytes with one signing fee payer on a standard Solana path, 15 distinct static keys, six other writable accounts, eight read-only accounts and no lookups. Omit host token and recipient hints. For refresh the supplied genesis must equal mainnet's genesis.
* Supply a valid Solana ClearSign certificate and delegate signature for the exact KKSOLSC1 v2 schema with SHA-256 `ef3c473599e4006f1c2ee80ca957861f8f94ddf663d006b161561e68b73df58c`. The schema labels both token accounts. A generic receipt claim would be misleading if the output belonged to another wallet. The firmware separately verifies the route.
* First execute [Raydium CPMM](https://github.com/raydium-io/raydium-cp-swap/blob/master/programs/cp-swap/src/instructions/swap_base_input.rs) SwapBaseInput with a nonzero debit and nonzero minimum output. Only the pinned config 16 WSOL and [USDC](https://developers.circle.com/stablecoins/usdc-contract-addresses) pool qualifies, in either direction. The authority, configuration, pool, two vaults and observation account are fixed. Both token programs must be legacy SPL.
* Follow the swap with exactly two [CreateIdempotent instructions](https://github.com/solana-program/associated-token-account/blob/main/program/src/processor.rs) for the signer's canonical source and output accounts in that order. Both accounts must already exist for the preceding transfers to succeed. Address derivation alone cannot establish the current owner. These postconditions check owner and mint during execution. A failed check rolls back the swap. Network fees can still apply. This does not rule out existing delegates or close authorities.
* No additional instructions qualify. With one signature and no priority fee the [network fee](https://solana.com/docs/core/fees) is 5,000 lamports. The bounds include trading effects. Pool fees are not separately itemized.

Other transfers and routes keep the existing review or refusal. This includes Jupiter V6, Token-2022, unrecognized setup or cleanup, tips and additional signers. Raw SignMessage bytes never qualify for either two-page review.

## Qualification

In this tree both reviews are covered by the native unit tests: the `CompactSwapReview` cases in [`unittests/firmware/solana.cpp`](../../unittests/firmware/solana.cpp), over the messages in [`unittests/firmware/solana_vectors/`](../../unittests/firmware/solana_vectors/). From the build directory, run

```sh
./bin/firmware-unit --gtest_filter='CompactSwapReview.*'
```

Pending qualification targets, not yet gates: an emulator suite of 40 Raydium cases and one of 115 JupiterZ cases, each run in a private emulator and each required to pass on its own, with no skipped test and no result from another suite counting. Neither suite, nor a report that checks them, is part of this tree yet.

For Raydium, the routed samples corroborate the pool addresses only. Before enabling a production route, review the deployed program and upgrade assumptions, qualify the exact three instructions in a non-broadcast simulation, verify owner-change rollback and fee handling, and review the descriptor on older firmware. Production issuance and client routing remain separate decisions.

The synthetic seven-instruction RouteV2 control exercises a transfer, sync, account closure and 13 referenced lookup keys. A host-resolved account list cannot establish all on-device effects. Keep the warnings and expanded review or refusal. Matching a program or instruction count alone never qualifies a swap.

On a disposable QA device verify short press, early release followed by a complete new 1.2-second hold, signing only after release, cancellation at both pages, expiry during confirmation and USB interruption. For JupiterZ, compare the exact taker debit, payout, conditional rent or unwrap, maker fee, full maker and UTC deadline in both directions. Confirm that rejecting either page returns no signature and that a new quote starts a new review. Repeat a Bitcoin confirmation on both variants. Record press-to-sign time, quote age, and submission outcome separately. Emulator decisions do not measure these timings or establish a reduction in quote expirations.
