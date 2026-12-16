# NEAR Intents 1Click on KeepKey 7.17.0

**Use a disposable, empty test device.** Switching from signed to unsigned firmware wipes the device. Never use a wallet with funds or enter recovery words into this tool. This is a signing test on Ethereum mainnet. No balances, deposits, token approvals or broadcasts are needed.

## Prepare the test

1. Obtain the full unsigned image from the candidate's CI run and compare its SHA-256 with the build manifest. Install it with the KeepKey custom firmware updater on the disposable device. Initialize a fresh test wallet there. Disconnect any other hardware wallets and close Vault and other wallet apps.
2. From the firmware checkout, use Python 3.10 or later with the pinned client. The USB transport requires libusb. Run the following commands from the repository root.

```sh
git submodule update --init deps/python-keepkey
python3 -m venv .venv-1click
.venv-1click/bin/python -m pip install 'protobuf==3.20.3' mnemonic ecdsa libusb1 'pycryptodome>=3.15' eth-keys eth-utils rlp
.venv-1click/bin/python -B scripts/near_1click/test_host.py
export IMAGE=/path/to/the/full/firmware.keepkey.bin
.venv-1click/bin/python -I -B scripts/near_1click/device_test.py "$IMAGE"
```

The last command checks the reported revision, full firmware hash and capability 37 over the normal USB interface. It makes no network request. A mismatch stops the test. This comparison detects loading the wrong file. It does not attest to the integrity of a device that lies about its firmware.

## Exercise the four prompts

```sh
.venv-1click/bin/python -I -B scripts/near_1click/device_test.py "$IMAGE" --test eth
.venv-1click/bin/python -I -B scripts/near_1click/device_test.py "$IMAGE" --test usdt
```

Add `--legacy` to run either direction with EIP-155. The default is EIP-1559. Each execution uses one order. Type `TEST` to show the test account. Compare it with the terminal. Typing `QUOTE` sends that public address to `1click.chaindefuser.com` as payout and refund for a real, unfunded quote. The tool checks the production signature, local order, earliest deadline, a 60-second limit and pending status. The address must be the first Ethereum account at `m/44'/60'/0'/0/0`.

| Device page | What to compare | Action |
| --- | --- | --- |
| NEAR 1CLICK / ETHEREUM | 0.03 ETH or 40 USDT, minimum output in the other asset, payout and refund path | Tap and release |
| 1CLICK QUOTE FEES | Withdrawal and refund terms, signed issue time | Tap and release |
| DEPOSIT NONCE | Nonce 9007199254740991, all 40 address digits across two lines, signed deadline | Tap and release |
| HOLD TO SIGN 1CLICK | Exact input, maximum gas cost in ETH, signed inactivity time | Hold until confirmed and release |

Only proceed if the display matches. If anything differs, disconnect the disposable device before the final hold. Each successful trial creates a real signature using a deliberately high test nonce. The tool checks the transaction hash, recovers the signing account, discards the result and checks status again. It never prints or sends a signature. **Never send funds to a displayed address.** Record the firmware revision, hardware model, direction, fee type, four pages and result. Do not record PINs, backups or passphrases.

Repeat with these options to test refusal. Each negative trial must report the expected failure.

| Option | Expected result |
| --- | --- |
| `--case cancel` | Tap through the three review pages. The host sends Cancel before acknowledging the final hold. |
| `--case bad-proof` | An altered manager signature fails before transaction review. |
| `--case bad-payment` | A different native value fails before transaction review. |

## What the device verifies

The full build accepts only the version 1 `EthereumSignNearDeposit` message (1713). The firmware checks the [1Click signature](https://docs.near-intents.org/integration/distribution-channels/1click-api/verify-quote-signature) against the production manager in [SDK 0.1.26](https://github.com/defuse-protocol/one-click-sdk-typescript/blob/414467b879863661e736eab338b316f567db68fe/src/quote-signature.ts). It hashes the exact sorted projection and verifies Ed25519 over the Base58 digest. A key rotation requires a firmware update. A separate parser checks the entire projection against a fixed schema. USD strings and provider formatting never set the displayed amounts.

The profile accepts only exact input on Ethereum chain 1, native ETH and the pinned six-decimal USDT contract, in opposite directions. Both payout and refund must equal the signing account. Native ETH requires 21,000 gas and no data. USDT requires exactly one 68-byte transfer with zero ETH and 45,000 to 200,000 gas. Amounts fit unsigned 64-bit base units. The slippage ceiling is 5% and the gas ceiling is 0.01 ETH. The test client requests 1% slippage. All signature checks, review and signing happen in one operation. An error must end the attempt. Never retry through ordinary Ethereum signing.

The offline signer has no trusted UTC clock or provider connection. It displays signed times and limits the review with a monotonic timer. Freshness, status, omitted optional metadata and settlement are outside its proof. The test host rejects extra routing options and enforces freshness. This profile covers neither native NEAR transactions nor arbitrary 1Click routes. Bitcoin-only firmware omits the operation. The Vault address label alone does not invoke this signer.
