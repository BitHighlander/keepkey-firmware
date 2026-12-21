# Passkeys in firmware 7.17

KeepKey works as a USB security key for CTAP2 and U2F. Set up your wallet
before registering a passkey. At the **Create Passkey** or **Use Passkey**
prompt, check the site on the device and hold the button for 1.5 seconds.
The prompt times out after 30 seconds.

## Credentials and PIN

KeepKey can store **four discoverable passkeys**. If you register another
for the same site and user ID, KeepKey asks you to replace the existing one.
If all four slots are full, delete an unused passkey before adding a different
account. Non-discoverable credentials use no slot. The site supplies the
credential ID when you sign in.

The security-key PIN (ClientPIN) is separate from the wallet PIN. Your
platform prompts for it. Use at least four Unicode code points and at
most 63 UTF-8 bytes.

There are eight PIN attempts. After three consecutive wrong attempts in
one power cycle, unplug and reconnect KeepKey to use any remaining attempts.
Reconnecting does not restore spent attempts. A correct PIN restores all
eight. At zero attempts the PIN is blocked.

## Resetting passkeys

**A passkey reset invalidates all passkeys and U2F credentials on this device.**
Keep another way to sign in to each account. The wallet recovery sentence
alone cannot restore these passkeys.

Request `authenticatorReset` within 10 seconds of power-up. Hold the button
on **Reset Passkeys**. This clears the security-key PIN and stored passkeys,
changes the credential generation and disables legacy U2F handles. It leaves
the wallet intact.

## Host support

* `authenticatorGetInfo` reports `FIDO_2_0` and `U2F_V2`. The AAGUID is
  `4ae2ccc1-d032-4099-9085-9e0b4f61e8c8`. The USB HID interface accepts
  `CBOR`, `CANCEL` and legacy `MSG`. Expect `KEEPALIVE` while a hold is pending.
  The device does not advertise built-in user verification, enterprise
  attestation, large blobs or `hmac-secret`.
* `authenticatorMakeCredential` requires ES256 (P-256, algorithm `-7`) and
  returns packed self-attestation without a certificate. Set `rk` to request
  a discoverable passkey. Allow and exclude lists accept up to eight entries.
* `authenticatorGetAssertion` normally asks for a hold. An empty or omitted
  allow list selects discoverable credentials. With `up=false`, discovery
  requires user verification. For multiple discoverable matches, send
  `authenticatorGetNextAssertion` on the same channel within 30 seconds
  of each assertion, without intervening commands.
* Use `authenticatorClientPIN` protocol 1 to set or change the PIN, read
  retries and request a token. The `clientPin` option reports whether a PIN
  is set. A hold establishes user presence. The UV flag requires valid
  PIN-token authorization. Once a PIN is set, registration requires it too.
* `credMgmt` and `pinUvAuthToken` are advertised. For
  `authenticatorCredentialManagement`, use ClientPIN subcommand 9 to request
  management permission (`0x04`). Omit the relying party ID for device-wide
  access. Use the same channel to read slot counts, list sites
  and credentials, or delete a credential. Deletion also requires a hold.
  Tokens expire after 30 seconds.
* A [storage compatibility lock](StorageVersionGate.md) blocks CTAP2
  commands with `CTAP2_ERR_NOT_ALLOWED`.

## Storage

V21 stores discoverable entries, the device-bound salted PIN verifier and
the credential generation in the plaintext area reserved in V17. The device
derives credential private keys from the U2F root. New 64-byte credential
IDs contain a hardened path and a MAC bound to the site's ID hash and
current generation. New discoverable IDs also require a live slot.
Migration from V17 allows older U2F handles until a passkey reset.

The firmware checks the random draws for the generation, ClientPIN ECDH
private keys, PIN salts and PIN tokens. If a check fails, the operation
fails. Each ECDH key is cleared on the first key agreement attempt.
