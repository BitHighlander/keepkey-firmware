# Reproducible builds

Compare the **payload** of your build with the same release and product.
Signing changes the header, so the whole-file hash of a local unsigned build
will differ from the signed release.

## Check a full firmware release

Set `TAG` to the release tag, including the leading `v`. From the repository
root, run the [verification script](../scripts/build/verify-repro.sh) with
Git, Docker and curl installed.

```sh
./scripts/build/verify-repro.sh "$TAG"
```

The script checks out the tag and its submodules in a temporary clone,
runs the tag's Docker [release build](../scripts/build/docker/device/release.sh)
and downloads the full firmware image from GitHub. The 7.17 build pins the
Docker image by digest. To use a signed image you already have, set `IMAGE`
to its path and run the following instead.

```sh
./scripts/build/verify-repro.sh "$TAG" --local "$IMAGE"
```

`--local` skips the download of the release image. The clone and build still
run. The script checks the `KPKY` magic and payload length of both images,
then prints the whole-file and payload SHA-256 hashes for each. `PASS` means
the payload hashes match. On a mismatch it prints `FAIL` and keeps the build
directory for inspection.

On success the script removes its temporary clone and download. To verify
signatures separately, save a copy of the signed release as `$IMAGE` and run
`./scripts/release/verify-signatures.py "$IMAGE"` from the release checkout.
This requires the Python `ecdsa` package and checks three signatures against
distinct keys from [pubkeys.h](../include/keepkey/board/pubkeys.h).

## Manual check for either product

The verification script builds only full firmware. For a manual check,
set `IMAGE` to the absolute path of the matching signed image. Start with
a clean checkout of the tag. Run the commands in bash: `pipefail` is not
available in every `sh`.

```bash
set -eo pipefail
git clone --branch "$TAG" --recursive https://github.com/keepkey/keepkey-firmware
cd keepkey-firmware
./scripts/build/docker/device/release.sh
for image in bin/firmware.keepkey.bin "$IMAGE"; do
  size=$(wc -c < "$image")
  if [ "$size" -le 256 ]; then
    echo "Missing firmware payload in $image" >&2
    exit 1
  fi
done
tail -c +257 bin/firmware.keepkey.bin | shasum -a 256
tail -c +257 "$IMAGE" | shasum -a 256
```

For Bitcoin-only, replace the build command with
`./scripts/build/docker/device/release.sh -DKK_BITCOIN_ONLY=ON`. Compare the
two hashes with `sha256 (payload)` in the matching
[hash manifest](../scripts/release/hash-manifest.sh). Use `HASHES.txt` for
full firmware or `HASHES-bitcoin-only.txt` for Bitcoin-only.

## What the hashes cover

The [application header](../tools/firmware/header.s) occupies the first
256 bytes. Offsets start at zero, so `tail -c +257` starts at the first
payload byte.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 4 | `KPKY` |
| 4 | 4 | Payload length, little-endian |
| 8 | 3 | Signer key indexes |
| 11 | 1 | Storage preservation flag |
| 12 | 4 | Metadata flags |
| 16 | 48 | Reserved |
| 64 | 192 | Three 64-byte signatures |

The unsigned build has zeroed signer indexes and signature slots. Signing
fills these fields and leaves the payload unchanged.

On hardware, `Features.firmware_hash` covers the installed header, including
signatures, and the declared payload. Compare it with `sha256 (device image)`
in the manifest generated **after signing**. `Features.revision` identifies
the source commit when the build embeds it.
