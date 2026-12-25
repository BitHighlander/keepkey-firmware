#!/bin/sh
unset CDPATH
# Generate the published hash manifest for a directory of release artifacts.
#
# This is a standalone script, not steps inside release.yml, because the
# manifest has to be produced TWICE: once over the unsigned build, and again
# by the key holders over the signed binaries they are about to upload. When
# it was generated only over the unsigned build, the published full-image
# hash described the unsigned draft -- the binary nobody installs -- while
# the checklist quietly swapped the signed one in underneath it. That is the
# most likely origin of the wrong v7.14.1 hash that ended up pinned in
# KeepKey Vault.
#
# Usage:
#   scripts/release/hash-manifest.sh <dir> <version> <variant> [suffix]
#   scripts/release/hash-manifest.sh --require-signed <dir> <version> <variant> [suffix]
#   scripts/release/hash-manifest.sh --self-test
#
# Writes HASHES<suffix>.txt into <dir>. With --require-signed it exits non-zero
# unless every application firmware image carries three distinct signer slots
# and three non-zero signatures -- run it that way before publishing.
#
# Application metadata descriptor (include/keepkey/board/memory.h):
#   0x00  4  magic 'KPKY'      0x08  1  sig_index1     0x40  64  signature 1
#   0x04  4  codelen (LE)      0x09  1  sig_index2     0x80  64  signature 2
#                              0x0A  1  sig_index3     0xC0  64  signature 3
#                              0x0B  1  sig_flag      0x0C  4  meta_flags
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail

# keepkey.ld reserves the 38-byte upload prefix and one byte for the strict limit.
MAX_IMAGE_LEN=$((0xA0000 - 38 - 1))

digest() {
  if command -v sha256sum >/dev/null; then sum=$(sha256sum) || return 1
  else sum=$(shasum -a 256) || return 1
  fi
  sum=${sum%% *}
  [ "${#sum}" -eq 64 ] || return 1
  case "$sum" in *[!0-9a-fA-F]*) return 1;; esac
  echo "$sum"
}

# EVERY od CALL PASSES -v. Without it od collapses repeated identical lines to
# a single '*', so 192 zero bytes render as one line of zeros plus '*' -- and
# the '*' survives `tr -d '0'`, which made an entirely unsigned image read as
# signed. That defect is the reason this file's checks are per-region below
# rather than one concatenated blob.
#
# Little-endian uint32 at byte offset $2 of file $1. NR==1 because od closes
# with a trailing offset line that awk would otherwise emit as a second value.
le32() {
  od -v -An -tu1 -j"$2" -N4 "$1" |
    awk 'NR == 1 {print $1 + $2 * 256 + $3 * 65536 + $4 * 16777216}'
}
u8() { od -v -An -tu1 -j"$2" -N1 "$1" | awk 'NR == 1 {print $1}'; }
is_kpky() { magic=$(od -v -An -c -N4 "$1" | tr -d ' \n') || exit 1; [ "$magic" = KPKY ]; }

# True if the 64-byte signature slot $2 (0..2) of file $1 is not all zeroes.
sig_present() {
  _off=$((64 + $2 * 64))
  sig=$(od -v -An -tx1 -j"$_off" -N64 "$1" | tr -d ' \n' | tr -d '0') || exit 1
  [ -n "$sig" ]
}

# A 3-of-5 quorum: three signer slots, each in the valid range 1..5, all
# distinct, and each of the three 64-byte signature regions independently
# non-zero.
#
# WHAT THIS PROVES, EXACTLY: that the canonical unsigned draft -- zero indices,
# zero signature area -- was not published. Nothing more. A region holding a
# single non-zero byte passes, so this cannot distinguish a real ECDSA
# signature from a placeholder, and it cannot detect a forgery at all.
#
# The five signing public keys are in include/keepkey/board/pubkeys.h, so real
# verification is not blocked on obtaining them -- it needs a host-side
# secp256k1 verifier over the declared code payload. Run verify-signatures.py for that
# cryptographic check; do not describe this structural check as proof the
# release is correctly signed.
has_quorum() {
  _i1=$(u8 "$1" 8) && _i2=$(u8 "$1" 9) && _i3=$(u8 "$1" 10) || exit 1
  for _i in "$_i1" "$_i2" "$_i3"; do
    [ "$_i" -ge 1 ] && [ "$_i" -le 5 ] || return 1
  done
  [ "$_i1" -ne "$_i2" ] && [ "$_i1" -ne "$_i3" ] && [ "$_i2" -ne "$_i3" ] || return 1
  sig_present "$1" 0 && sig_present "$1" 1 && sig_present "$1" 2
}

# Full firmware embeds the production ClearSign root. Bitcoin-only omits it.
# The debug emulator can load this test root at runtime. Neither release
# variant may contain it, even when built outside release.yml.
ALPHA_CLEARSIGN_ROOT_HEX=02de9231b2094433235532fb1932e324a2c7304195e12e610c675cccbbd606dae7
check_no_test_root() {
  python3 -I - "$1" "$ALPHA_CLEARSIGN_ROOT_HEX" <<'PY'
import sys
from pathlib import Path

if bytes.fromhex(sys.argv[2]) in Path(sys.argv[1]).read_bytes():
    sys.exit(f"ERROR: emulator ClearSign test root in {sys.argv[1]}")
PY
}


fail() { echo "self-test: $1"; exit 1; }

expect_refusal() {
  local reason=$1
  shift
  if sh "$0" "$@" >"$d/stdout" 2>"$d/stderr"; then fail "expected refusal: $reason"; fi
  grep -Fq "$reason" "$d/stderr" || { cat "$d/stderr" >&2; fail "missing refusal: $reason"; }
  [ ! -s "$d/stdout" ] || fail "manifest printed on failure: $reason"
}

# Writes 64 non-zero bytes into signature slot $2 (0..2) of $1.
sign_slot() {
  _o=$((64 + $2 * 64))
  dd if=/dev/zero bs=1 count=64 2>/dev/null | tr '\000' '\052' |
    dd of="$1" bs=1 seek="$_o" conv=notrunc 2>/dev/null
}

self_test() {
  d=$(mktemp -d)
  trap 'rm -rf "$d"' EXIT
  # 256-byte descriptor + 4 bytes of "code": magic, codelen=4, no signatures.
  printf 'KPKY\004\000\000\000' > "$d/f.bin"
  dd if=/dev/zero bs=1 count=248 >> "$d/f.bin" 2>/dev/null
  printf 'code' >> "$d/f.bin"
  cp "$d/f.bin" "$d/unsigned.elf"
  is_kpky "$d/f.bin" || fail "magic not detected"
  [ "$(le32 "$d/f.bin" 4)" = "4" ] || fail "codelen misread"
  has_quorum "$d/f.bin" && fail "unsigned image claimed quorum"

  # THE od REGRESSION. Valid distinct in-range slots, but the whole 192-byte
  # signature area is still zero. Under `od` without -v that area renders as one
  # zero line plus '*', and the '*' survived `tr -d '0'`, so this exact shape --
  # an unsigned binary with its indices filled in -- passed the gate.
  printf '\001\002\004\001' | dd of="$d/f.bin" bs=1 seek=8 conv=notrunc 2>/dev/null
  has_quorum "$d/f.bin" && fail "all-zero signature area passed quorum (od -v)"

  # One signature present is not three. The previous self-test wrote a single
  # byte here and declared the quorum valid, which is why none of this was
  # caught.
  sign_slot "$d/f.bin" 0
  has_quorum "$d/f.bin" && fail "one signature passed a 3-of-5 quorum"
  sign_slot "$d/f.bin" 1
  has_quorum "$d/f.bin" && fail "two signatures passed a 3-of-5 quorum"
  sign_slot "$d/f.bin" 2
  has_quorum "$d/f.bin" || fail "three signed slots failed quorum"

  # Slots outside 1..5 are not signers, however non-zero.
  printf '\001\002\006' | dd of="$d/f.bin" bs=1 seek=8 conv=notrunc 2>/dev/null
  has_quorum "$d/f.bin" && fail "out-of-range signer slot 6 passed quorum"
  printf '\001\002\000' | dd of="$d/f.bin" bs=1 seek=8 conv=notrunc 2>/dev/null
  has_quorum "$d/f.bin" && fail "zero signer slot passed quorum"

  # Repeated slots are not a quorum, however non-zero.
  printf '\001\001\004' | dd of="$d/f.bin" bs=1 seek=8 conv=notrunc 2>/dev/null
  has_quorum "$d/f.bin" && fail "duplicate slots passed quorum"

  # Neither mode may publish a firmware manifest without its application.
  e="$d/release"
  mkdir "$e"
  for mode in unsigned signed; do
    if [ "$mode" = signed ]; then set -- --require-signed; else set --; fi
    if sh "$0" "$@" "$e" 0.0.0 full "" >/dev/null 2>&1; then
      rm -rf "$e"; fail "$mode mode passed an empty directory"
    fi
    printf 'not an application image' > "$e/firmware.keepkey.v0.0.0.bin"
    if sh "$0" "$@" "$e" 0.0.0 full "" >/dev/null 2>&1; then
      rm -rf "$e"; fail "$mode mode passed an invalid application descriptor"
    fi
    rm "$e/firmware.keepkey.v0.0.0.bin"
  done
  # A SIGNED application carrying the alpha ClearSign root is refused: the
  # alpha root is alpha-only and must never reach a production release.
  printf 'KPKY\100\000\000\000' > "$e/firmware.keepkey.v0.0.0.bin"
  dd if=/dev/zero bs=1 count=248 >> "$e/firmware.keepkey.v0.0.0.bin" 2>/dev/null
  printf '\001\002\003\001' | dd of="$e/firmware.keepkey.v0.0.0.bin" bs=1 seek=8 conv=notrunc 2>/dev/null
  sign_slot "$e/firmware.keepkey.v0.0.0.bin" 0
  sign_slot "$e/firmware.keepkey.v0.0.0.bin" 1
  sign_slot "$e/firmware.keepkey.v0.0.0.bin" 2
  printf '%s' "$ALPHA_CLEARSIGN_ROOT_HEX" | xxd -r -p >> "$e/firmware.keepkey.v0.0.0.bin"
  dd if=/dev/zero bs=1 count=31 2>/dev/null | tr '\000' '\061' >> "$e/firmware.keepkey.v0.0.0.bin"
  app="$e/firmware.keepkey.v0.0.0"
  expect_refusal "emulator ClearSign test root in ${app##*/}.bin" --require-signed "$e" 0.0.0 full
  check_no_test_root "$d/absent" 2>/dev/null && fail "root scan read error ignored"
  # The same hex digits shifted by half a byte do not encode the test root.
  printf 'f%s0' "$ALPHA_CLEARSIGN_ROOT_HEX" | xxd -r -p |
    dd of="$app.bin" bs=1 seek=256 conv=notrunc 2>/dev/null
  sh "$0" --require-signed "$e" 0.0.0 full >/dev/null || fail "half-byte root match"
  # The signatures do not cover these header bytes, and the bootloader obeys them.
  for flags in '\000\000' '\007\000' '\001\001'; do
    printf "$flags" | dd of="$app.bin" bs=1 seek=11 conv=notrunc 2>/dev/null
    expect_refusal "sig_flag must be 1 and meta_flags 0" --require-signed "$e" 0.0.0 full
  done
  printf '\001\000' | dd of="$app.bin" bs=1 seek=11 conv=notrunc 2>/dev/null
  echo invalid > "$app.elf"
  sh "$0" --require-signed "$e" 0.0.0 full >/dev/null 2>&1 && fail "invalid full ELF accepted"
  rm "$app.elf"
  mv "$app.bin" "$app-bitcoin-only.bin"
  sh "$0" --require-signed "$e" 0.0.0 bitcoin-only >/dev/null 2>&1 && fail "missing BTC marker accepted"
  cp "$app-bitcoin-only.bin" "$d/no-marker"
  for marker in KeepKeyBTCX EmulatorBTC 'KeepKeyBTC\000Emulator\000' 'KeepKeyBTC\000EmulatorBTC'; do
    printf '%b' "$marker" | dd of="$app-bitcoin-only.bin" bs=1 seek=256 conv=notrunc 2>/dev/null
    sh "$0" --require-signed "$e" 0.0.0 bitcoin-only >/dev/null 2>&1 && fail "$marker accepted as BTC"
  done
  cp "$d/no-marker" "$app-bitcoin-only.bin"
  printf 'KeepKeyBTC\000' | dd of="$app-bitcoin-only.bin" bs=1 seek=256 conv=notrunc 2>/dev/null
  sh "$0" --require-signed "$e" 0.0.0 bitcoin-only >/dev/null || fail "BTC marker refused"
  echo invalid > "$app-bitcoin-only.elf"
  sh "$0" --require-signed "$e" 0.0.0 bitcoin-only >/dev/null 2>&1 && fail "invalid BTC ELF accepted"
  rm "$app-bitcoin-only.elf"
  mv "$app-bitcoin-only.bin" "$app.bin"
  for marker in 'Emulator\000' KeepKeyBTC EmulatorBTC; do
    printf '%b' "$marker" | dd of="$app.bin" bs=1 seek=256 conv=notrunc 2>/dev/null
    sh "$0" --require-signed "$e" 0.0.0 full >/dev/null 2>&1 && fail "$marker accepted as full"
  done
  printf KeepKeyFull | dd of="$app.bin" bs=1 seek=256 conv=notrunc 2>/dev/null
  for extra in bootloader.bin other.elf; do
    echo extra > "$e/$extra"
    sh "$0" --require-signed "$e" 0.0.0 full >/dev/null 2>&1 && fail "$extra accepted"
    rm "$e/$extra"
  done
  cp "$d/unsigned.elf" "$app.elf"
  expect_refusal "unexpected application image '${app##*/}.elf'" --require-signed "$e" 0.0.0 full
  rm "$app.elf"
  script=$PWD/$0
  [[ $0 = /* ]] && script=$0
  mkdir "$e/-P"
  for dir in "" -P; do
    (cd "$e" && HOME="$e" sh "$script" --require-signed "$dir" 0.0.0 full) >/dev/null 2>&1 && fail "wrong directory: $dir"
  done
  printf '%s' "$ALPHA_CLEARSIGN_ROOT_HEX" | xxd -r -p > "$app.elf"
  expect_refusal "emulator ClearSign test root in ${app##*/}.elf" --require-signed "$e" 0.0.0 full
  rm "$app.elf" "$app.bin" "$e/HASHES.txt"

  # A normal unsigned application still produces an explicitly unsigned manifest.
  printf 'KPKY\004\000\000\000' > "$e/firmware.keepkey.v0.0.0.bin"
  dd if=/dev/zero bs=1 count=248 >> "$e/firmware.keepkey.v0.0.0.bin" 2>/dev/null
  printf 'code' >> "$e/firmware.keepkey.v0.0.0.bin"
  mkdir "$e/HASHES.txt"
  expect_refusal "HASHES.txt is a directory" "$e" 0.0.0 full
  rmdir "$e/HASHES.txt"
  expect_refusal "missing its 3-of-5 quorum" --require-signed "$e" 0.0.0 full
  sh "$0" "$e" 0.0.0 full "" >"$d/stdout" || {
    rm -rf "$e"; fail "unsigned application refused"
  }
  grep -q 'THESE ARE THE UNSIGNED BUILD ARTIFACTS' "$e/HASHES.txt" || {
    rm -rf "$e"; fail "unsigned application mislabeled"
  }
  cmp "$d/stdout" "$e/HASHES.txt" || fail "published manifest differs from stdout"
  mv "$app.bin" "$app-bitcoin-only.bin"
  expect_refusal "bitcoin-only artifact lacks the KeepKeyBTC device marker" "$e" 0.0.0 bitcoin-only
  mv "$app-bitcoin-only.bin" "$app.bin"
  printf '#!/bin/sh\nexit 7\n' > "$e/sha256sum"
  chmod +x "$e/sha256sum"
  for cmd in tail wc od awk tr mv; do
    ln "$e/sha256sum" "$d/$cmd"
    PATH="$d:$PATH" sh "$0" "$e" 0.0.0 full >"$d/stdout" && fail "$cmd failure ignored"
    [ ! -s "$d/stdout" ] || fail "manifest printed on $cmd failure"
    rm "$d/$cmd"
  done
  ln "$e/sha256sum" "$e/shasum"
  PATH="$e:$PATH" sh "$0" "$e" 0.0.0 full >/dev/null && fail "digest failure ignored"
  cp "$e/firmware.keepkey.v0.0.0.bin" "$e/firmware.keepkey.v0.0.0-bitcoin-only.bin"
  sh "$0" "$e" 0.0.0 full >/dev/null 2>&1 && fail "mixed images accepted"
  rm "$e/firmware.keepkey.v0.0.0.bin"
  sh "$0" "$e" 0.0.0-bitcoin-only full >/dev/null 2>&1 && fail "variant in version accepted"
  rm "$e/firmware.keepkey.v0.0.0-bitcoin-only.bin"
  printf KPKY > "$e/firmware.keepkey.v0.0.0.bin"
  dd if=/dev/zero bs=252 count=1 >> "$e/firmware.keepkey.v0.0.0.bin" 2>/dev/null
  sh "$0" "$e" 0.0.0 full >/dev/null 2>&1 && fail "empty code accepted"
  printf '\001' | dd of="$app.bin" bs=1 seek=4 conv=notrunc 2>/dev/null
  sh "$0" "$e" 0.0.0 full >/dev/null 2>&1 && fail "truncated code accepted"
  printf xx >> "$app.bin"
  sh "$0" "$e" 0.0.0 full >/dev/null 2>&1 && fail "padded image accepted"
  for size in 655321 655322; do
    python3 -I - "$size" >"$app.bin" <<'PY'
import sys
size = int(sys.argv[1])
sys.stdout.buffer.write(b"KPKY" + (size - 256).to_bytes(4, "little") + bytes(size - 8))
PY
    if [ "$size" -eq 655321 ]; then
      sh "$0" "$e" 0.0.0 full >/dev/null || fail "largest upload refused"
    else
      expect_refusal "exceeds the 655321-byte upload limit" "$e" 0.0.0 full
    fi
  done
  test -s "$e/HASHES.txt" || fail "failed regeneration erased manifest"
  rm -rf "$e"

  echo "self-test: ok"
}

[ "$#" -eq 1 ] && [ "$1" = "--self-test" ] && { self_test; exit 0; }

REQUIRE_SIGNED=0
if [ "${1:-}" = "--require-signed" ]; then REQUIRE_SIGNED=1; shift; fi

[ "$#" -eq 3 ] || [ "$#" -eq 4 ] || exit 2
for arg in "$@"; do case "$arg" in --*) exit 2;; esac; done
DIR=$1; VERSION=$2; VARIANT=$3
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$ ]] || exit 2
case "$VARIANT" in
  full) SUFFIX= ;;
  bitcoin-only) SUFFIX=-bitcoin-only ;;
  *) echo "Unknown variant: $VARIANT" >&2; exit 1 ;;
esac
[ "${4-$SUFFIX}" = "$SUFFIX" ] || { echo "Variant and suffix disagree" >&2; exit 1; }
[ -n "$DIR" ] && [ -d "$DIR" ] || exit 2
case "$DIR" in /*) ;; *) DIR=./$DIR ;; esac
CHECKER=$(cd "$(dirname "$0")" && pwd -P)/../../tools/check_bitcoin_only_identity.py
cd -P -- "$DIR" && DIR=$(pwd -P) || exit 2

DEST="HASHES${SUFFIX}.txt"
OUT=$(mktemp "$DEST.XXXXXX")
trap 'rm -f "$OUT" "${PART:-}"' EXIT
PART=$(mktemp "$DEST.XXXXXX")

# Signed-ness is read off the artifacts rather than passed in, so the manifest
# cannot claim a state the bytes do not support.
#
# APPS counts application images. Without it "no unsigned image found" and "no
# image found at all" were the same answer, so --require-signed exited 0 on an
# empty directory and announced "Generated from the signed release artifacts" --
# a gate that passes when there is nothing to gate.
# Exactly one application image, and it must be the one this invocation names.
# A directory holding both variants' artifacts -- which is precisely what the
# release job's merge-multiple download produces -- would otherwise hash the
# bitcoin-only image into the full variant's manifest and vice versa.
EXPECTED_APP="firmware.keepkey.v${VERSION}${SUFFIX}.bin"
UNSIGNED=0
APPS=0
artifacts=(*.bin *.elf)
for f in "${artifacts[@]}"; do
  [ -f "$f" ] || continue
  if [ "$REQUIRE_SIGNED" -eq 1 ]; then check_no_test_root "$f"; fi
  is_kpky "$f" || continue
  if [ "$f" != "$EXPECTED_APP" ]; then
    echo "ERROR: unexpected application image '$f'; this manifest is for" >&2
    echo "       '${EXPECTED_APP}'. Generate each variant from its own" >&2
    echo "       directory, or the variants cross-contaminate." >&2
    exit 1
  fi
  APPS=$((APPS + 1))
  if ! has_quorum "$f"; then
    UNSIGNED=1
  elif [ "$REQUIRE_SIGNED" -eq 1 ]; then
    # Outside the signed payload: sig_flag 0 makes the bootloader erase storage
    # on update, and meta_flags bit 0 keeps it in update mode. See header.s.
    FLAGS=$(od -v -An -tx1 -j11 -N5 "$f" | tr -d ' \n')
    if [ "$FLAGS" != 0100000000 ]; then
      echo "ERROR: '$f': sig_flag must be 1 and meta_flags 0 (bytes 11-15: $FLAGS)" >&2
      exit 1
    fi
  fi
done

if [ "$APPS" -ne 1 ]; then
  echo "ERROR: no application image '${EXPECTED_APP}' in $DIR —" >&2
  echo "       nothing to publish." >&2
  exit 1
fi

{
  echo "# KeepKey Firmware v${VERSION} (${VARIANT}) — Hash Manifest"
  echo "#"
  if [ "$UNSIGNED" -eq 1 ]; then
    echo "# THESE ARE THE UNSIGNED BUILD ARTIFACTS. Signing rewrites each application"
    echo "# binary's 256-byte descriptor, changing its 'device image' and 'whole file'"
    echo "# hashes. Regenerate this file from the signed binaries before"
    echo "# publishing:"
    echo "#   scripts/release/hash-manifest.sh --require-signed . ${VERSION} ${VARIANT} ${SUFFIX}"
    echo "# The application payload hash and any ELF file hashes remain unchanged."
  else
    echo "# Generated from the signed release artifacts: ${APPS} application"
    echo "# image, carrying three distinct signer slots in 1..5 and three"
    echo "# non-empty signature regions."
    echo "#"
    echo "# That is a STRUCTURAL check with a narrow meaning: it proves the"
    echo "# canonical UNSIGNED DRAFT was not published. It does NOT verify the"
    echo "# signatures, and a region holding one non-zero byte would pass it."
  fi
  echo ""
} >> "$OUT"

for f in "${artifacts[@]}"; do
  [ -f "$f" ] || continue
  WHOLE=$(digest < "$f")

  if ! is_kpky "$f"; then
    if [ "$REQUIRE_SIGNED" -eq 1 ]; then
      [ "$f" = "${EXPECTED_APP%.bin}.elf" ] || { echo "Unexpected artifact: $f" >&2; exit 1; }
      python3 -I "$CHECKER" --artifact "$EXPECTED_APP" --elf "$f" --variant "$VARIANT" >&2
    fi
    # No KPKY descriptor: a bootloader image or a build product. The
    # device-image and payload framings below simply do not apply to it, and
    # applying them is how 'tail -c +257' ended up recommended for
    # bootloader.bin.
    {
      echo "$f  (no KPKY application descriptor)"
      echo "  sha256 (whole file)    $WHOLE"
      echo "    The file as published. This is NOT what Features.firmware_hash"
      echo "    reports, and 'tail -c +257' does not apply to it."
      echo ""
    } >> "$OUT"
    continue
  fi

  CODELEN=$(le32 "$f" 4)
  [ "$CODELEN" -gt 0 ] || { echo "Empty code in $f" >&2; exit 1; }
  SIZE=$(wc -c < "$f" | tr -d ' ')
  [[ "$SIZE" =~ ^[0-9]+$ ]] || exit 1

  # The descriptor must cover the entire file and the upload must fit in ROM.
  if [ "$SIZE" -ne $((256 + CODELEN)) ]; then
    echo "ERROR: '$f' is ${SIZE} bytes but its descriptor claims 256+${CODELEN}" >&2
    echo "       = $((256 + CODELEN)). Truncated or padded image; refusing to hash it." >&2
    exit 1
  fi

  if [ "$SIZE" -gt "$MAX_IMAGE_LEN" ]; then
    echo "ERROR: '$f' exceeds the ${MAX_IMAGE_LEN}-byte upload limit" >&2
    exit 1
  fi

  DEVICE=$WHOLE
  tail -c +257 "$f" > "$PART"
  # Check the product marker on both drafts and signed images, even without an ELF.
  python3 -I - "$CHECKER" "$PART" "$VARIANT" <<'PY'
import runpy
import sys
from pathlib import Path

runpy.run_path(sys.argv[1])["check_payload"](Path(sys.argv[2]).read_bytes(), sys.argv[3])
PY
  PAYLOAD=$(digest < "$PART")

  if has_quorum "$f"; then
    STATE="signed, signer slots ${_i1},${_i2},${_i3}"
  else
    STATE="UNSIGNED"
  fi

  {
    echo "$f  (application firmware, ${STATE})"
    echo "  sha256 (device image)  $DEVICE"
    echo "    Compare against the firmware hash your device reports"
    echo "    (Features.firmware_hash, shown in KeepKey Vault)."
    echo "    Covers the 256-byte metadata descriptor -- signatures included --"
    echo "    plus codelen (${CODELEN}) bytes of application code."
    echo "    Signing CHANGES this hash."
    echo "  sha256 (whole file)    $WHOLE"
    echo "    The file as published; identical to the device image hash above."
    echo "  sha256 (payload)       $PAYLOAD"
    echo "    Compare against your own reproducible build, with"
    echo "    'tail -c +257' applied to BOTH files -- a local build"
    echo "    has no signatures in its 256-byte descriptor."
    echo "    This proves the release binary came from the source."
    echo "    Signing does NOT change this hash, and it is NOT the hash"
    echo "    the device reports."
    echo ""
  } >> "$OUT"
done

if [ "$REQUIRE_SIGNED" -eq 1 ] && [ "$UNSIGNED" -eq 1 ]; then
  echo "ERROR: an application firmware image is missing its 3-of-5 quorum." >&2
  exit 1
fi
[ ! -d "$DEST" ] || { echo "$DEST is a directory" >&2; exit 1; }
mv "$OUT" "$DEST"
cat "$DEST"
