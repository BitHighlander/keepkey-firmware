# Storage version gate

**A signed upgrade must never wipe the wallet.** The bootloader decides
whether to preserve flash during installation. The application then has to
read the record it inherits.

## What 7.17 reads

Firmware 7.17 writes V21. It reads V20 from 7.16 with the same layout and
rewrites it as V21. The new number keeps V20 readers from silently dropping
the duress PIN and PIN failure limit. V17 records also migrate. Versions
18 and 19 belonged to incompatible development builds. Never reuse them.

Wallets created on Bitcoin-only firmware use a separate range starting at
10000. The current stamp is 10021. A wallet created on full firmware keeps
its normal version range when used on Bitcoin-only firmware.

At startup, `storage_init()` calls `storage_fromFlash()`, which uses
`version_from_int()` to select a reader.

| Record found at boot | Result from `storage_fromFlash()` |
| --- | --- |
| Current readable format with the legacy AdvancedMode bit clear | `SUS_Valid` |
| Current readable format with that bit set | `SUS_Updated` |
| Supported older format | `SUS_Updated` |
| Newer normal format | `SUS_TooNew` |
| Bitcoin-only record on full firmware | `SUS_BitcoinOnlyLocked` |
| Newer Bitcoin-only record on Bitcoin-only firmware | `SUS_BitcoinOnlyTooNew` |
| Invalid format, including V18 or V19 in a range this build reads | `SUS_Invalid` |

For `SUS_Updated`, startup commits the migrated record. For `SUS_Invalid`,
it calls `storage_reset()` and `storage_commit()`. The three lock results
leave flash intact and block further commits while locked.

A locked device can look uninitialized. Install compatible signed firmware
to recover access. Use Bitcoin-only firmware for a Bitcoin-only wallet.
Do not offer a wipe as the remedy for newer storage.

## Build checks

[storage.h](../include/keepkey/firmware/storage.h) defines the version
numbers. [storage.c](../lib/firmware/storage.c) checks them at compile time
with `_Static_assert`.

* `STORAGE_VERSION` must be at least `STORAGE_VERSION_LAST_SHIPPED` (20) and
  below `STORAGE_VERSION_BTC_ONLY_BASE` (10000).
* `STORAGE_VERSION_BTC_ONLY` is the base plus `STORAGE_VERSION`. It must be
  at least `STORAGE_VERSION_BTC_ONLY_LAST_SHIPPED` (10017).
* Each entry in [storage_versions.inc](../lib/firmware/storage_versions.inc)
  must match its position starting at 1. The last entry must equal
  `STORAGE_VERSION`. Keep the unused entries in place.

## Changing the format

1. Increase `STORAGE_VERSION` in `storage.h`. In `storage_versions.inc`,
   change the previous `STORAGE_VERSION_LAST` to `STORAGE_VERSION_ENTRY`
   and append the new version as `STORAGE_VERSION_LAST`.
2. Update the writer and `storage_fromFlash()` for both ranges. Keep the
   readers for all shipped formats. Check that newer records stay locked.
3. Run the [storage tests](../unittests/firmware/storage.cpp) for both
   products. Test an upgrade, reboot and PIN unlock. Compare the recovered
   key with the original.
4. In the [release commit](Release.md), raise `STORAGE_VERSION_LAST_SHIPPED`
   to `STORAGE_VERSION` when shipping a new normal version. For a new
   Bitcoin-only version, also raise `STORAGE_VERSION_BTC_ONLY_LAST_SHIPPED`
   to the shipped stamp. Update the shipped-version tests. Never lower
   either value.

## Signed upgrade test

Use a production device and signed images on both sides. The production
[bootloader](../tools/bootloader/usb_flash.c) requires a nonzero `SIG_FLAG`,
a previous image classified as signed and `SIG_OK` for the new image.
The previous image may have an expired signing key. If these checks fail,
or storage protection cannot be turned off, the bootloader wipes storage.
An unsigned development build cannot verify preservation.
