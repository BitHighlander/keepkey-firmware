Release Process
===============

1. Run the emulator unittests: `make all test`.
1. Run the integration tests in the `python-keepkey` testsuite against the emulator.
1. Build a debug build of the firmware, and run the `python-keepkey` tests against it.
1. Increment the version in the top-level CMakeLists.txt
1. If `STORAGE_VERSION` increased, set `STORAGE_VERSION_LAST_SHIPPED` to match
   in the release commit. Check the [Storage Version Gate](StorageVersionGate.md)
   for both products.
1. Tag the release on GitHub. Publish the source with every release so users
   can verify the build. Follow the [project license](../COPYING).
1. Build each product on multiple machines and compare
   [payload hashes](ReproducibleBuilds.md).
1. Sign each image on the air-gapped machine with three of the five signers.
1. Before upload, run `scripts/release/verify-signatures.py <image>` on each
   signed image. It checks 3-of-5 ECDSA signatures against the keys in
   `include/keepkey/board/pubkeys.h`.
    * Regenerate the manifests in separate directories for each product with
      `scripts/release/hash-manifest.sh --require-signed <dir> <version> <variant>`.
      Use the version without `v` and the variant `full` or `bitcoin-only`.
      This checks the signature slots but cannot verify the signatures.
1. **A signed upgrade must never wipe the wallet.** Upgrade a production
   device from a signed release and verify the same keys work after reboot.
   The production bootloader wipes storage if either image is unsigned.
1. Upload the signed firmware and updated hash manifests to GitHub.
1. Publish release notes on GitHub.
