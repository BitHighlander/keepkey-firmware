"""FFI regression checks for libkkemu, with no hardware fallback.

Features use caller-driven polling. Confirmation needs the firmware poll
thread so Python can read the ButtonRequest and send a decision while
confirm_helper is waiting. A separate process bounds native stalls.
"""

import ctypes
import os
from pathlib import Path
import subprocess
import sys
import unittest

@unittest.skipUnless(
    os.environ.get("KK_TRANSPORT") == "dylib",
    "dylib confirm-flow regression — set KK_TRANSPORT=dylib KK_DYLIB=...",
)
class TestDylibConfirmFlow(unittest.TestCase):
    def _open_client(self):
        # Late imports — `config` instantiates a transport on import and
        # would fail under non-dylib runs even though this class is
        # skip-decorated.
        import config  # noqa: WPS433
        from keepkeylib.client import KeepKeyDebuglinkClient  # noqa: WPS433

        transport = config.TRANSPORT(*config.TRANSPORT_ARGS, **config.TRANSPORT_KWARGS)
        debug_transport = config.DEBUG_TRANSPORT(
            *config.DEBUG_TRANSPORT_ARGS, **config.DEBUG_TRANSPORT_KWARGS
        )
        self.client = KeepKeyDebuglinkClient(transport)
        self.client.set_debuglink(debug_transport)

        self.addCleanup(self.client.close)

    def test_features_round_trip(self):
        """The connection itself works; Features should have firmware fields.

        This is the pure no-confirm path: just Initialize → Features.
        Validates that the dylib's main-iface ringbuffer wiring delivers a
        single round-trip end-to-end. Should always pass.
        """
        self._open_client()
        self.client.init_device()
        f = self.client.features
        self.assertGreaterEqual(f.major_version, 7)
        revision = f.revision.decode("ascii")
        self.assertRegex(revision, r"^[0-9a-f]{40}$")
        # GITHUB_SHA is the synthetic pull-request merge commit for PR jobs,
        # even when the workflow deliberately checks out the PR's head commit.
        # The caller must therefore pass the revision of the source tree that
        # actually produced the dylib instead of relying on GitHub's ambient
        # merge-ref value.
        expected_revision = os.environ.get("KK_EXPECTED_FIRMWARE_REVISION")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            self.assertIsNotNone(
                expected_revision,
                "GitHub Actions must bind the dylib test to its checked-out source revision",
            )
        if expected_revision:
            self.assertRegex(expected_revision, r"^[0-9a-f]{40}$")
            self.assertEqual(revision, expected_revision)

    def test_load_device_with_auto_confirm(self):
        """Bound the entire native operation, including initialization and shutdown."""
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "--confirm-worker"],
                       check=True, timeout=30)

    def _confirm_worker(self):
        if os.environ.get("KK_TRANSPORT") != "dylib":
            raise RuntimeError("Confirmation worker requires the dylib transport")
        self._open_client()
        lib = self.client.transport.state.lib
        lib.kkemu_start.argtypes = []
        lib.kkemu_start.restype = ctypes.c_int
        lib.kkemu_stop_timeout.argtypes = [ctypes.c_uint32]
        lib.kkemu_stop_timeout.restype = ctypes.c_int
        self.assertEqual(lib.kkemu_start(), 0, "firmware poll thread did not start")
        try:
            self._load_device()
        finally:
            self.assertEqual(lib.kkemu_stop_timeout(3000), 0, "firmware poll thread did not stop")

    def _load_device(self):
        # Mnemonic taken from common.KeepKeyTest.mnemonic12 to keep
        # eyeball-comparison with that fixture trivial.
        mnemonic = "alcohol woman abuse must during monitor noble actual mixed trade anger aisle"

        self.client.wipe_device()
        self.client.load_device_by_mnemonic(
            mnemonic=mnemonic,
            pin="",
            passphrase_protection=False,
            label="test",
            language="english",
        )
        # Round-trip something that requires the seed — confirms LoadDevice
        # actually committed instead of bouncing off a confirm timeout.
        addr = self.client.get_address("Bitcoin", [])
        # Valid mainnet P2PKH addresses start with '1' and are 26-35 chars.
        self.assertTrue(addr.startswith("1"))
        self.assertGreaterEqual(len(addr), 26)


if __name__ == "__main__":
    if sys.argv[1:] == ["--confirm-worker"]:
        result = unittest.TextTestRunner().run(TestDylibConfirmFlow("_confirm_worker"))
        sys.exit(0 if result.wasSuccessful() and result.testsRun == 1 and not result.skipped else 1)
    else:
        unittest.main()
