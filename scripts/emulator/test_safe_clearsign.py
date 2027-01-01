#!/usr/bin/env python3
"""Run Safe incident regressions against an owned emulator with a test root.

No hardware autodetection, production issuer keys, or persistent wallet state.
The normal suite, without the test root, keeps its own emulator.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if __package__:
    from .owned_emulator import owned_emulator, prepare_report, pytest_cases
else:
    from owned_emulator import owned_emulator, prepare_report, pytest_cases


SAFE_MODULE = "test_msg_ethereum_erc7730_safe"
INCIDENT_CLASS = "TestBaseSafeIncident"
INCIDENT_TESTS = frozenset((
    "test_actual_base_8_usdc_intent_and_digest",
    "test_actual_base_missing_token_definition_is_read_natively",
    "test_changed_signed_bytes_during_inner_replay_refuse",
    "test_metadata_cannot_move_to_another_chain_or_safe",
))


def check_cases(cases):
    ids = {(c.get("classname", ""), c.get("name", "")) for c in cases}
    incident = {name for cls, name in ids if cls.split(".")[-2:] == [SAFE_MODULE, INCIDENT_CLASS]}
    if (len(ids) != len(cases) or len(ids) < 15 or
            any(not name.strip() or SAFE_MODULE not in cls.split(".")[-2:] for cls, name in ids) or
            not INCIDENT_TESTS <= incident or
            any(c.find(tag) is not None for c in cases for tag in ("skipped", "failure", "error"))):
        raise RuntimeError("Expected at least 15 distinct passing Safe regression cases, "
                           "including every " + INCIDENT_CLASS + " case")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emulator", required=True, type=Path)
    parser.add_argument("--python-keepkey", required=True, type=Path)
    parser.add_argument("--junit", required=True, type=Path)
    args = parser.parse_args()
    emulator = args.emulator.resolve()
    pyk = args.python_keepkey.resolve()
    report = prepare_report(args.junit)
    env = dict(os.environ, KK_FORCE_UDP="1", KEEPKEY_UDP_PORT="11964",
               KK_TRANSPORT_MAIN="127.0.0.1:11964",
               KK_TRANSPORT_DEBUG="127.0.0.1:11965",
               KK_CLEARSIGN_TEST_ROOT=(
                   "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"))
    env.pop("KK_TRANSPORT", None)
    env.pop("PYTEST_ADDOPTS", None)
    env["KEEPKEY_UDP_LOOPBACK"] = "1"
    env["KK_EMULATOR_BIN"] = str(emulator)
    env.pop("KK_SAFE_CERTIFIED_FIXTURE", None)
    env.pop("KK_SAFE_TEST_CHAIN", None)
    env["PYTHONPATH"] = str(pyk)
    with tempfile.TemporaryDirectory(prefix="kk-safe-incident-") as state:
        with open(report.with_suffix(".emulator.log"), "w") as log:
            with owned_emulator(emulator, state, env, log, 11964):
                subprocess.run([
                    sys.executable, "-m", "pytest", "-q", "--tb=short",
                    SAFE_MODULE + ".py",
                    "--junitxml=" + str(report)], cwd=pyk / "tests", env=env,
                    check=True, timeout=300)
                check_cases(pytest_cases(report))


if __name__ == "__main__":
    main()
