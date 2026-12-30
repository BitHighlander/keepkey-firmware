#!/usr/bin/env python3
"""Run native contact regressions against an owned emulator with a test root.

No hardware autodetection, production issuer keys, or persistent wallet state.
The normal alpha-root suite remains on its own emulator.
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


def check_cases(cases, tests, minimum, allow_skips):
    ids = {(c.get("classname", ""), c.get("name", "")) for c in cases}
    expected = {Path(t.split("::")[0]).stem for t in tests}
    modules = {part for cls, _ in ids for part in cls.split(".")[-2:] if part in expected}
    if (minimum < 1 or len(ids) != len(cases) or len(ids) < minimum or
            any(not cls.strip() or not name.strip() or
                expected.isdisjoint(cls.split(".")[-2:]) for cls, name in ids) or
            modules != expected or
            any(c.find(tag) is not None for c in cases for tag in ("error", "failure")) or
            all(c.find("skipped") is not None for c in cases) or
            (not allow_skips and any(c.find("skipped") is not None for c in cases))):
        raise RuntimeError("Contact evidence is missing, duplicated, failed or skipped")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emulator", required=True, type=Path)
    parser.add_argument("--python-keepkey", required=True, type=Path)
    parser.add_argument("--junit", required=True, type=Path)
    parser.add_argument("--tests", nargs="+", default=[
        "test_msg_native_certified_contacts.py", "test_msg_ethereum_certified_contacts.py"])
    parser.add_argument("--test-root", default="0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147")
    parser.add_argument("--allow-skips", action="store_true",
                        help="Record reviewed product-profile skips in a broader qualification run")
    parser.add_argument("--minimum-cases", type=int, default=27)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--case-timeout", type=int, default=300)
    args = parser.parse_args()
    emulator = args.emulator.resolve()
    pyk = args.python_keepkey.resolve()
    report = prepare_report(args.junit)
    env = dict(os.environ, KK_FORCE_UDP="1", KEEPKEY_UDP_PORT="11984",
               KK_TRANSPORT_MAIN="127.0.0.1:11984",
               KK_TRANSPORT_DEBUG="127.0.0.1:11985",
               KK_CLEARSIGN_TEST_ROOT=args.test_root)
    env.pop("KK_TRANSPORT", None)
    env.pop("PYTEST_ADDOPTS", None)
    env["KEEPKEY_UDP_LOOPBACK"] = "1"
    env.pop("KK_SAFE_CERTIFIED_FIXTURE", None)
    env.pop("KK_SAFE_TEST_CHAIN", None)
    env["PYTHONPATH"] = str(pyk)
    env["KK_EMULATOR_BIN"] = str(emulator)
    with tempfile.TemporaryDirectory(prefix="kk-native-contacts-") as state:
        with open(report.with_suffix(".emulator.log"), "w") as log:
            with owned_emulator(emulator, state, env, log, 11984):
                subprocess.run([
                    sys.executable, "-m", "pytest", "-q", "--tb=short",
                    "--timeout=%d" % args.case_timeout, "--timeout-method=signal",
                    "--junitxml=" + str(report)] + args.tests, cwd=pyk / "tests", env=env,
                    check=True, timeout=args.timeout)
                cases = pytest_cases(report)
                check_cases(cases, args.tests, args.minimum_cases, args.allow_skips)


if __name__ == "__main__":
    main()
