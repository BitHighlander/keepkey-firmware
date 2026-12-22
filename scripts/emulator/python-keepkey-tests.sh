#!/bin/sh
unset CDPATH
set -eo pipefail

# Bound every screenshot and broad-suite test individually.
#
# A protocol/UI mismatch deadlocks: the firmware blocks waiting for a ButtonAck
# the test never sends (this release added confirmation screens the pinned suite
# does not acknowledge), and the test blocks reading a response that never comes.
# Without a per-test bound that is a 35-minute worker timeout with no JUnit XML, so
# Phase 2 never completes and every file after the stall is unmeasured -- the
# absence of a result is indistinguishable from a pass.
#
# method=signal rather than thread: thread kills the process, so one deadlock
# still costs the rest of the run. signal raises inside the blocked test, which
# then FAILS BY NAME and the suite continues. Measured on the known-deadlocking
# THORChain file: "1 failed, 5 passed in 20.29s" instead of hanging forever.
#
# 300s: the slowest healthy test (the 32-order Seaport bundle in the EIP-712
# corpus) takes about 75s locally and longer on a hosted runner.
# See #466. Applied to the broad suites; the dedicated contract suites below
# keep the invocation the audit proved.
# Export the UDP endpoints explicitly. The pinned Alpine shell can lose
# temporary assignments when forwarding them through a shell function.
export KK_TRANSPORT_MAIN=kkemu:11044
export KK_TRANSPORT_DEBUG=kkemu:11045

# The product under test is declared by the workflow matrix, never inferred
# from the device, so a regressed full build cannot select the smaller
# bitcoin-only contract. This one variable feeds the contract suites, the
# report catalog (python-keepkey's generate-test-report.py reads it) and the
# ERC-7730 evidence policy below.
case "$KK_FIRMWARE_VARIANT" in
  full|bitcoin-only) ;;
  *) echo "FATAL: KK_FIRMWARE_VARIANT must be full or bitcoin-only (got '$KK_FIRMWARE_VARIANT')"
     exit 1 ;;
esac
export KK_FIRMWARE_VARIANT
echo "Expected CI build variant: $KK_FIRMWARE_VARIANT"

# ERC-7730 conformance evidence: the official registry is fetched by CI at a
# pinned commit into the build context. CI extracts the program validator
# and kkemu from the emulator image for the workers. Local Compose uses
# firmware-unit to populate the shared tools volume. On the full product
# KK_REQUIRE_ERC7730_EVIDENCE=1 makes a missing registry or validator a test
# FAILURE instead of a skip. Bitcoin-only firmware has no ERC-7730 engine.
if [ "$KK_FIRMWARE_VARIANT" = full ]; then
  export KK_REQUIRE_ERC7730_EVIDENCE=1
  export ERC7730_FIRMWARE_VALIDATOR=/kkemu-emulator-bin/erc7730-validate
  export ERC7730_REGISTRY=/kkemu/build-inputs/erc7730-registry
  if [ ! -d "$ERC7730_REGISTRY/registry" ]; then
    echo "FATAL: pinned ERC-7730 registry missing at $ERC7730_REGISTRY"
    exit 1
  fi
else
  export KK_REQUIRE_ERC7730_EVIDENCE=0
fi

# Local Compose runs all stages. Each CI worker has a private emulator.
part=${KK_TEST_PART:-all}
case "$part" in
  all|screenshots|broad|contracts) ;;
  *) echo "Invalid KK_TEST_PART: $part" >&2; exit 1 ;;
esac
mkdir -p /kkemu/test-reports/python-keepkey
# This volume can survive retries. Stale frames would make the new report look
# more complete than the exact run really was, so every capture starts empty.
rm -rf /kkemu/test-reports/screenshots
mkdir -p /kkemu/test-reports/screenshots

# Wait for emulator
echo "=== Waiting for emulator ==="
python3 - <<'PY'
import socket
import time

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(1)
    for attempt in range(1, 21):
        try:
            sock.sendto(b"PINGPING", ("kkemu", 11044))
            if sock.recv(64) == b"PONGPONG":
                print("Emulator ready (attempt %d)" % attempt)
                break
        except OSError:
            pass
        time.sleep(2)
    else:
        raise SystemExit("Emulator readiness failed")
PY

cd deps/python-keepkey/tests
# An empty screenshot selection, a capture with no PNGs and a failed audit
# stop at once. Failing tests, the screenshot capture's included, are
# recorded in RC so the evidence and later suites in the worker still run.
RC=0

# The tests run from this directory, while keepkeylib lives one level up.
# Make that package root explicit so direct imports work consistently in the
# standalone container (including tests collected before common.py is loaded).
export PYTHONPATH="..${PYTHONPATH:+:$PYTHONPATH}"

if [ "$part" = all ] || [ "$part" = screenshots ]; then
  # Detect firmware version from CMakeLists if not set in env.
  # The Alpine/BusyBox container needs a portable sed expression here.
  if [ -z "$FW_VERSION" ]; then
      # Fail rather than defaulting: a wrong version silently narrows the
      # screenshot catalog and report validation.
      FW_VERSION=$(sed -n 's/^[[:space:]]*VERSION[[:space:]]\{1,\}\([0-9]\{1,\}\.[0-9]\{1,\}\.[0-9]\{1,\}\).*/\1/p' /kkemu/CMakeLists.txt) || exit 1
      if [ -z "$FW_VERSION" ]; then
          echo "FATAL: could not read VERSION from /kkemu/CMakeLists.txt."
          echo "Refusing to guess -- a wrong FW_VERSION silently narrows the"
          echo "screenshot filter and the SECTIONS validation."
          echo "1" > /kkemu/test-reports/python-keepkey/status
          exit 1
      fi
      echo "Detected FW_VERSION=$FW_VERSION from CMakeLists.txt"
  fi
  export FW_VERSION
fi

if [ "${KK_CI_REHEARSAL:-}" != 1 ] && { [ "$part" = all ] || [ "$part" = screenshots ]; }; then
  # Phase 1: Screenshot captures driven by report SECTIONS (single source of truth)
  #
  # Use exact module::method selectors from the report catalog, so unrelated tests
  # with similar names cannot satisfy a screenshot expectation.
  echo "=== Phase 1: Report-driven screenshot capture ==="
  SCREENSHOT_TESTS=$(python3 ../scripts/generate-test-report.py \
      --screenshot-test-list --fw-version="$FW_VERSION")
  if [ -z "$SCREENSHOT_TESTS" ]; then
      echo "FATAL: screenshot test list is empty"
      echo "1" > /kkemu/test-reports/python-keepkey/status
      exit 1
  fi
  KEEPKEY_SCREENSHOT=1 \
  SCREENSHOT_DIR=/kkemu/test-reports/screenshots \
  KEEPKEY_SCREENSHOT_TESTS="$SCREENSHOT_TESTS" \
  KK_EXPECT_PERSIST_REJECTED=1 \
  pytest --timeout=300 --timeout-method=signal -v --tb=short \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-screenshots.xml \
    -s 2>&1 || RC=1
  # A failing selected test is a FAILURE (RC=1), not a shrug: the audit relies on
  # this JUnit and the screenshot count below is the gate for the PNG pipeline
  # itself. The frames are still inspected below so the evidence is complete.

  # Gate: fail fast if screenshots broken
  echo "=== Screenshot results ==="
  find /kkemu/test-reports/screenshots -name '*.png' -ls 2>/dev/null || echo "NO SCREENSHOTS"
  SCREENSHOT_COUNT=$(find /kkemu/test-reports/screenshots -name '*.png' 2>/dev/null | wc -l)
  echo "Total PNGs: $SCREENSHOT_COUNT"
  if [ "$SCREENSHOT_COUNT" -eq 0 ]; then
      echo "FATAL: KEEPKEY_SCREENSHOT=1 but 0 PNGs captured. Screenshot pipeline is broken."
      echo "1" > /kkemu/test-reports/python-keepkey/status
      exit 1
  fi

  # A total count > 0 cannot distinguish "captured everything" from "captured
  # something". On the 7.14.2 rc30 artifact this gate passed with 345 PNGs while
  # EVERY suite the release changed captured zero -- the rendering evidence for a
  # release about what reaches the screen did not exist, and nothing said so.
  # Audit per test: any SECTIONS entry that DECLARED screens must have captured
  # some. Skipped tests are excluded; a version-gated test cannot draw.
  echo "=== Screenshot audit (per-test) ==="
  python3 ../scripts/generate-test-report.py \
      --screenshot-audit /kkemu/test-reports/screenshots \
      --audit-junit /kkemu/test-reports/python-keepkey/junit-screenshots.xml \
      --fw-version="$FW_VERSION" || {
      echo "FATAL: tests declared screens they did not capture (see list above)."
      echo "1" > /kkemu/test-reports/python-keepkey/status
      exit 1
  }
fi

if [ "$part" = all ] || [ "$part" = broad ]; then
  # Phase 2: Full test suite — SECTIONS is the source of truth.
  # pytest may exit non-zero (some tests fail before gating kicks in),
  # so we capture the JUnit XML regardless, then validate against SECTIONS.
  # Tests that skip via requires_message/requires_firmware are OK.
  # Tests that fail or are missing from JUnit = CI failure.
  echo "=== Phase 2: Full test suite ==="
  set --
  if [ "$part" = broad ]; then
    export KK_SHARD_MANIFEST=/kkemu/test-reports/manifest.json
    export PYTHONPATH="$PYTHONPATH:/kkemu/scripts/emulator"
    set -- -p ci_shard
  fi
  KK_EXPECT_PERSIST_REJECTED=1 \
  KK_EXPECT_ENTROPY_BUDGET=1 \
  pytest --timeout=300 --timeout-method=signal -v "$@" . /kkemu/unittests/host/test_p02_transport.py \
    /kkemu/unittests/host/test_p03_recovery.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit.xml || RC=1
fi

if [ "$part" = all ] || [ "$part" = contracts ]; then
  if [ "$KK_FIRMWARE_VARIANT" = "full" ]; then
    PYTHONPATH=/kkemu/deps/python-keepkey:/kkemu/deps/python-keepkey/tests \
    pytest -v /kkemu/scripts/emulator/test_cosmos_memos.py \
      --junitxml=/kkemu/test-reports/python-keepkey/junit-cosmos-memos.xml || RC=1
    echo "=== Safe ClearSign incident regressions (isolated test root) ==="
    python3 /kkemu/scripts/emulator/test_safe_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-safe-incident.xml || RC=1
    python3 /kkemu/scripts/emulator/test_contacts_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-native-contacts.xml \
      --minimum-cases 28 || RC=1
    # These modules require a test root. Keep their results separate from
    # the broad run so missing or skipped cases cannot count as coverage.
    KK_BRIDGE_SWEEP=1 python3 /kkemu/scripts/emulator/test_contacts_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-isolated-reviews.xml \
      --minimum-cases 56 --case-timeout 900 --tests test_msg_solana_schema_v4.py \
      test_msg_ethereum_erc7730_safe_nested.py test_msg_ethereum_erc7730_bridges.py || RC=1
    echo "=== Solana compact swap regressions (isolated test root) ==="
    python3 /kkemu/scripts/emulator/test_contacts_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-solana-compact.xml \
      --minimum-cases 40 --tests /kkemu/scripts/emulator/solana/test_compact.py || RC=1
    echo "=== Jupiter RFQ regressions (isolated test root) ==="
    python3 /kkemu/scripts/emulator/test_contacts_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-jupiter-rfq.xml \
      --minimum-cases 116 --tests /kkemu/scripts/emulator/solana/test_jupiter_rfq.py || RC=1
    echo "=== Block 06 settlement regressions (isolated test root) ==="
    python3 /kkemu/scripts/emulator/test_contacts_clearsign.py \
      --emulator "$KK_EMULATOR_BIN" \
      --python-keepkey /kkemu/deps/python-keepkey \
      --junit /kkemu/test-reports/python-keepkey/junit-block06-settlement.xml \
      --minimum-cases 8 --case-timeout 900 \
      --tests /kkemu/scripts/emulator/test_block06_settlement.py || RC=1
  fi

  pytest -v --tb=short \
    test_msg_ethereum_clearsign_additive.py \
    test_msg_session_trust_lifetime.py \
    test_msg_ripple_sign_tx.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack06-contracts.xml || RC=1

  echo "=== Stack 07 signing contract regressions ==="
  PYTHONPATH=/kkemu/deps/python-keepkey:/kkemu/deps/python-keepkey/tests \
  KK_STACK07_FIRMWARE_VARIANT="$KK_FIRMWARE_VARIANT" \
  pytest -v /kkemu/scripts/emulator/test_stack07_regressions.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack07.xml || RC=1

  echo "=== Combined authenticator slot boundary ==="
  PYTHONPATH=/kkemu/deps/python-keepkey:/kkemu/deps/python-keepkey/tests \
  pytest -v /kkemu/scripts/emulator/test_stack09_integration.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack09-integration.xml || RC=1

  echo "=== Stack 10 EVM disclosure regressions ==="
  PYTHONPATH=/kkemu/deps/python-keepkey:/kkemu/deps/python-keepkey/tests \
  pytest -v /kkemu/scripts/emulator/test_stack10_regressions.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack10.xml || RC=1

  echo "=== Stack 12 Hive validation and consent regressions ==="
  PYTHONPATH=/kkemu/deps/python-keepkey:/kkemu/deps/python-keepkey/tests \
  pytest -v /kkemu/scripts/emulator/test_stack12_regressions.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack12.xml || RC=1

  echo "=== Stack 13 entropy contract regressions ==="
  KK_FORCE_UDP=1 \
  pytest -v /kkemu/scripts/tests/test_block13_entropy.py \
    --junitxml=/kkemu/test-reports/python-keepkey/junit-stack13.xml || RC=1
fi

if [ "$part" = all ]; then
  sh /kkemu/scripts/emulator/validate-integration.sh /kkemu/test-reports || RC=1
fi
echo "$RC" > /kkemu/test-reports/python-keepkey/status
exit "$RC"
