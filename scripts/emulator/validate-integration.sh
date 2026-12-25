#!/bin/sh
unset CDPATH
# Validate one product after all workers have finished, in local Compose or CI.
set -eu
: "${FW_VERSION:?missing firmware version}"
: "${KK_FIRMWARE_VARIANT:?missing firmware variant}"
REPORT_ROOT=$(cd "$1" && pwd)
export REPORT_ROOT

# Require the independent contract reports after transfer, even for suites
# that don't have their own entry in the general report catalog.
for suite in screenshots stack06-contracts stack07 stack09-integration stack10 stack12 stack13 safe-incident native-contacts isolated-reviews solana-compact jupiter-rfq cosmos-memos; do
    if [ "$suite" = screenshots ] && [ "${KK_CI_REHEARSAL:-}" = 1 ]; then continue; fi
    case "$KK_FIRMWARE_VARIANT:$suite" in
        bitcoin-only:safe-incident|bitcoin-only:native-contacts|bitcoin-only:isolated-reviews|bitcoin-only:solana-compact|bitcoin-only:jupiter-rfq|bitcoin-only:cosmos-memos) continue ;;
    esac
    if [ ! -s "$REPORT_ROOT/python-keepkey/junit-$suite.xml" ]; then
        echo "Missing integration evidence for $suite" >&2
        exit 1
    fi
done
cd "$(dirname "$0")/../../deps/python-keepkey/tests"

# Stack contract suites have separate gates. Merging them here would duplicate
# broad cases intentionally repeated with different policy settings.
MERGED="$REPORT_ROOT/junit-merged.xml"
python3 - <<'PY'
import os
from pathlib import Path
import runpy
report = runpy.run_path("../../../scripts/generate-test-report.py")
os.chdir(os.environ["REPORT_ROOT"])
variant = os.environ["KK_FIRMWARE_VARIANT"]
directory = Path("python-keepkey")
files = [directory / "junit.xml"]
if variant == "full":
    files.append(report["require_cosmos"](directory / "junit-cosmos-memos.xml"))
native = report["require_native_junit"](".", ".", variant)
cases, _ = report["merge_junit"](files + native, "junit-merged.xml", input_root=Path("."))
report["validate_product_contract_junit"](
    ".", directory, variant, report["release_missing_capabilities"](cases))
print("Merged %d Python + %d native JUnit files" % (len(files), len(native)))
PY

echo "=== Phase 2: Validate report catalog ==="
CATALOG_RC=0
python3 ../scripts/generate-test-report.py \
  --junit="$MERGED" \
  --fw-version="$FW_VERSION" \
  --validate-junit || CATALOG_RC=$?

if [ "${KK_CI_REHEARSAL:-}" = 1 ]; then exit "$CATALOG_RC"; fi
echo "=== Phase 2: Generate test report ==="
REPORT_RC=0
set --
if [ "$KK_FIRMWARE_VARIANT" = full ]; then
  set -- "--isolated-junit=$REPORT_ROOT/python-keepkey/junit-isolated-reviews.xml" \
         "--safe-junit=$REPORT_ROOT/python-keepkey/junit-safe-incident.xml"
fi
python3 ../scripts/generate-test-report.py "$@" \
  --junit="$MERGED" \
  --fw-version="$FW_VERSION" \
  --screenshots="$REPORT_ROOT/screenshots" \
  --output="$REPORT_ROOT/test-report.pdf" || REPORT_RC=$?

[ "$CATALOG_RC" -eq 0 ] && [ "$REPORT_RC" -eq 0 ]
