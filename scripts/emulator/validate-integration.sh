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
for suite in screenshots stack06-contracts stack07 stack09-integration stack10 stack12 stack13 safe-incident native-contacts cosmos-memos; do
    if [ "$suite" = screenshots ] && [ "${KK_CI_REHEARSAL:-}" = 1 ]; then continue; fi
    case "$KK_FIRMWARE_VARIANT:$suite" in
        bitcoin-only:safe-incident|bitcoin-only:native-contacts|bitcoin-only:cosmos-memos) continue ;;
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
import os, xml.etree.ElementTree as ET
import runpy
report = runpy.run_path("../../../scripts/generate-test-report.py")
os.chdir(os.environ["REPORT_ROOT"])
files = ["python-keepkey/junit.xml"]
if os.environ["KK_FIRMWARE_VARIANT"] == "full":
    report["require_cosmos"]("python-keepkey/junit-cosmos-memos.xml")
    files.extend("python-keepkey/junit-" + name + ".xml"
                 for name in ("cosmos-memos", "native-contacts", "safe-incident"))
native = report["require_native_junit"](".", ".", os.environ["KK_FIRMWARE_VARIANT"])
if not native or not files:
    raise SystemExit("Missing native or Python XML")
root = ET.Element("testsuites")
for f in files + native:
    suites = list(ET.parse(f).iter("testsuite"))
    if not suites:
        raise SystemExit("No testsuite in " + str(f))
    root.extend(suites)
for case in root.iter("testcase"):
    report["case_status"](case)
ET.ElementTree(root).write("junit-merged.xml", xml_declaration=True, encoding="unicode")
report["read_junit_cases"]("junit-merged.xml", merged=True)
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
python3 ../scripts/generate-test-report.py \
  --junit="$MERGED" \
  --fw-version="$FW_VERSION" \
  --screenshots="$REPORT_ROOT/screenshots" \
  --output="$REPORT_ROOT/test-report.pdf" || REPORT_RC=$?

[ "$CATALOG_RC" -eq 0 ] && [ "$REPORT_RC" -eq 0 ]
