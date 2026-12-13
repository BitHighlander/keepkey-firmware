#!/bin/sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/bin" "$d/tests" "$d/tmp"
printf '#!/bin/sh\nexit 1\n' > "$d/bin/kkemu"
cp "$d/bin/kkemu" "$d/bin/nc"
printf '#!/bin/sh\ntouch ../ran\n' > "$d/bin/python"
chmod +x "$d/bin/"*
here=$(dirname "$0")
for port in 11044 12000; do
  TMPDIR="$d/tmp" PATH="$d/bin:$PATH" sh "$here/run_typed_data_coverage.sh" "$d" "$d" "$port" "$d/log" && exit 1
  test ! -e "$d/ran"
  test ! -L "$d/tests/test_typed_data_coverage.py"
  files=$(ls -A "$d/tmp") && test -z "$files" || exit 1
done
