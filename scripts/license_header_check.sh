#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# license_header_check.sh — every source file (Go, Python, shell) carries,
# within its first ten lines, the copyright statement of NOTICE and the
# SPDX license identifier. Policy: docs/doctrine/ci-security-policy.md §7.
set -euo pipefail

REQUIRED_LICENSE="SPDX-License-Identifier: AGPL-3.0-or-later"
# The published conformance corpus, its harness and the public conformance
# package are Apache-2.0 (ADR 0003): those three directories carry that
# identifier and no other.
APACHE_LICENSE="SPDX-License-Identifier: Apache-2.0"
APACHE_DIRS='^\./(pkg/teeconformance|tools/corpus-harness|test/corpus/sev-snp)/'
REQUIRED_COPYRIGHT="Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin"
FAILED=0
CHECKED=0
# A list that could not be made, or that names no file, fails the check:
# nothing was checked.
LIST="$(mktemp)"
trap 'rm -f "$LIST"' EXIT
if ! find . -type f \( -name '*.go' -o -name '*.py' -o -name '*.sh' \) \
       -not -path './vendor/*' \
       -not -path './bin/*' \
       -not -path './dist/*' \
       -not -path '*/node_modules/*' \
       -not -path '*/.venv/*' \
       -not -path '*/.terraform/*' \
       -print0 > "$LIST"
then
  echo "license_header_check: FAIL — the files to check could not be listed"
  exit 1
fi
if [ ! -s "$LIST" ]; then
  echo "license_header_check: FAIL — there is no file here to check"
  exit 1
fi
while IFS= read -r -d '' f; do
  CHECKED=$((CHECKED + 1))
  if ! HEAD=$(head -n 10 "$f"); then
    echo "license_header_check: FAIL — not readable: $f"
    exit 1
  fi
  WANT="$REQUIRED_LICENSE"
  if [[ "$f" =~ $APACHE_DIRS ]]; then
    WANT="$APACHE_LICENSE"
  fi
  if [[ "$HEAD" != *"$WANT"* ]]; then
    echo "license_header_check: missing or wrong SPDX header (want $WANT): $f"
    FAILED=1
  fi
  if [[ "$HEAD" != *"$REQUIRED_COPYRIGHT"* ]]; then
    echo "license_header_check: missing copyright statement: $f"
    FAILED=1
  fi
done < "$LIST"
if [ "$FAILED" -ne 0 ]; then
  echo "license_header_check: FAIL"
  echo "Every Go, Python and shell file MUST start (after a shebang, if any) with:"
  echo "  // Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin      (# in Python and shell)"
  echo "  // SPDX-License-Identifier: AGPL-3.0-or-later"
  echo "  (SPDX-License-Identifier: Apache-2.0 under pkg/teeconformance, tools/corpus-harness and test/corpus/sev-snp)"
  exit 1
fi
echo "license_header_check: PASS ($CHECKED files)"
