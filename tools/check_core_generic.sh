#!/usr/bin/env bash
# Fail if any file under crates/ contains a forbidden domain word (whole-word, case-insensitive).
set -euo pipefail
cd "$(dirname "$0")/.."
if grep -rniwF -f tools/core_forbidden_words.txt crates/ --exclude-dir=target; then
  echo "check_core_generic: forbidden domain words found in crates/" >&2
  exit 1
fi
echo "check_core_generic: ok"
