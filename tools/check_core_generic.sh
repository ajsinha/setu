#!/usr/bin/env bash
# Core genericity guard (H.1.4). The forbidden vocabulary is DERIVED from every
# pack under packs/ (ids.lock, ontology, sources/*.toml, pack.toml) plus
# tools/core_forbidden_words.txt, minus tools/core_allowed_words.txt.
# Matching is case-insensitive substring matching with `_`/`-`/`.` ignored, so
# `BankHoldingCompany`, `bank_holding_company` and `nic_attributes` all hit.
# Usage: check_core_generic.sh [DIR...]   (default: crates/)
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -I tools/check_core_generic.py "$@"
