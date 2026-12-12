#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tools/check_core_generic.sh
tools/check_deps.sh
# Pack tests: shipped packs are checked here, never from a core crate's tests (H.1.4).
cargo build -q -p setu-cli
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
target/debug/setu keygen --out "$T/k" >/dev/null
for p in packs/*/; do
  [ -f "$p/pack.toml" ] || continue
  target/debug/setu pack validate "$p" >/dev/null
  if [ -d "$p/fixtures/input" ]; then
    target/debug/setu compile --pack "$p" --input "$p/fixtures/input" --out "$T/$(basename "$p")" --key "$T/k" >/dev/null
  fi
done
