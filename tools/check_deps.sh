#!/usr/bin/env bash
# Enforce Gap 20 dependency rules using cargo metadata.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo metadata --format-version 1 --no-deps | python3 -I -c '
import json, sys
m = json.load(sys.stdin)
deps = {p["name"]: {d["name"] for d in p["dependencies"] if d["name"].startswith("setu-")} for p in m["packages"]}
errs = []
for c in ("setu-cert", "setu-norm"):
    if deps.get(c): errs.append(f"{c} must depend on no Setu crate, has {sorted(deps[c])}")
if "setu-cert" not in deps.get("setu-segment", set()):
    errs.append("setu-segment must depend on setu-cert")
for c, ds in deps.items():
    for t in ("setu-mcp", "setu-flight"):
        if t in ds and c not in ("setu-server", "setu-cli"):
            errs.append(f"{c} must not depend on {t}")
if errs:
    print("\n".join("check_deps: " + e for e in errs), file=sys.stderr); sys.exit(1)
print("check_deps: ok")
'
