#!/usr/bin/env bash
# Regenerate the seed corpus in fuzz/corpus/ from a small valid segment
# (the first pack's fixtures, compiled with a throwaway key).
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p setu-cli
SETU=target/release/setu
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
pack=$(ls -d packs/*/fixtures | head -1); pack=$(dirname "$pack")
$SETU keygen --out "$T/dev.key" >/dev/null
$SETU compile --pack "$pack" --input "$pack/fixtures/input" --out "$T/out" --key "$T/dev.key" >/dev/null
mkdir -p fuzz/corpus/segment_open fuzz/corpus/unsigned_parsers
seg=$(find "$T/out" -mindepth 1 -maxdepth 1 -type d -name '????????????????????????????????????????????????????????????????' | head -1)
python3 -I - "$seg" "$T/out" fuzz/corpus "$T/dev.key.pub" <<'PY'
import os, struct, sys
seg, out, corpus, pub = sys.argv[1:5]
b = b""
def add(name, data):
    global b
    n = name.encode()
    b += bytes([len(n)]) + n + struct.pack("<I", len(data)) + data
for f in sorted(os.listdir(seg)):
    add(f, open(os.path.join(seg, f), "rb").read())
add("dict.bin", open(os.path.join(out, "dict.bin"), "rb").read())
add("trusted.pub", open(pub, "rb").read().strip())
open(os.path.join(corpus, "segment_open", "seed_valid"), "wb").write(b)
for f, t in (("manifest.core.cbor", "seed_manifest"), ("manifest.sig", "seed_sig")):
    open(os.path.join(corpus, "unsigned_parsers", t), "wb").write(open(os.path.join(seg, f), "rb").read())
PY
echo "fuzz_seed: wrote fuzz/corpus/"
