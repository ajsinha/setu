#!/usr/bin/env bash
# Record the milestone-1 benchmark: 1M-row synthetic segment (ignored test in
# setu-segment, --release) and the compile of every pack fixture. Writes
# bench/results/<date>-<commit>.json. Parses stdout; no crate edits needed.
set -euo pipefail
cd "$(dirname "$0")/.."
commit=$(git rev-parse --short=10 HEAD)
dirty=$(git status --porcelain --untracked-files=no -- crates Cargo.toml Cargo.lock | grep -q . && echo true || echo false)
date=$(date -u +%Y-%m-%d)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cargo test -q -p setu-segment --release --test segment bytes_per_edge_1m -- --ignored --nocapture >"$T/1m.txt" 2>"$T/1m.err" || { cat "$T/1m.err" "$T/1m.txt" >&2; exit 1; }
cargo build -q --release -p setu-cli
SETU=target/release/setu
$SETU keygen --out "$T/dev.key" >/dev/null
for pack in packs/*/; do
  name=$(basename "$pack")
  [ -d "$pack/fixtures/input" ] || continue
  $SETU compile --pack "$pack" --input "$pack/fixtures/input" --out "$T/out_$name" --key "$T/dev.key" >"$T/c_$name.txt" 2>"$T/c_$name.err"
  seg=$(find "$T/out_$name" -mindepth 1 -maxdepth 1 -type d -name '????????????????????????????????????????????????????????????????' | head -1)
  s=$(date +%s%N); $SETU inspect "$seg" --trusted "$T/dev.key.pub" >/dev/null; e=$(date +%s%N)
  echo "$(( (e - s) / 1000 ))" >"$T/o_$name.txt"
  (cd "$seg" && stat -c '%n %s' *) >"$T/f_$name.txt"
done
mkdir -p bench/results
out="bench/results/$date-$commit.json"
python3 -I - "$T" "$commit" "$dirty" "$date" "$out" <<'PY'
import glob, json, os, platform, re, subprocess, sys
T, commit, dirty, date, out = sys.argv[1:6]
def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()
def dur_ms(s):
    m = re.match(r"([\d.]+)(ns|µs|us|ms|s)$", s)
    v, u = float(m.group(1)), m.group(2)
    return v * {"ns": 1e-6, "µs": 1e-3, "us": 1e-3, "ms": 1, "s": 1000}[u]
txt = open(f"{T}/1m.txt").read()
m = re.search(r"rows=(\d+) total_bytes=(\d+) bytes_per_edge=([\d.]+) build=(\S+) open\+validate=(\S+)", txt)
rows = int(m.group(1))
files = {}
for n, b, bpr in re.findall(r"^\s+(\S+)\s+(\d+) B\s+([\d.]+) B/row", txt, re.M):
    files[n] = {"bytes": int(b), "bytes_per_edge": float(bpr)}
synth = {"rows": rows, "total_bytes": int(m.group(2)), "bytes_per_edge": float(m.group(3)),
         "build_ms": round(dur_ms(m.group(4)), 1), "open_validate_ms": round(dur_ms(m.group(5)), 1),
         "files": files, "note": "synthetic: 100k entities, 40 predicates, 10k docs, seed 42"}
packs = {}
for c in glob.glob(f"{T}/c_*.txt"):
    name = os.path.basename(c)[2:-4]
    o = open(c).read(); e = open(f"{T}/c_{name}.err").read()
    r = re.search(r"rows (\d+) entities (\d+) bytes (\d+) bytes_per_row ([\d.]+)", o)
    bm = re.search(r"build_ms (\d+)", e)
    fl = {}
    for line in open(f"{T}/f_{name}.txt"):
        n, b = line.split(); fl[n] = {"bytes": int(b), "bytes_per_edge": round(int(b) / int(r.group(1)), 2)}
    packs[name] = {"rows": int(r.group(1)), "entities": int(r.group(2)), "total_bytes": int(r.group(3)),
                   "bytes_per_edge": float(r.group(4)), "build_ms": int(bm.group(1)),
                   "open_validate_ms_incl_process_start": round(int(open(f"{T}/o_{name}.txt").read()) / 1000, 2),
                   "files": fl}
cpu = re.search(r"model name\s*:\s*(.*)", open("/proc/cpuinfo").read())
res = {"date": date, "commit": commit, "tree_dirty": dirty == "true", "profile": "release",
       "toolchain": sh("rustc -V"),
       "machine": {"cpu": cpu.group(1) if cpu else platform.processor(), "cores": os.cpu_count(),
                   "mem_kib": int(re.search(r"MemTotal:\s*(\d+)", open("/proc/meminfo").read()).group(1)),
                   "os": platform.platform()},
       "synthetic_1m": synth, "pack_fixtures": packs}
json.dump(res, open(out, "w"), indent=2); open(out, "a").write("\n")
print("bench: wrote", out)
PY
