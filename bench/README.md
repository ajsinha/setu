# Benchmarks

`tools/bench.sh` records the milestone 1 numbers (gate finding M5). It runs, in `--release`:

1. the ignored `bytes_per_edge_1m` test in `setu-segment` (1M synthetic rows), parsing its stdout;
2. `setu compile` and `setu inspect` on every pack under `packs/` that has `fixtures/input`.

Output goes to `bench/results/<date>-<commit>.json` with bytes per edge (total and per file), build ms, open+validate ms, toolchain, CPU, memory and the git commit. `tree_dirty` is true if tracked files under `crates/` differed from the commit.

Rerun: `tools/bench.sh` (takes about 10 s). Commit the new JSON; do not overwrite old results.

Notes: the pack open time includes process start (`setu inspect`); the synthetic open time is `Segment::open` alone. The fixture is tiny, so its per-file ratios are dominated by fixed headers; use the 1M run for the bytes-per-edge claim.
