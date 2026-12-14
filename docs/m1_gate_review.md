# Milestone 1 gate review: "Q1 from a signed segment"

Scope reviewed: commits `7e777b5..a97b012` on `phase0`, against `docs/setu_design_resolutions.md` Parts B, C, H and `docs/fable_study_notes.md` lines 488–514.

Method: code reading. The full test suite was not run. Three narrow experiments were run with the existing `target/debug/setu` binary on a scratch build of the fixture (findings B1, B2, M1), plus one `grep` probe of the guard word list (M2). No code was changed.

## Verdict: FAIL

The segment writer and reader are in good shape: byte layout, row core, leaf and tree hashing, signing and fail-closed open match Part C closely, and I found no way to alter a segment file without failing `Segment::open`.

The gate fails on what sits around the segment:

- Two confirmed ways to change a query answer with exit status 0 and no verification error (B1, B2).
- Two of the four acceptance criteria are not met: the NIC criterion is met on synthetic data only (B3) and no bench run is recorded (M5).
- The in-scope fuzz target is absent (M4).

B1, B2, M1, M2, M5 are small fixes. B3 needs real NIC files.

---

## Blockers

### B1. `names.tsv` is unauthenticated and decides which entity a query starts from and every label printed

- Where: `crates/setu-build/src/compile.rs:214-224` (sidecars written beside the segment), `crates/setu-build/src/nodes.rs:95-152` (`NodeStore::read`), `nodes.rs:175-201` (`resolve`), `crates/setu-cli/src/cmd.rs:120-126` (`label`).
- Evidence: `NodeStore::read` checks only that the key column of `names.tsv` equals `dict.bin` (`nodes.rs:140`). Nothing ties the IRI, name or classes on a line to its key, and no hash of the file is in the manifest. `resolve` matches `--from` text against the name column (`nodes.rs:182`).
- Confirmed: on a fixture build I swapped two names in `names.tsv`. `query --from "Alder Ridge Capital Corp" --pred controls --at 2024-06-30` then returned the chains of entity 9000002 (2 chains) in place of 9000001 (3 chains), labelled with the wrong name, exit 0.
- Why it matters: the milestone goal is an answer "out of a deterministic, signed" segment. The answer is steered by an unsigned file. The M1 scope also lists the node name table as part of the segment writer's lean layout; it was moved outside the segment.
- Related: the Attributes file supplies names and classes but produces no rows, so its `doc_hash` appears in neither `docs.tab` nor `build_id` (`crates/setu-segment/src/writer.rs:221-230`). Names and classes have no provenance at all.
- Fix:
  1. In `NodeStore::read`, reject any line where `entity_key(iri) != key`. This closes IRI swaps at no format cost.
  2. Authenticate names and classes: either write the name table as a segment file listed in the manifest (as the scope says), or record `BLAKE3(names.tsv)` in a signed place and check it on open.
  3. Record the Attributes document hash in the build inputs.
  4. Add a CLI test that edits `names.tsv` and expects exit 1.

### B2. A query does not check that the pack it is given is the pack the segment was built from

- Where: `crates/setu-cli/src/cmd.rs:137-144` (predicate id taken from `--pack`), `cmd.rs:147-149`; `compile.rs:186-195` (pack hash stored as `ontology_ir_hash`).
- Evidence: `query` maps the predicate name to an id through whatever pack directory is passed, then traverses. It never compares `pack.pack_hash` with the manifest.
- Confirmed: I copied the pack, swapped the two predicate ids in `ids.lock`, ran `setu pack lock` on the copy, and queried the original segment with it. `--pred controls` from 9000015 returned the three `subsidiary_of` chains, exit 0. The self-consistent `pack.lock` gives no protection because the attacker regenerates it.
- Why it matters: H.3 puts pack identity into segment provenance so that an auditor can name the exact ontology behind an answer. Here the meaning of every predicate id at query time is unbound.
- Also: H.3 requires `manifest.core.cbor` to carry `packs` (sorted `(name, version, pack_hash)`) and `build_id` to include it. The manifest has no such field (`crates/setu-segment/src/manifest.rs:42-73`); the pack hash is placed in `ontology_ir_hash` instead.
- Fix: add `packs` to the manifest and to `build_id`; in `query` (and `inspect` when a pack is given) fail unless the loaded pack's hash is in that list. Add a test with a re-locked, id-swapped pack.

### B3. The NIC acceptance criterion is met only on invented data

- Where: `packs/nic/fixtures/README.md` ("Everything in this directory is invented"), `packs/nic/sources/nic_relationships.toml`, `packs/nic/sources/nic_attributes.toml` (every column name, date format, sentinel and indicator value marked `VERIFY`, "from memory ... could NOT be confirmed offline"), `packs/nic/fixtures/expected_queries.tsv`.
- Evidence: the criterion reads "for a hand-checked set of holding companies and dates, the CLI's control chains match the NIC source data exactly". No real NIC file has been ingested. The expected table was written from a nine-entity synthetic CSV whose layout mirrors the pack's own unverified guesses, so the test proves the pack agrees with itself.
- Specific risks that only real data will settle:
  - Column names and the date format (`MM/DD/YYYY` with a `12/31/9999` sentinel) are unconfirmed. A mismatch is a hard compile error, not a wrong answer.
  - End-date meaning. The pack treats `DT_END` as exclusive; the README flags inclusive as an open question. If it is inclusive every closed relationship is one day short. No fixture query sits on an end date, so the tests cannot tell.
  - The resource is declared as a ZIP; the local front-end accepts CSV only (`crates/setu-ingest/src/store.rs:117-166`), so the archived raw file is not the published artifact.
  - Text encoding: fields go through `String::from_utf8_lossy` (`crates/setu-ingest/src/exec.rs:165`); a non-UTF-8 file silently gets U+FFFD in names.
  - Scale: `closure` returns every simple chain (`crates/setu-traverse/src/lib.rs:53-92`). That is exponential on ownership diamonds and has only been run on 14 rows.
- Fix: obtain the real Attributes and Relationships files, resolve every `VERIFY`, archive them in the raw store, hand-check a set of holding companies including one ended relationship and one query on an end date, and commit that expected table. Until then report this criterion as "synthetic only".

---

## Major

### M1. The default trust anchor is written by `compile` next to the data it vouches for

- Where: `compile.rs:217-220` (writes `trusted.pub`), `cmd.rs:76-89` (default trusted key = `trusted.pub` beside the segment).
- Evidence: with no `--trusted`, `inspect` and `query` trust whichever key is in the output directory. Anyone who can write that directory can build a different segment with their own key and replace `trusted.pub`; `inspect` then prints "verified signature". Confirmed in part: a second `compile` into the same directory with a new key overwrote `trusted.pub`, `dict.bin` and `names.tsv`, after which the first segment no longer opened by default and the second did.
- Why it matters: C.8 requires a signature that verifies "against a trusted key". A key shipped with the data is not a trust decision. The content-addressed directory name still pins the bytes for a caller who already knows the `segment_id`; the signature adds nothing in the default flow.
- Fix: make `--trusted` mandatory (or read it from a user config path outside the output tree) and stop writing `trusted.pub`. Store sidecars per segment, not per output directory, so that a second compile cannot break the first.

### M2. Core genericity guard is hand-written, whole-word only, and core tests run on the shipped pack

- Where: `tools/check_core_generic.sh:5`, `tools/core_forbidden_words.txt`; `crates/setu-cli/tests/cli.rs:15-24,118,153`; `crates/setu-build/tests/compile.rs:8-17`; `crates/setu-ingest/tests/ingest.rs:7`.
- Evidence:
  - H.1.4 asks for a deny-list **generated** from the shipped pack's vocabulary. The list is ten hand-picked words. It omits `subsidiary_of`, `LegalEntity`, `BankHoldingCompany`, `InsuredDepositoryInst`, `rssd`, every column name and every rule and source id.
  - `grep -w` treats `_` and letters as word characters. Probe: a file containing `BankHoldingCompany`, `nic_attributes`, `subsidiary_of` and `rssd` passes the check.
  - `--exclude-dir=target` skips any directory named `target` anywhere under `crates/`, including a source module of that name.
  - H.1.4 also says core tests run only against a toy pack in the test tree. The build, CLI and ingest tests instead find the shipped pack by scanning `../../packs` for a directory that has `fixtures/`, and take the first. The pack is never named, so the guard cannot see the dependency. The CLI test hard-codes fixture content ("Alder Ridge Capital Corp", "rows 14"). Adding a second pack with fixtures that sorts earlier silently changes what the core tests run on.
- Core source itself is clean: I found no pack vocabulary under `crates/*/src`.
- Fix: generate the list from `ids.lock`, ontology names, source column names and IRI namespace of every pack under `packs/`; match case-insensitively as substrings on identifier boundaries that split `_` and camelCase; drop the `target` exclusion in favour of an explicit path. Move the build, CLI and ingest tests onto a toy pack under `crates/*/tests/`, and run pack fixtures from a pack self-test (`setu pack validate` step 9).

### M3. Corruption tests pass because of the payload hash, so the C.4 invariant checks are untested

- Where: `crates/setu-segment/tests/corruption_prop.rs:33-49`, `crates/setu-segment/tests/segment.rs:248-308`, `crates/setu-cli/tests/cli.rs:176-214`.
- Evidence: every corruption test changes bytes of a finished file. Any payload change fails the BLAKE3 comparison at `crates/setu-segment/src/reader.rs:222-227` before `validate` runs. Header-bit flips do reach the count and `param` checks, which is good. Nothing reaches the checks for canonical order, pointer monotonicity, predicate-run sums, `vf < vt`, `edge.timex` consistency, the `merkle.pos` permutation, Merkle recomputation or the derived manifest fields (`reader.rs:348-782`). Deleting most of `validate` would leave these tests green.
- Why it matters: C.4 is the contract that lets the hot path cast mapped bytes unchecked. A signer bug or a hostile signer is exactly the case those checks exist for.
- Fix: add a test helper that takes a built segment, mutates one payload, then recomputes the header CRC and hash, the manifest entry, `segment_id` and the signature. Write one negative test per C.4 item (swap two rows, break an `indptr`, set `vf ≥ vt`, duplicate a `merkle.pos`, wrong root, wrong `group_count`, unused `meta.tab` entry, and so on). Also add sidecar tampering cases to the CLI test (see B1).

### M4. No fuzz target on the reader

- Where: `crates/setu-segment/tests/corruption_prop.rs:1-3` ("stands in for a `cargo fuzz` target").
- Evidence: M1 scope lists "one fuzz target on the reader" and C.7 says every reader has one. What exists is a 400-case proptest over single-file edits, which has the limitation in M3. The parsers that see unsigned bytes (`Manifest::parse`, `cbor::decode`, `decode_sig_file`, `parse_header`) and the ones that see signed bytes (`roaring_decode`, `parse_offsets`, `TypedValue::decode`, `decode_qual`) have no fuzzing.
- Fix: add `fuzz/` with at least a manifest/CBOR target and a structure-aware target that feeds re-hashed payloads to `validate`. Running it can stay out of CI (nightly toolchain), but it should exist and have been run.

### M5. Bytes per edge and build time are not recorded

- Where: `crates/setu-segment/tests/segment.rs:396-398` (`bytes_per_edge_1m`, `#[ignore]`), `crates/setu-cli/src/cmd.rs:56-72`.
- Evidence: the harness prints the numbers but no result is committed anywhere in the repository. The fourth acceptance criterion asks for them to be "recorded as the first bench run".
- Fix: run the ignored test in release mode and commit the output with toolchain, machine and commit id (for example `docs/bench/m1.md`).

### M6. `build_id` does not cover everything that decides the rows

- Where: `compile.rs:188-195`, `writer.rs:618-665`.
- Evidence: `compiler_version` is `"setu-build " + CARGO_PKG_VERSION`. A change to the mapping executor, date parser or compiler that keeps the crate version produces different rows, hence a different `segment_id`, under the same `build_id`. That breaks the C.2 invariant "equal `build_id` ⇒ equal `segment_id`" across commits. `build_id` also lists only documents referenced by rows (`writer.rs:221-230`), where C.2 says the sorted input `doc_hash`es.
- Fix: put a real compiler identity in `compiler_version` (git commit or a manually bumped compiler-semantics version covering `setu-ingest`, `setu-build` and `setu-segment`), and hash all input documents.

---

## Minor

1. **Format subset is labelled v1.0.** No `rev.*` files are written and `rev_rows` is forced to 0 (`writer.rs:575`, `reader.rs:330`); the reader rejects a segment that has them (`reader.rs:184-186`). This matches the M1 scope, but C.3 and C.4.9 make reverse files part of v1.0, so a complete v1.0 segment will not open with this reader. Record the subset in an ADR or mark it in the manifest.
2. **Optional-file bit.** C.1 says bit 15 of `file_kind` marks an optional file. `edge.gen`, `gen.tab` and `edge.qual` are written as `0x25`, `0x26`, `0x28` without it (`format.rs:31-33`). The implementation reads bit 15 as "unknown and ignorable" only. Decide and write it down.
3. **Minor-version tolerance.** `Manifest::parse` requires byte-exact re-encoding (`manifest.rs:277`), so a v1.1 manifest with one new field is rejected although C.7 says minor versions MUST be accepted.
4. **Merkle storage reading.** Odd nodes are promoted unchanged and stored again at the next level (`format.rs:395-420`). The root equals the RFC 6962 root, but `merkle.nodes` contains duplicates the spec does not mention. An external proof verifier needs this stated.
5. **Dictionary order.** Entity indices are assigned in ascending key order (`compile.rs:129-134`) and `NodeStore::read` requires it (`nodes.rs:111`). B.1 says indices are append-only within an epoch; the first delta build will need this undone. The manifest's dictionary prefix also stops at the highest referenced entity, so trailing `dict.bin` entries are outside `dict_digest`.
6. **Pack file hashes are of parsed values, not file bytes** (`crates/setu-ontology/src/pack.rs:107-126`). H.3 says file BLAKE3. Consequences: `pack_hash` depends on TOML and YAML parser behaviour across library versions; YAML tags are dropped before hashing (`value.rs:144`); floats from the fetch policy enter the hash as f64 bits (`value.rs:68-71`). `fixtures/` is excluded from the lock (`pack.rs:82-85`) although H.2 treats pack tests as pack content.
7. **Missing valid-from becomes 1970-01-01** with the inferred flag (`compile.rs:284`). A relationship with unknown start is then invisible to any query dated before 1970.
8. **Spans saturate silently** (`compile.rs:302-303`). B.2 says an over-long span is a counted build error and the row is skipped.
9. **Existing segment directory is assumed identical** (`compile.rs:209-211`). `compile` reports success without checking it.
10. **Date parsing ignores anything after a space or `T`** (`crates/setu-ingest/src/date.rs:79`). B.3 says a timestamp is truncated to its UTC date; an offset timestamp would be read as local.
11. **Strings are not NFC-normalised** before entering typed values or `names.tsv` (`crates/setu-segment/src/types.rs:87-89`); C.5 requires NFC.
12. **`label` can print a raw NodeRef** (`cmd.rs:124`) if a node has no info line. Unreachable today, but B.1 forbids it.
13. **Q1 wording.** The CLI returns control chains with no class filter, and classes exist only in the unsigned `names.tsv`. "Which insured depository institutions" cannot be answered from signed data.
14. **Pre-signature work.** `manifest.core.cbor` is read whole with no size cap and every listed file is mapped and hashed before the signature is checked (`reader.rs:131-245`). Harmless for a CLI; worth a cap before a server uses it.

---

## Check-by-check summary

| Check | Result |
|---|---|
| 1. Segment format conformance | Good. Header, file encodings, row core (109 B), leaf, chunk and node hashing, `segment_id`, signature context and `key_id` match Part C. Deviations are the readings in minors 1–5 and the missing `packs` field (B2). |
| 2. Determinism | Good in the build path: `BTreeMap`/`BTreeSet` throughout, no `HashMap`, no threads, no floats, sorted directory reads, wall clock confined to raw-store sidecars and stderr, Ed25519 deterministic. Weak points: `build_id` coverage (M6) and parser-dependent `pack_hash` (minor 6). |
| 3. Security and integrity | Segment files: no bypass found; unsigned header fields (`element_count`, `param`, CRC) are all re-derived and checked. Around the segment: B1, B2, M1. |
| 4. Core genericity | Source clean. Guard bypassable and tests coupled to the shipped pack (M2). |
| 5. Acceptance | (a) Byte-identical double build: met, on the synthetic fixture, same process and machine. (b) Reader rejects corrupt or truncated file: met. (c) Chains match NIC data including an ended relationship: synthetic only (B3). (d) Bench recorded: not met (M5). Scope item "fuzz target": not met (M4). Scope item "node name table" in the segment: not met (B1). |
| 6. Tests | Missing: validly hashed but structurally invalid segments (M3), sidecar and pack tampering (B1, B2), end-date boundary query (B3), input-file order and second-pack discovery (M2). Passing for the wrong reason: payload corruption tests (M3); fixture expectations derived from the pack's own assumptions (B3). |

## Not verified

- The test suite was not run; "met" above for (a) and (b) rests on reading the tests and the code they exercise, plus one manual fixture build.
- `target/debug/setu` was assumed to be built from `a97b012`; I did not rebuild it.
- Real NIC column names and date semantics were not checked against the published data dictionary.
- `crates/setu-ontology/src/ontology.rs` and the first 200 lines of `mapping.rs` were skimmed, not reviewed line by line.

---

## Re-check (e7ae335)

Scope: findings B1, B2, M1–M6 only, against `git diff a97b012 e7ae335` and the spec sections each finding cited. Nothing else was re-reviewed.

Method: diff reading, plus narrow runs on a `setu` binary built from `e7ae335`: the three original experiments repeated on a fresh fixture build, per-word probes of the genericity guard, and `cargo test -p setu-segment --test invariants` (13 passed). The full suite and the fuzz targets were not run; the 60 s fuzz runs are taken as reported (a local corpus exists under `fuzz/corpus/`, `fuzz/artifacts/` is empty).

### Verdict: PASS WITH FIXES (ignoring B3)

Both confirmed wrong-answer paths are closed and fail with exit 1. One part of M2 is not done, and the sidecar extension needs to be written into the spec. Neither is a blocker.

### Status per finding

| Finding | Status | Evidence |
|---|---|---|
| B1 | CLOSED | Manifest carries `sidecars` (name, length, BLAKE3) for `dict.bin` and `names.tsv`, inside `segment_id`, the signature and `build_id` (`manifest.rs`, `writer.rs`). `open_segment` hashes the same bytes it parses and requires exactly those two entries (`nodes.rs` `check_sidecars`). `NodeStore::parse` rejects `entity_key(iri) != key`. All input documents, including Attributes, are now in `build_id`. Runs: name swap → "names.tsv does not match the signed segment manifest", exit 1; IRI swap → "key does not match IRI", exit 1; 16 bytes appended to `dict.bin` → exit 1. Tests: `swapped_names_fail_closed` (CLI), `swapped_names_are_rejected`, `iri_swaps_and_dict_edits_are_rejected` (build). |
| B2 | CLOSED | Manifest and `build_id` carry `packs` as sorted (`name`, `version`, `pack_hash`), as H.3 requires. `query` always, and `inspect --pack`, fail unless the loaded pack is in that list (`check_pack`). Run: re-locked pack with swapped predicate ids → "is not the pack this segment was built from", exit 1, for both commands. Tests in both crates. |
| M1 | CLOSED | `trusted.pub` is no longer written; `--trusted` is a required argument on `inspect` and `query`. Runs: no `--trusted` → usage error; a planted `trusted.pub` is ignored; wrong key → "no signature verifies against a trusted key", exit 1. A second compile into a non-empty output directory is refused without `--force`, and the first segment still opens. The fix is one segment per output directory rather than per-segment sidecars, which is acceptable. |
| M2 | PARTIAL | Guard: closed. The deny-list is derived from each pack's `ids.lock`, ontology, source ids, columns, rule ids and IRI namespace (40 terms), matched case-insensitively across `_` and camelCase; only a real build `target/` at crate root is skipped. Probes `BankHoldingCompany`, `nic_attributes`, `subsidiary_of`, `rssd`, `LegalEntity`, `InsuredDepositoryInst`, `ID_RSSD_PARENT`, `urn:nic` each fail the check, including under a source directory named `target`; `canonicalize` and `technical` pass; `crates/` passes. **Remaining:** the build, CLI and ingest tests still discover the first pack under `../../packs` (`crates/setu-build/tests/compile.rs:10-17`, `crates/setu-cli/tests/cli.rs:17-24`, `crates/setu-ingest/tests/ingest.rs:7-12`) and the CLI test still hard-codes "Alder Ridge Capital Corp" and "rows 14" (`cli.rs:135,139`). H.1.4 bullet 1 (core tests on a toy pack in the test tree) is unmet. |
| M3 | CLOSED | `tests/common/forge.rs` rebuilds headers, CRC, payload hash, manifest entry, `segment_id` and signature after an edit. `tests/invariants.rs` has one test per C.4 item (1–11) plus derived manifest fields; its `reject` helper fails the test if the error is a hash, CRC, signature or id mismatch, so each case must be caught by `validate`. 13 passed. |
| M4 | CLOSED | `fuzz/` has `unsigned_parsers` (manifest, CBOR, signature file, typed value) and `segment_open` (file bundle through `Segment::open`, seeded with a valid segment), with `tools/fuzz.sh` and `tools/fuzz_seed.sh`. The scope item "one fuzz target on the reader" is met. Residual, minor: no target re-hashes mutated payloads, so `validate` and the signed-byte parsers (`roaring_decode`, `parse_offsets`, `decode_qual`) are fuzzed only up to the hash check; the forge tests cover that path deterministically. |
| M5 | CLOSED | `bench/results/2026-12-12-a97b012647.json`: 1M rows, 40.47 B/edge, build 2016.7 ms, open+validate 951.4 ms, per-file sizes, rustc 1.98.1, CPU, memory, commit. Note: it was recorded at `a97b012` with `tree_dirty: true`, so it does not correspond exactly to a commit; rerun `tools/bench.sh` on a clean `e7ae335` when convenient. |
| M6 | CLOSED | `compiler_version` is now `setu-build <ver> src:<BLAKE3>` where `build.rs` hashes the sources and manifests of `setu-cert`, `setu-ingest`, `setu-ontology`, `setu-segment`, `setu-build`, plus `Cargo.lock` and `rustc -V`. `build_id` hashes every supplied document, not only those referenced by rows. Test `build_id_covers_all_inputs_and_manifest_carries_packs`. |

### Is the B1 approach sound?

Yes. Names do not have to live inside the segment.

- Integrity: the hashes sit in `manifest.core.cbor`, so they are covered by `segment_id` and by the signature. The reader checks length and BLAKE3 of the exact bytes it uses, accepts no missing or extra entry, and rejects path-like names. I found no bypass.
- Part B: B.4 places the node dictionary and node table outside the segment, named by hash from the signed generation manifest. With no generation manifest yet, the segment manifest is the only signed place available. Hashing the whole `dict.bin` also closes the earlier gap where trailing dictionary entries were outside `dict_digest` (minor 5).
- Part C: this adds a field C.2 does not list. C.7 requires an ADR for a format change, and none exists.

Limits to record, none blocking M1:

1. It is a stopgap. B.4 says a segment holds what is derivable from rows alone and never changes, the dictionary is append-only per epoch, and the node table is patched per generation. A whole-file hash in the segment manifest means a renamed entity or one appended dictionary key gives a new `segment_id` or an unopenable old segment. `sidecars` must move to the generation manifest when deltas arrive (milestone 2), and the reader's "exactly two entries" rule goes with it.
2. C.2 already uses "sidecar hashes" for `tomb` and `aclov` under `parents`. The new field reuses the word for a different thing; rename it or define it in the ADR.

### New issues introduced by the fixes

No new blocker or major issue. Two to fix:

1. **`--force` deletes any directory** (`compile.rs` `Staging::install`). It renames the existing output aside and removes it recursively with no check that it is a Setu output directory. `--out <wrong path> --force` destroys that path's contents. It also discards the previous raw store when `raw` is the default `out/raw`, although the raw store is meant to be an archive. Fix: refuse unless the directory holds only `dict.bin`, `names.tsv`, `raw` and 64-hex segment directories, and carry the old raw store over.
2. **Spec not updated.** `packs` is mandated by H.3; `sidecars` is new. Write the ADR and amend C.2 (see above).

### Fixes required for a clean PASS

1. M2: move the build, CLI and ingest tests onto a toy pack under `crates/*/tests/`; run the shipped pack's fixtures from a pack self-test.
2. ADR and C.2 amendment for `sidecars`, stating that it moves to the generation manifest.
3. Guard `--force`.

### Acceptance

B3 is unchanged: the fixture README still says the data is invented and the two source mappings still carry 27 `VERIFY` markers. With M4 and M5 closed and the name table now bound to the signed manifest, B3 (control chains checked against real NIC data, including an ended relationship) is the only open acceptance item.
