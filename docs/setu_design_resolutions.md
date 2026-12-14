# Project Setu: design resolutions for the 45 gaps

Companion to `fable_study_notes.md` (gap numbers refer to its section 6) and to the white paper (§ references).
Prepared 2026-12-12. Nothing here has been built or measured. Every size and latency figure is arithmetic, not a result.

How to read this file:

- **Part A** lists the defaults I designed on. They need your approval.
- **Part B** is the resolved core model. Most gaps are closed by it, so read it first.
- **Part C** is the normative segment-format spec.
- **Part D** resolves each gap, by number.
- **Part E** is the consistency pass, including new holes my fixes created and how they are closed.
- **Part F** lists where this design departs from the white paper (patent counsel should see it).
- **Part G** lists what cannot be closed without you.
- **Part H** (added after the first issue of this file) makes Setu domain-agnostic: the core/pack rule, the domain-pack spec, and gaps 46 to 53 found by auditing the paper and Parts A to G for domain assumptions. Where Part H conflicts with an earlier part, Part H wins.

MUST / SHOULD / MAY follow RFC 2119.

---

## Part A. Defaults for approval

### A.1 The six author decisions

| # | Decision | Recommended default | Effect if you choose otherwise |
|---|---|---|---|
| D1 | Repo privacy and patent status | Treat as **not yet filed and confidential**: keep `docs/` out of git, do not push until you confirm the remote is private. | None on the design. |
| D2 | Who builds | **One person with Claude** ("solo profile"): one binary, file-based control services behind traits, software signing keys. | Team profile swaps in etcd, Kafka/WORM and HSM behind the same traits (B.10). |
| D3 | As-known-at after compaction | **Per-row `born_gen` kept through compaction; dead rows kept until a history horizon** (default: unlimited). | Retaining whole old generations instead multiplies disk and makes historical queries need separate replicas. |
| D4 | Segment identity | **Root-addressed `segment_id`** (hash of content), plus a separate input-addressed `build_id` used only as a cache key and determinism check. | Input-addressed names cannot detect a corrupt or non-deterministic build. |
| D5 | Bit-identical builds | **Two-stage rule.** Stage A (float: parsing, PDF text, embeddings) is bit-identical on a pinned reference platform and its outputs are archived by hash. Stage B (everything after) is integer-only and bit-identical on any hardware. | "Any hardware from raw text" would require a custom integer-only parser. |
| D6 | PubMed / UMLS benchmark | **Out of scope for v1.** Scale tests use a synthetic generator. | Adds a licence, a second ontology and a second gold set. |

### A.2 Further defaults I had to pick to make the design complete

| # | Default | Why it needs your eye |
|---|---|---|
| D7 | **One stored row per support record** (fact + one provenance span), not one edge with a provenance list. | Changes what "edge count" means; closes gaps 9 and 27. |
| D8 | **"Strict" edge-visibility policy removed.** Only per-row visibility remains. | Strict policy is itself a leak (E.2). The paper offers both. |
| D9 | **Leaf blinding key** per deployment, held in KMS; all-zero public constant for single-class public deployments such as Setu-Public. | Rebuilding a multi-class segment bit-identically requires the key. |
| D10 | **PDF sources deferred** where an HTML, XML, CSV or JSON equivalent exists. | Affects stress-test tables in Q2. |
| D11 | **Credit-agreement extraction limited** to borrower and administrative agent in v1. | Narrows the Q4 acceptance gate. |
| D12 | **Agents must bind claims to paths** in `setu.verify`; unbound factual sentences block Tier 0. | Changes the MCP contract in §8.1. |
| D13 | **Plain Parquet plus a content-addressed manifest** for the lake tier in v1; Delta or Iceberg later behind a trait. | Paper lists this as an "alternative considered". |
| D14 | **Valid time has day granularity.** | Intraday facts are not representable in v1. |
| D15 | **Domain packs are config-first, with sandboxed deterministic WASM only for adapters and normalisers that config cannot express** (Part H). | Sets what a new domain costs to add and what enters provenance. |

D10 and D11 are decisions of the Setu-Public pack, not of the core (H.5).

---

## Part B. Resolved core model

### B.1 Identifiers

| Id | Width | Definition | Exposed outside the server? |
|---|---|---|---|
| `EntityKey` | 16 B | First 16 bytes of BLAKE3-derive-key(`"setu.v1.entity"`, canonical IRI as UTF-8) | Yes |
| `CsetKey` | 16 B | First 16 bytes of keyed-BLAKE3(`blind_key`, `"cset"` ‖ member EntityKeys sorted ascending) | Yes (opaque) |
| `NodeRef` | u32 | Top 2 bits = kind: `00` entity, `01` candidate set, `10` literal, `11` reserved. Low 30 bits = dense index. | **Never** |
| `Gen` | u32 | Generation number, starts at 1, increases by 1 per commit | Yes |
| local eid | up to 48 bits | Row index in a segment's forward order | **Never** |
| `EdgeRef` | u64 | (segment ordinal in the pinned generation: 16 bits, local eid: 48 bits). In-memory only. | **Never** |
| `fact_id` | 32 B | The blinded Merkle leaf hash of a row (C.6) | Yes |
| `segment_id` | 32 B | BLAKE3 of `manifest.core.cbor` (C.2) | Yes |
| `build_id` | 32 B | BLAKE3 of the build inputs (C.2) | Yes |

Rules:

- Entity and candidate-set indices are **global and append-only** within an `id_epoch`. They are assigned by the node dictionary (B.4), never reused, never renumbered inside an epoch.
- Literal indices are local to a segment (`lit.tab`).
- A build MUST fail if two different IRIs produce the same `EntityKey`.
- `NodeRef`, eids and segment ordinals MUST NOT appear in any MCP response, Flight batch, certificate, log line or handle payload visible to a client. External joins use `EntityKey` and `fact_id`.

### B.2 The row (one support record)

The stored unit is a **row**: one fact supported by one provenance span.

| Field | Type | Notes |
|---|---|---|
| `src` | NodeRef | Entity or candidate set |
| `pred` | u16 | Append-only predicate id (B.9) |
| `dst` | NodeRef | Entity, candidate set or literal |
| `vf`, `vt` | i32 days since 1970-01-01 | Half-open `[vf, vt)`. `vt = i32::MAX` means open-ended. |
| `assert` | u8 | Bit layout of §5.5 |
| `method` | u8 | 0 structured, 1 hard (rules), 2 table, 3 soft (LLM) |
| `flags` | u8 | bit0 valid time inferred by default rule; bit1 via coreference; bit2 has qualifiers; others 0 |
| `qual` | optional record | Sorted list of (qualifier id u16, typed value) (C.5) |
| `acl_class` | u16 | Interned access label set of the supporting document (B.6) |
| `born_gen` | Gen | Generation that introduced the row |
| `doc` | doc index → `doc_hash` 32 B | Supporting document |
| `span_start`, `span_len` | u32, u16 | Byte range in the document's normalised text. Spans are sentence-bounded; a longer span is a build error for that row (counted, row skipped). |
| `rule_id` | u32 | Extraction rule or structured mapping that produced it |

Definitions:

- **Fact key** = (`src`, `pred`, `dst`, `vf`, `vt`, `assert`, `qual_digest`). Rows sharing a fact key form a **group**: one logical edge with several supports.
- **Canonical row order** (forward): ascending by (`src`, `pred`, `dst`, `vf`, `vt`, `assert`, `qual_digest`, `method`, `acl_class`, `doc_hash`, `span_start`, `span_len`, `rule_id`). Groups are therefore contiguous.
- Exact duplicate rows (all sort fields equal) are dropped at S7. Nothing else is merged.
- Rows are **atomic and immutable**. Nothing ever edits a row. Any change is "tombstone old row, insert new row".

Consequences:

- A provenance "list" is the set of rows in a group that the caller can see.
- Closing an open-ended fact (setting `vt`) is a tombstone of the open rows plus new rows with the closed `vt`, born in the same generation.
- Removing or superseding a document tombstones exactly its rows.
- A delta build is a set difference on rows: `new_rows − old_rows` are inserted, `old_rows − new_rows` are tombstoned.

### B.3 Time

- **Valid time:** days, as above. API accepts ISO-8601 dates; a timestamp is truncated to its UTC date.
- **Transaction time:** the generation log maps each `Gen` to `commit_ts` (i64 microseconds UTC), strictly increasing. For a requested τ, `g(τ)` = the greatest generation with `commit_ts ≤ τ`.
  - No such generation → error `TX_BEFORE_HISTORY`.
  - `g(τ)` below the history horizon → error `TX_BEYOND_HORIZON`.
  - `commit_ts` is assigned by the committer and lives only in the generation manifest, never in segment bytes.
- **Visibility of row `e` for caller `u` at (t, g):**

  `born(e) ≤ g  ∧  (died(e) undefined ∨ died(e) > g)  ∧  ¬purged(e)  ∧  vf(e) ≤ t < vt(e)  ∧  class_visible_u[acl(e)]  ∧  assertion and method filters`

- Access control is always evaluated with the **current** labels and the caller's **current** groups, even for historical `g`.
- Historical queries run on the current generation's segments. Old segment files are not needed to answer them.

### B.4 Generations and what lives where

A **segment** holds rows and everything derivable from rows alone. It never changes.
A **generation** is a signed manifest that names the live segments and the mutable overlays.

| Artifact | Scope | Mutable overlay? | Content |
|---|---|---|---|
| Segment directory | Segment | No | Rows, CSR, per-row columns, provenance, Merkle tree (Part C) |
| `tomb` sidecar | (segment, generation) | Replaced each generation | Dead rows: Roaring of local eids + sorted (eid → `died_gen`, purge bit) |
| `aclov` sidecar | (segment, generation) | Replaced each generation | ACL overrides: list of (new `acl_class`, Roaring of local eids) |
| Node dictionary | Epoch, append-only | Appended | NodeRef index → EntityKey or CsetKey; sorted key → index |
| Node table | Generation | Base + sparse patches | Per entity: class-set id, name ref, `aclset` id, public flag, community, locality rank |
| Cset table | Generation, append-only | Appended | Per candidate set: member NodeRefs (sorted), class-set union; reverse map entity → csets containing it |
| ACL policy table | Generation | Replaced | `acl_class` → label expression (B.6) |
| Tier statistics | Generation | Replaced | Class-level degree and entropy tables per calibration tier (B.7) |
| Seed indices | Generation | Rebuilt or patched | Tantivy index, ANN index, name FST; hashed, outside the determinism guarantee |
| Ontology IR | Version | No | Classes, predicates, lexicon, patterns, render templates |
| Generation manifest | Generation | No | Everything above by hash, plus `gen`, `parent`, `commit_ts`, `id_epoch`, live segment list with ordinals, history horizon, purge-log head; signed |

Commit protocol (single writer):

1. Builder produces new segments and sidecars against parent generation `p`, targeting `g = p + 1`.
2. All artifacts are fully verified (C.8) and written under their hashes.
3. Committer takes the commit lock, checks the current generation is still `p`, assigns `commit_ts > commit_ts(p)`, signs the manifest, appends it to the generation log, then atomically updates the `CURRENT` pointer.
4. If the current generation is no longer `p`, the build is discarded and re-run. There is never more than one child of a generation.

Readers pin a generation at request start. A replica keeps a generation mapped for at least `handle_ttl + grace` after it stops being current.

### B.5 Compaction and history

- Compaction input: a set of live segments plus their `tomb` and `aclov` sidecars.
- Output: one segment containing every input row except (a) rows with `died_gen ≤ horizon` and (b) purged rows. Surviving rows keep their `born_gen`. ACL overrides are folded into `acl_class`. Surviving dead rows go into the new segment's `tomb` sidecar with their `died_gen`.
- Because rows are atomic, compaction is a k-way merge in canonical order followed by rebuilding the derived files. It is a pure function of its inputs, so it has a `build_id` and is reproducible.
- `fact_id` of a row is unchanged by compaction (C.6). No eid remap table is needed.
- **History horizon:** a generation number `H` in the manifest (default 0 = keep everything). Raising `H` is an explicit, audited operation.
- **Purge** (legal deletion) is distinct from tombstoning. A purged row is invisible at every `g`, is removed physically at a forced compaction within a configured deadline (default 30 days), and its raw document, Stage A cache entries, stored span text and index entries are deleted. A signed purge record (fact_ids, reason code, time) is appended to the purge log.

### B.6 Entitlements

- A document's **label** is a pair (`any_of`: set of reader groups, `all_of`: set of barrier tags). The reserved group `public` matches every caller.
- An **ACL class** is an interned label. `acl_class` 0 is `({public}, {})`.
- Caller `u` with group set `G` sees class `c` iff (`any_of(c)` ∩ `G` ≠ ∅ or `public ∈ any_of(c)`) and `all_of(c)` ⊆ `G`.
- Per session and generation the gateway computes `class_visible_u`: a bit per ACL class. This replaces billion-bit composite masks. Row visibility is one table lookup.
- `entitlement_hash` = BLAKE3(sorted visible class ids ‖ ACL policy table hash).
- **Node visibility:** `aclset(v)` = the set of effective ACL classes over all non-purged rows incident to `v` (as source, destination or candidate-set member), interned to an id in the node table. Entity `v` is visible to `u` iff `v` is flagged public or `aclset(v)` intersects `u`'s visible classes. Memoised per session as a bit per aclset id.
- **Barrier partitioning:** rows are assigned to segment families by their `all_of` barrier set. A segment's manifest lists its ACL classes. A session opens only segments with at least one visible class. Rows behind a barrier the caller lacks are therefore never scanned.
- **Relabelling a document** creates a generation whose `aclov` sidecars move that document's rows to the new class and whose node-table patch recomputes `aclset` for the affected endpoints. No segment is rewritten.
- **Group membership changes** need no data change: the next session computes a new `class_visible_u`.
- Label feed older than the configured staleness limit → requests from affected groups fail closed with `ENTITLEMENT_STALE`.

### B.7 Non-interference rule

For caller `u`, every response body, error code and release time MUST be a function only of: the request, public configuration, and rows and nodes visible to `u`.

Mechanisms:

| Channel | Rule |
|---|---|
| Result content | Only visible rows are scored, counted, grouped or returned. |
| Work budget | The expansion budget counts **visible** rows only. |
| Degree `d_r(u)` | Count of visible groups in the scanned predicate run. |
| Class-level statistics | Computed at build time per **calibration tier** over the tier's baseline projection: rows whose class is visible to every member of the tier. |
| Candidate sets | Only visible members are considered or reported. |
| Evidence clustering | Computed at verify time over the visible evidence documents only (D, gap 33). |
| Gap maps | "No visible row" is the only reason code for absence. |
| Identifiers | No NodeRef, eid or Merkle position leaves the server (B.1, C.6). |
| Release time | In `isolation = strict` deployments each tool has a fixed deadline per tier. The response is released exactly at the deadline. Overruns release at the next multiple and increment `setu_deadline_overrun_total`. The hot set is `mlock`ed so page faults do not vary. |
| Residual reports | Aggregated with a minimum count before anyone sees them (§10.3). |

Acceptance test (**twin-world test**): build graphs `G` and `G′` that differ only in rows hidden from `u`. For a fixed query suite, responses to `u` MUST be byte-identical and release times MUST show no statistically significant difference.

### B.8 Candidate sets (deferred entity resolution)

- A candidate set is a node of kind `01` with a global index, a `CsetKey`, a sorted member list and a class set equal to the union of member classes.
- An edge with an ambiguous destination is stored in its source's forward row with `dst` = the cset NodeRef.
- An edge with an ambiguous source is stored in the **cset's own forward row**. Reverse rows work the same way.
- The cset table holds the reverse map entity → csets containing it.
- Traversal from entity `v` expands `row(v)` and then `row(c)` for each cset `c` containing `v` for which `v` survives the resolution rules of §7.5.
- Arriving at a cset, the runtime filters members by node visibility, applies §7.5 rules in order, and continues from the survivors. More than one survivor forks the path.
- Maximum members per cset: 32. A mention with more candidates emits no row and increments `der_overflow`.
- Resolution cache key: (cset index, predicate, intent, `g`, `entitlement_hash`).
- The certificate records `{CsetKey, chosen EntityKey, rule}` and the visible alternatives only.

### B.9 Ontology id stability

- `class_id` and `pred_id` are append-only across ontology versions. An id is never reused; removed items are flagged deprecated.
- The IR keeps the **cumulative** set of (domain, predicate, range) permissions ever declared. Reach tables are built from the cumulative set, so rows compiled under an older ontology version are never pruned by a newer schema.
- Every relation MUST declare a render template and at least one claim template (gap 33). The ontology linter fails otherwise.

### B.10 Deployment profiles

| Service | Trait | Solo profile (default) | Team profile |
|---|---|---|---|
| Manifest store | `ManifestStore` | `CURRENT` file with atomic rename + append-only generation log | etcd |
| Audit sink | `AuditSink` | Local append-only, hash-chained log, fsync before response | Kafka → WORM |
| Build signer | `Signer` | Ed25519 key file | HSM / KMS |
| Blind key | `BlindKeySource` | Zero constant (public) or key file | KMS |
| Calibration registry | `CalibrationStore` | Versioned files | REST service with change feed |
| Result-object cache | `ObjectCache` | In-process LRU with disk spill | Shared content-addressed store |
| Identity | `TokenVerifier` | Static token file | OIDC (gap 25) |

One binary, `setu-server`, hosts gateway and query roles. "setu-gateway" and "setu-query" are deployment roles of that binary, not crates.

### B.11 Error catalogue

`TX_BEFORE_HISTORY`, `TX_BEYOND_HORIZON`, `HANDLE_EXPIRED`, `HANDLE_STALE` (entitlements or policy changed), `GEN_GONE` (pinned generation retired), `BUDGET_EXHAUSTED` (partial result, flagged), `ENTITLEMENT_STALE`, `AUDIT_UNAVAILABLE`, `SEGMENT_INVALID`, `UNKNOWN_SCHEMA`.
No error code or message may depend on hidden rows.

---

## Part C. Normative segment format, v1.0

### C.1 Conventions

- All integers little-endian. All hashes BLAKE3 with 32-byte output unless truncated as stated.
- Domain separation uses BLAKE3 derive-key mode with context strings of the form `setu.v1.<name>`.
- Every file except the two manifests begins with the 64-byte header below. The payload starts at byte 64, which is 64-byte aligned.
- Fixed-width bit-packing (used where stated): values of `w` bits, LSB first, value `i` at bit offset `i × w` of the payload, payload zero-padded to a multiple of 8 bytes. `w` is in the header `param`.
- A segment is a directory named by the lowercase hex of its `segment_id`.

**File header (64 bytes)**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `SETU` |
| 4 | 2 | `format_version` = (major << 8) \| minor. v1.0 = `0x0100` |
| 6 | 2 | `file_kind` (C.3). Bit 15 set = optional file. |
| 8 | 8 | `element_count` |
| 16 | 8 | CRC-64/XZ of the payload |
| 24 | 32 | BLAKE3 of the payload |
| 56 | 4 | `param` (kind-specific: encoding id or bit width) |
| 60 | 4 | Reserved, MUST be 0 |

This is the layout of Appendix B.4 with four of the eight reserved bytes used for `param`.

### C.2 Manifests, identity and signing

**`manifest.core.cbor`**: CBOR in RFC 8949 core deterministic encoding. No header. Fields:

| Field | Content |
|---|---|
| `format_version` | As above |
| `build_id` | See below |
| `kind` | `base`, `delta` or `compacted` |
| `id_epoch`, `dict_len`, `dict_digest` | Node dictionary prefix the NodeRefs refer to |
| `ontology_ir_hash`, `compiler_version`, `config_hash` | Build inputs |
| `stage_a` | Hashes of the parse cache, text-extraction cache and normaliser version used |
| `parents` | For `compacted`: sorted parent `segment_id`s and sidecar hashes. For `delta`: parent generation manifest hash. |
| `gen_min`, `gen_max` | Smallest and largest `born_gen` present |
| `vt_epoch_day` | Smallest `vf` present (i32) |
| `row_count`, `group_count`, `fwd_rows`, `rev_rows` | Counts |
| `acl_classes` | Sorted list of ACL classes present |
| `methods` | Sorted list of methods present |
| `merkle_root`, `merkle_leaf_count` | C.6 |
| `blind_key_id` | First 8 bytes of BLAKE3 of the blind key (zero key has a fixed public id) |
| `files` | Sorted list of (`file_kind`, name, byte length, payload BLAKE3) |
| `stats` | Deterministic statistics only (counts per predicate, per method) |

It contains no timestamps, hostnames, signatures or generation number.

- `segment_id` = BLAKE3-derive-key(`"setu.v1.segment"`, bytes of `manifest.core.cbor`).
- `build_id` = BLAKE3-derive-key(`"setu.v1.build"`, canonical CBOR of the build inputs). For a base or delta build: ontology IR hash, compiler version, config hash, Stage A cache hashes, sorted input `doc_hash`es, parent generation manifest hash, target generation, blind key id. For a compaction: sorted parents, sidecar hashes, horizon, compactor version.
- **Determinism invariant:** equal `build_id` ⇒ equal `segment_id`. CI builds twice and compares. A mismatch is a release-blocking bug.
- **`manifest.sig`**: CBOR array of `{key_id, alg: "ed25519", sig}`, where `sig` signs the 32-byte `segment_id` prefixed by the ASCII context `setu.v1.segment.sig`. `key_id` = first 8 bytes of BLAKE3 of the public key. Not part of `segment_id`. A segment MAY carry several signatures (dev, production, re-signing after key rotation).
- A generation manifest is signed the same way with context `setu.v1.generation.sig`.

### C.3 Files

`M` = rows, `Gp` = groups, `R` = forward rows (distinct sources), `R′` = reverse rows (distinct non-literal destinations).

| Kind | Name | Elements | Encoding (v1.0) | Hot? |
|---|---|---|---|---|
| 0x10 | `fwd.rows` | `R` | u32 NodeRef, strictly ascending | Hot |
| 0x11 | `fwd.indptr` | `R + 1` | u64 row offsets into the row columns; first 0, last `M` | Hot |
| 0x12 | `fwd.predptr` | `R + 1` | u64 offsets into `fwd.pred` | Hot |
| 0x13 | `fwd.pred` | runs | 8 B each: `pred` u16, zero u16, `len` u32; ascending `pred` within a row | Hot |
| 0x14 | `fwd.adj` | `M` | `dst` NodeRef per row, bit-packed, `param` = width (32 in v1.0) | Hot |
| 0x18 | `rev.rows` | `R′` | u32 NodeRef, strictly ascending | Hot |
| 0x19 | `rev.indptr` | `R′ + 1` | u64 offsets into the reverse entries | Hot |
| 0x1A | `rev.predptr`, 0x1B `rev.pred` | as forward | Same layout | Hot |
| 0x1C | `rev.adj` | `Gp′` | Source NodeRef per reverse entry, bit-packed | Hot |
| 0x1D | `rev.eid` | `Gp′` | Local eid of the **first row of the group**, bit-packed, width = ⌈log₂ M⌉ | Hot |
| 0x20 | `edge.time` | `M` | u16 = `vf − vt_epoch_day`; `0xFFFF` = look up in `edge.timex` | Hot |
| 0x21 | `edge.timex` | few | Sorted (eid u64, `vf` i32, pad u32) | Hot |
| 0x22 | `edge.closed` | closed rows | Roaring (portable) of local eids, then i32 `vt` per set bit in rank order | Hot |
| 0x23 | `edge.meta` | `M` | Code per row, bit-packed (8 or 16 bits) into `meta.tab` | Hot |
| 0x24 | `meta.tab` | codes | 8 B each: `assert` u8, `method` u8, `flags` u8, zero u8, `acl_class` u16, zero u16; sorted, unique | Hot |
| 0x25 | `edge.gen` (optional) | `M` | Code per row, bit-packed, into `gen.tab`. Absent when `gen_min = gen_max`. | Hot |
| 0x26 | `gen.tab` (optional) | codes | u32 `Gen`, ascending | Hot |
| 0x28 | `edge.qual` (optional) | qualified rows | Roaring of eids, u64 offsets, then records (C.5) | Warm |
| 0x29 | `lit.tab` | literals | u64 offsets + typed values (C.5), sorted by encoded bytes, unique | Warm |
| 0x30 | `prov.dat` | `M` | 16 B each: `doc_idx` u32, `span_start` u32, `rule_id` u32, `span_len` u16, zero u16 | Cold |
| 0x31 | `docs.tab` | docs | 96 B each: `doc_hash` 32, `source_id` u32, `acl_class` u16, zero u16, `pub_day` i32, zero u32, `uri_digest` 16, `sketch` 32; sorted by `doc_hash` | Cold |
| 0x40 | `merkle.nodes` | nodes | 32 B hashes, levels bottom-up (C.6) | Cold |
| 0x41 | `merkle.pos` | `M` | Leaf position of each row, bit-packed, width = ⌈log₂ M⌉ | Cold |

Reverse entries are one per (destination, predicate, source, group), sorted by (`dst`, `pred`, `src`, first eid). Literal destinations have no reverse entry.

A compressed adjacency encoding (the paper's delta and bit-packed blocks of 128) is reserved as `fwd.adj` `param` values above 64 and will be specified as format v1.1 after Phase 3 measurements. Requirements already fixed: O(1) block lookup by eid, block size 128, deterministic encoder, no change to any other file.

### C.4 Structural invariants (checked at install, C.8)

1. Every file listed in the manifest exists with the stated length and payload hash; no unlisted file is present.
2. `fwd.rows` and `rev.rows` strictly ascending; every NodeRef has kind `00` or `01` and index < `dict_len` for its kind.
3. `fwd.indptr` non-decreasing, first 0, last `M`. Same for all pointer arrays against their targets.
4. Within each forward row, predicate runs ascending by `pred`, lengths sum to the row length.
5. Rows are in canonical order (B.2); no two adjacent rows are equal on all sort fields.
6. Every `dst` of kind `10` indexes `lit.tab`; kinds `00` and `01` are within the dictionary prefix.
7. Every `edge.meta` code < `meta.tab` length; every `acl_class` appears in the manifest list. Same for `edge.gen`.
8. `vf < vt` for every row. `gen_min ≤ born_gen ≤ gen_max`.
9. Every `rev.eid` points at the first row of a group whose `dst` and `src` match the reverse entry; the number of reverse entries equals the number of groups with non-literal destinations.
10. `merkle.pos` is a permutation of `0..M`. Recomputing leaves and the tree reproduces `merkle_root`.
11. Every `doc_idx` < docs count; `docs.tab` strictly ascending by `doc_hash`.

After install the hot path MAY cast mapped bytes without re-checking these.

### C.5 Typed values (literals and qualifiers)

One tag byte then a fixed or length-prefixed body. No floating point.

| Tag | Type | Body |
|---|---|---|
| 1 | Integer | i64 |
| 2 | Decimal | i64 mantissa, i8 scale (value = mantissa × 10^−scale), u16 unit code |
| 3 | Date | i32 days |
| 4 | String | u32 length, UTF-8 NFC bytes |
| 5 | Entity reference | 16 B EntityKey |
| 6 | Enumeration | u16 code from the ontology |

- A qualifier record is a count (u16) followed by (qualifier id u16, typed value) pairs sorted by qualifier id.
- `qual_digest` = first 16 bytes of BLAKE3-derive-key(`"setu.v1.qual"`, record bytes); 16 zero bytes when there are no qualifiers.
- Literal digest = first 16 bytes of BLAKE3-derive-key(`"setu.v1.lit"`, typed value bytes).

### C.6 Hashing and the Merkle tree

**Row core** (109 bytes, the leaf preimage):

| Bytes | Field |
|---|---|
| 1 | `src` kind |
| 16 | `src` EntityKey or CsetKey |
| 2 | `pred` |
| 1 | `dst` kind |
| 16 | `dst` EntityKey, CsetKey or literal digest |
| 4 + 4 | `vf`, `vt` |
| 1 + 1 + 1 | `assert`, `method`, `flags` |
| 16 | `qual_digest` |
| 32 | `doc_hash` |
| 4 + 2 | `span_start`, `span_len` |
| 4 | `rule_id` |
| 4 | `born_gen` |

- `fact_core_hash` = BLAKE3-derive-key(`"setu.v1.fact"`, first 105 bytes) (everything except `born_gen`).
- `row_hash` = BLAKE3-derive-key(`"setu.v1.row"`, all 109 bytes).
- `salt` = first 16 bytes of keyed-BLAKE3(`blind_key`, `"salt"` ‖ `row_hash`).
- **Leaf** = `fact_id` = BLAKE3-derive-key(`"setu.v1.leaf"`, `salt` ‖ `row_hash`).
- `acl_class` and local eid are deliberately **not** in the leaf.

**Tree:**

1. Sort all leaves ascending by their 32 bytes. Position `p` of a row is stored in `merkle.pos`.
2. Group consecutive leaves into chunks of 16 (last chunk may be short). Chunk hash = BLAKE3-derive-key(`"setu.v1.chunk"`, concatenated leaves).
3. Build an RFC 6962-shaped binary tree over the chunk hashes, interior = BLAKE3-derive-key(`"setu.v1.node"`, left ‖ right).
4. `merkle.nodes` stores chunk hashes then each higher level. `merkle_root` is the top.

BLAKE3's internal tree mode is not used.

**Inclusion proof for a row:** the row core fields, the salt, the other leaves in its chunk, its index in the chunk, and the audit path of chunk hashes. The verifier recomputes leaf, chunk and root.

### C.7 Versioning

- Major version change: readers MUST reject. Minor version change: readers MUST accept, MUST ignore unknown files whose kind has bit 15 set, and MUST reject unknown files without it.
- Any change to the row core, the tree construction or a context string is a major change.
- Certificates carry their own version and the segment `format_version`.
- Every reader has a fuzz target. A format change requires an ADR (RACI in §17.6).

### C.8 Install, open and failure handling

| Step | Checks | On failure |
|---|---|---|
| Fetch | Each file's BLAKE3 equals the manifest entry; `segment_id` recomputed; at least one signature verifies against a trusted key | Delete, re-fetch once, then `SEGMENT_INVALID`; generation not adopted |
| Deep validate | All invariants in C.4, including Merkle recomputation | Same; never serve |
| Mark | Write a `.verified` marker **outside** the segment directory, keyed by `segment_id` and validator version | — |
| Open (each process start) | Marker present; header magic, version, kind, length for each file; CRC-64 of files under a size threshold | Re-run deep validate |
| Serve | Read-only shared mmap; files are never truncated or rewritten; removal is by unlink after the last pin drops | — |

A replica that cannot install generation `g` stays on its previous generation and reports unhealthy for `g`.

---

## Part D. Gap-by-gap resolutions

Each entry: **Gap** (restated), **Resolution**, **Why**, **Interacts**.

### D.1 Segment format (gaps 1–11)

**Gap 1. Compaction destroys transaction-time history.**
- Resolution: B.3, B.5. Each row carries `born_gen`; dead rows are kept with `died_gen` until an explicit horizon; compaction preserves both. `edge.gen` is omitted when a segment has a single `born_gen`.
- Why: one segment set answers every (t, τ) within the horizon; retaining whole old generations instead costs a full copy per generation.
- Interacts: gaps 4 (tombstones as sidecars), 9 (`born_gen` is in the leaf), 37 (purge overrides history), 40 (compaction must exist by Phase 3).

**Gap 2. Segment id defined two ways.**
- Resolution: C.2. `segment_id` is the content root and the directory name. `build_id` is the input hash. Equal `build_id` MUST give equal `segment_id`.
- Why: content addressing detects corruption and non-determinism; the input hash is still needed as a build cache key.
- Interacts: gaps 3, 12.

**Gap 3. Scope of "byte-identical".**
- Resolution: C.2. The guarantee covers every payload file and `manifest.core.cbor`. Signatures are detached. Generation number, commit time and signing key are outside the segment.
- Why: keeps dev and production builds comparable byte for byte.
- Interacts: gaps 2, 4.

**Gap 4. Mutable masks and tombstones inside immutable segments.**
- Resolution: B.4. Entitlement class is a per-row column inside the segment; anything that changes after build (tombstones, ACL overrides, node `aclset` patches) is a generation-scoped sidecar named by hash in the signed generation manifest. The file `masks.roar` no longer exists.
- Why: a signed directory must never change; sidecars make revocation a small new generation.
- Interacts: gaps 1, 26, 27, 37; runbooks "revoke entitlements" and "legal deletion".

**Gap 5. Where an ambiguous edge lives in the CSR.**
- Resolution: B.8. Candidate sets are nodes of their own kind with their own rows.
- Why: no row duplication per candidate, and resolution stays at traversal time as the paper intends.
- Interacts: gaps 6 (cset ids are global), 26 (member visibility), certificates (CsetKey is blinded).

**Gap 6. Node id stability.**
- Resolution: B.1, B.4. Global append-only NodeRef indices within an `id_epoch`. Base build assigns entity indices in locality order (community, class, degree descending, EntityKey). Delta builds append new entities in EntityKey order. Compaction never renumbers. Re-optimising locality is a **new epoch**: a full rebuild with a new dictionary; indices and handles are bound to the epoch.
- Why: every index, handle and segment can rely on ids for the life of an epoch; renumbering during compaction would invalidate all of them.
- Interacts: gap 7; locality degrades slowly for appended nodes (measured in Phase 3); `fact_id` is independent of NodeRef, so facts compare across epochs.

**Gap 7. Edge id widths.**
- Resolution: B.1. Local eid is a row index, bit-packed at ⌈log₂ M⌉ where stored. `EdgeRef` exists only in memory for a pinned generation. Segment ordinals are positions in the generation manifest's live list. The external stable id is `fact_id`. To find a fact in a later generation: locate `src`, scan its `pred` run, compare recomputed `fact_id`.
- Why: removes the remap table and any need for stable ordinals.
- Interacts: gaps 1, 21, 35.

**Gap 8. No storage for literals or qualifiers.**
- Resolution: C.5. Extracted slot values are **literal edges** (`dst` of kind literal, value in `lit.tab`), so they carry provenance, time and access class like any fact. Relation qualifiers (`pct_equity`, `role`) are per-row records in `edge.qual` and are part of the fact key through `qual_digest`. Node-table attributes are limited to identity (name, identifiers from crosswalks).
- Why: every extracted value needs evidence and access control; attaching values to nodes would bypass both.
- Interacts: gap 9 (digests in the leaf), gap 16 (tables produce literal edges), XBRL facts (event node with literal edges for value, unit, period).

**Gap 9. Merkle leaf versus provenance list.**
- Resolution: D7, B.2, C.6. One row per support record, one leaf per row.
- Why: makes the leaf exactly what a certificate cites; removes nested proofs.
- Interacts: gaps 1, 10, 27.

**Gap 10. Footprint budget incomplete.**
- Resolution: G3 is restated as "**hot traversal set ≤ 20 GB** at 1B rows and 50M entities", measured as resident bytes of the files marked Hot in C.3 plus the node and cset tables. Cold files are reported separately. The undefined f16 "weight" is dropped (ρ is computed, gap 23). Planning arithmetic, unmeasured:

  | Item | v1.0 fixed-width | v1.1 packed target |
  |---|---|---|
  | `fwd.adj` | 4.0 GB | 1.6 GB |
  | `fwd.rows`, pointers, runs | 1.1 GB | 0.7 GB |
  | Reverse (`rev.*`), worst case one group per row | 8.4 GB | 5.9 GB |
  | `edge.time`, `edge.closed` | 2.4 GB | 2.4 GB |
  | `edge.meta` | 1.0 GB | 1.0 GB |
  | `edge.gen` (0 for single-generation segments) | 0 to 1.5 GB | 0 to 1.5 GB |
  | Node and cset tables | 0.8 GB | 0.8 GB |
  | **Hot total** | **17.7 to 19.2 GB** | **12.4 to 13.9 GB** |
  | Cold: `prov.dat` 16, `docs.tab` 3.8, `merkle.nodes` 4, `merkle.pos` 3.8, dictionary and names about 3 | about 31 GB | less with packed provenance |

- Why: the paper's single figure mixed hot and cold data and omitted files.
- Interacts: gaps 1, 9, 36, 41.

**Gap 11. Time units undefined.**
- Resolution: B.3, D14.
- Why: day granularity fits u16 deltas for 179 years around a segment epoch and matches every source in Setu-Public.
- Interacts: gap 1; intraday facts are out of scope (Part G).

### D.2 Compiler (gaps 12–20)

**Gap 12. Cross-hardware determinism of float inference.**
- Resolution: D5. Two stages.
  - **Stage A** (may use floats): PDF text extraction, POS tagging, lemmatisation, dependency parsing, embeddings. Runs on a pinned reference platform profile (CPU architecture, ONNX Runtime build, one intra-op thread, fixed graph-optimisation level). Outputs are stored in content-addressed caches keyed by (input hash, model hash, runtime profile hash). Cache hashes are build inputs.
  - **Stage B** (S2 and S4 to S8, merge, materialise, compact): integer arithmetic and total orders only. No floats, no hash-map iteration at output boundaries, no thread-order dependence. Community detection uses integer edge weights and integer comparisons with a fixed visit order and EntityKey tie-breaks.
  - A rebuild from the archived Stage A caches is bit-identical on any hardware. A rebuild from raw documents is bit-identical on the reference profile. On other hardware the builder reports Stage A divergences instead of silently producing a different segment.
  - Seed indices (Tantivy, ANN) are hashed and recorded but are outside the guarantee.
- Why: gives an auditor an exact rebuild path without requiring a hand-written integer parser.
- Interacts: gaps 2, 13, 16, 19; purge must also delete cache entries (gap 37).

**Gap 13. No parser, tagger or lemmatiser named.**
- Resolution: S1 is split into S1a sentence split, S1b tokenise, S1c POS tag, S1d lemmatise; S3 parses. Requirements:
  - Dependency labels and POS tags are Universal Dependencies v2. The pattern DSL (gap 14) is written against that inventory.
  - Tokeniser and sentence splitter are rule-based, versioned, pure Stage B code.
  - Tagger and parser are transition-based models exported to ONNX and run in Stage A.
  - Lemmatiser is a deterministic dictionary plus suffix rules keyed by (form, POS).
  - Selection is the Phase 2 spike: candidates are scored on labelled attachment score on a held-out sample of filings, sentences per core-second, and Stage A divergence rate across two machines. The chosen model's hash, training data and licence are recorded in an ADR.
  - Parse failure or timeout on a sentence yields no rows from that sentence and a counter; it never aborts the build.
- Why: fixing the label inventory lets rules be written before the model is chosen; the cache boundary lets the model be replaced later.
- Interacts: gaps 12, 14; training-data and model licences are a check for you (Part G).

**Gap 14. No grammar for the pattern DSL or the intent expression.**
- Resolution:

  Intent path expression (over predicates):
  ```
  expr   := seq ('|' seq)*
  seq    := step ('/' step)*
  step   := atom quant?
  atom   := PRED | '^' PRED | '*' | '(' expr ')'
  quant  := '?' | '*' | '+' | '{' INT ',' INT '}'
  ```
  `^p` walks `p` backwards (reverse CSR). `*` as an atom is any permitted predicate. Unbounded quantifiers are bounded by `K`. Literal edges may only be the last step. The expression compiles to a DFA over (predicate, direction); the DFA state is part of the path. The paper's Q1 pattern is written `controls+/(acquired)?`.

  Extraction rule (over a dependency tree):
  ```
  rule    := 'relation' REL 'priority' INT ':' ARG (hop node)* hop ARG
  event   := 'event' CLASS 'priority' INT ':' 'trigger' tok role+
  role    := ('required'|'optional') ROLE ':' (hop node)* hop ARGCLASS
  hop     := ('<' | '>') LABEL ('|' LABEL)*
  node    := tok
  tok     := '[' cons (',' cons)* ']'
  cons    := ('lemma'|'pos'|'lower') ('='|'!=') VALUE ('|' VALUE)*
  ARG     := 'SUBJ' | 'OBJ'
  ```
  `<label` moves from a token to its head along `label`; `>label` moves to a dependent. A relation rule matches the unique tree path between the two mention heads. An event rule matches from a trigger token to each role filler; the event is emitted only if every required role is filled. All matches are emitted; conflicts on the same mention pair are resolved by (priority descending, rule id ascending).
  A third rule type, `definition TERM_PATTERN -> ROLE`, matches defined-term syntax in contracts (gap 17).
- Why: the smallest grammars that express every example in the paper.
- Interacts: gaps 13, 15, 17, 33.

**Gap 15. Ontology sketch is not valid LinkML.**
- Resolution: relations are LinkML slots with `domain`, `range` (or `any_of`), `inverse`. Setu-specific properties go in `annotations` under a `setu:` prefix: `setu:temporal`, `setu:qualifiers`, `setu:via_event`, `setu:identity_slots`, `setu:public`, `setu:rules`, `setu:render`, `setu:claim_templates`, `setu:class_id`, `setu:pred_id`. The LinkML metamodel version is pinned; `setu-ontology` validates against it and then against Setu's own linter (B.9).
- Why: keeps the files loadable by standard LinkML tooling.
- Interacts: gaps 14, 33; the exact LinkML keys must be checked against the pinned metamodel when the IR RFC is written.

**Gap 16. Document ingestion unspecified.**
- Resolution: `setu-ingest` produces a `NormalisedDoc`: NFC UTF-8 text, a block tree (section, heading, paragraph, list item, table, row, cell) with byte spans, and a normalisation map from normalised offsets to raw byte ranges.
  - Front-ends in v1: HTML (EDGAR filings, press releases, SR letters), XML (eCFR, NIC), JSON (EDGAR APIs, Federal Register API), CSV (NIC, FR Y-9C).
  - The normaliser is a dependency-free crate (`setu-norm`), pure Stage B, versioned, shared with the offline verifier.
  - Tables: the ontology declares table mappings (header pattern → slot, row key → entity). Mapped tables yield rows with `method = table`; provenance is the cell span.
  - PDF (D10): only where no other format exists. Text extraction is Stage A with an archived output.
  - Unreadable or oversized documents are recorded with a reason and skipped.
- Why: one document model for all sources; verifiers need the same normaliser.
- Interacts: gaps 12, 35, Q2 (stress-test tables may need the PDF path).

**Gap 17. Rule extraction from credit agreements is optimistic.**
- Resolution (D11): v1 extracts `CreditFacility` events only from the preamble, the definitions section (`definition` rules such as "“Administrative Agent” means …") and signature blocks. Required roles: borrower and administrative agent. Lenders, guarantors, amount and maturity are optional roles. Unparsed schedules produce a Tier 1 gap naming the missing role. Q4 gate: precision ≥ 0.90 on the two required roles; optional roles are reported, not gated.
- Why: these parts of a credit agreement are formulaic; schedules and annexes are not.
- Interacts: gap 14, soft segments (§11.10) as a later recall lever.

**Gap 18. Throughput figures inconsistent.**
- Resolution: the normative unit is **core-seconds per million tokens**, reported separately for Stage A and Stage B. The "2,000 docs/s" headline is not a gate. A sizing figure for filings is set only after the Phase 2 measurement.
- Why: documents differ in length by orders of magnitude between corpora.
- Interacts: gap 13.

**Gap 19. Lake tier role and direction.**
- Resolution (D13): flow is raw store → Stage A caches → **canonical row tables** (the S7 output) → segment materialiser → segments. The lake holds the canonical rows and is the source of truth; segments are derived. v1 lake format: Parquet files plus a content-addressed table manifest, behind an `EdgeLake` trait. The materialiser sorts rows itself, so segment bytes do not depend on Parquet layout.
- Why: matches Figure 12.1 and gives one rebuild path.
- Interacts: gaps 12, 20.

**Gap 20. No crate owns ingestion, orchestration or calibration.**
- Resolution: added crates: `setu-norm` (normaliser, no dependencies), `setu-ingest` (fetchers, rate limiter, raw store, front-ends), `setu-build` (Stage A caches, shard scheduling, merge, lake writer, materialiser, compactor, committer), `setu-calib` (calibration store, LTT, drift statistics), `setu-synth` (synthetic graphs and labels), `setu-server` (gateway and query roles).
  Dependency rule: `setu-cert` and `setu-norm` depend on no other Setu crate. `setu-segment` depends on `setu-cert`. Nothing below `setu-server` depends on `setu-mcp` or `setu-flight`.
- Why: every stage in the paper now has an owner.
- Interacts: gaps 22, 41.

### D.3 Retrieval and transport (gaps 21–25)

**Gap 21. Handles are stateful in a stateless tier.**
- Resolution: a handle is `h:<kind>:<base64url(payload ‖ mac)>`. Payload: kind, `gen`, `id_epoch`, `entitlement_hash`, expiry, MAC key id, and either the content itself (seed handle: EntityKey) or the digest of a **canonical request record** (path sets, certificates).
  - The MAC is keyed BLAKE3 with a key shared by gateway replicas.
  - Result objects are cached under the request digest. On a cache miss, any replica recomputes from the request record, which is stored alongside or embedded if under 2 KB.
  - Recomputation requires deterministic traversal: fixed-point scoring (gap 23), total tie-break order (score, then path as a sequence of `fact_id`s), and the cost model's chosen `B`, `K` recorded in the request record.
  - Default TTL 15 minutes. Validation failures map to `HANDLE_EXPIRED`, `HANDLE_STALE`, `GEN_GONE`.
- Why: no shared mutable store is required for correctness, only for speed.
- Interacts: gaps 7, 23, 25, B.4 (generation retention).

**Gap 22. Crate and component names disagree.**
- Resolution: B.10 and gap 20. `setu-server` is the binary; gateway and query are roles.
- Why: one name per thing.
- Interacts: gap 20.

**Gap 23. Scoring inputs undefined.**
- Resolution:
  - Scores are i32 fixed-point log values in units of 1/1024 nat, from integer lookup tables. No floats in traversal.
  - Entropy weight is renamed **η** (λ is reserved for ladder thresholds).
  - `s_sem`: with embeddings, integer dot product of int8 vectors mapped through a 256-entry table to log((1 + cos)/2), floored at log 0.001. Without embeddings (v1 default), 0 for predicates named by the intent and a configured penalty otherwise.
  - `ρ`: a table in the calibration snapshot indexed by (method, certainty, coreference flag, min(visible independent supports, 3)), holding smoothed precision from the gold set. Before a gold set exists, a conservative fixed table.
  - Defaults `β = 0.5`, `η = 0.1`, `γ = 0.5`; tuned on a dev set; values are part of `config_hash`.
  - The embedding model, when added, is a Stage A artifact chosen by an ADR.
- Why: integer scoring makes traversal reproducible across replicas.
- Interacts: gaps 12, 21, 28, 33.

**Gap 24. MCP transport version.**
- Resolution: implement stdio first, then the HTTP transport defined by the MCP specification revision current at implementation time. The protocol revision string is pinned in config and returned by `setu.schema`. Tool names and schemas are versioned independently of the transport.
- Why: transport details have changed between MCP revisions; I have not verified the current one.
- Interacts: Part G (verify the current spec).

**Gap 25. Authentication unspecified.**
- Resolution: team profile uses OIDC bearer JWTs validated against a configured issuer (signature, issuer, audience, expiry, clock skew ≤ 60 s). Claims used: `sub`, `groups`. Solo profile uses a static token file mapping tokens to group sets. One tenant per deployment in v1; a second tenant is a second deployment with its own generations and keys. Flight uses the same bearer in its handshake plus the ticket MAC.
- Why: standard, and keeps identity out of Setu's own code.
- Interacts: B.6, gap 21.

### D.4 Assurance and security (gaps 26–38)

**Gap 26. Entitlements defined on edges only.**
- Resolution: B.6 node visibility via `aclset`. Tantivy documents carry the aclset id as a fast field and are filtered by the session's visible-aclset bitset during collection. ANN search uses a predicate callback on the same bitset. Name lookups return a node only if it is visible. Lexicon entries flagged `setu:public` make their entity public.
- Why: grounding operates on nodes, so nodes need a visibility rule derived from rows.
- Interacts: gaps 4, 5, 27; relabelling patches `aclset` (B.6).

**Gap 27. Union policy leaks through provenance.**
- Resolution: D7 and D8. Visibility is per row. Support counts, clusters, ρ and spans for caller `u` use only rows `u` can see. The "strict" policy is removed.
- Why: per-row visibility is the only version in which every derived quantity is a function of the visible projection.
- Interacts: gaps 9, 26, 28, E.2.

**Gap 28. Timing defences conflict with latency goals.**
- Resolution: B.7. Budgets count visible rows. Barrier partitioning keeps rows behind missing barriers out of the scan entirely. `isolation = strict` adds fixed release deadlines and an `mlock`ed hot set; `isolation = standard` (single-class deployments such as Setu-Public) adds neither. Latency SLOs are stated on compute time; under strict isolation the client-visible time is the deadline. Early stopping by the cost model is allowed because it depends only on visible data.
- Why: output non-interference is exact; the timing channel is reduced to within-barrier group differences and bounded by the deadline.
- Interacts: gaps 26, 27; residual channels are listed in E.3.

**Gap 29. How LTT and adaptive conformal inference compose.**
- Resolution: LTT thresholds are the guarantee and are fixed for a calibration version. The martingale gates the state. Adaptive conformal inference is **never applied** to thresholds while ACTIVE; it runs in shadow and is reported as a metric. In DEGRADED it steers the fallback thresholds, and no guarantee is claimed.
- Why: adjusting thresholds online would void the finite-sample statement.
- Interacts: gaps 30, 31.

**Gap 30. Guarantee-state inconsistencies.**
- Resolution:

  | State | Entered when | Thresholds | Tiers allowed | `certified` |
  |---|---|---|---|---|
  | SUSPENDED | New stratum; or DEGRADED with no usable calibration after the window | None | 1 and 2 only. Tier 1 lists claims that pass structural, assertion and entailment checks at fixed configured cut-offs, marked `uncalibrated`. | false |
  | DEGRADED | Drift alarm; calibration older than its maximum age; thresholds borrowed from a parent stratum; registry snapshot stale | LTT on the last valid calibration at `α/4`; if nothing is accepted, no Tier 0 | 0, 1, 2 | false |
  | ACTIVE | Calibration set ≥ `n_min`, LTT thresholds published, no alarm | LTT at `α` | 0, 1, 2 | true for Tier 0 |

  A new internal stratum that borrows a parent's thresholds starts DEGRADED, which reconciles §12.4 with Figure 9.2.
- Why: each state now has one defined behaviour.
- Interacts: gaps 29, 31, 32, 34.

**Gap 31. Drift monitoring needs labels.**
- Resolution: two monitors per stratum.
  - Label-free: each live query's `S(q)` is ranked among the calibration scores to give a conformal p-value; a power martingale over these raises the alarm at `1/δ_alarm` (default `δ_alarm = 0.01`). Needs no labels and reacts within the stream.
  - Labelled: a uniform random sample of Tier 0 and Tier 1 responses (default 2%, at least 20 per week per stratum) goes to a labelling queue; a sequential test on observed error raises the same alarm.
  - If no labelled outcomes arrive, a calibration older than `calibration_max_age` (default 90 days) moves the stratum to DEGRADED.
- Why: gives immediate detection without labels and keeps an honest expiry when nobody is labelling.
- Interacts: gaps 29, 30; labelling capacity is a question for you (Part G).

**Gap 32. Calibration strata multiply.**
- Resolution: stratum key = (domain, query class, method mix, calibration tier). Calibration tiers are a small configured set (default one; at most three), each defined by a baseline class set (B.7). A stratum with fewer than `n_min` labelled queries pools into its parent and is flagged `pooled`. `n_min` defaults to 500; the hard floor is the smallest `n` for which LTT can accept anything, `n ≥ ln δ / ln(1 − α)`.
- Why: bounds labelling cost while keeping the per-tier rule of ADR-10.
- Interacts: gaps 28, 30; limitation in E.3 (callers who see more than their tier's baseline).

**Gap 33. Assurance steps named but not specified.**
- Resolution:
  - **Claims (D12):** `setu.verify` takes the draft plus `claims[]`, each `{text, subject, predicate, object, paths[]}` using handles. The server splits the draft with the S1a sentence splitter. A sentence not covered by a supplied claim is *unbound*. Unbound sentences matching a configured non-factual list (connectives, hedges) are ignored; any other unbound sentence blocks Tier 0 and is removed at Tier 1.
  - **Alignment:** a path supports a claim iff its endpoints equal the claim's subject and object after resolution and its predicate sequence matches one of the predicate's `setu:claim_templates` (path expressions in the gap 14 grammar).
  - **Rendering:** each row is rendered by its predicate's `setu:render` template, with fixed modifiers for assertion status.
  - **Entailment:** a pinned cross-encoder run through ONNX Runtime; output quantised to 0–255; model hash in the certificate. Rows with `method = structured` skip entailment.
  - **`pₑ`:** lookup in a monotone table in the calibration snapshot indexed by (entailment bucket of 10, ρ bucket); structured rows use ρ.
  - **Evidence clusters:** among the visible supporting documents of a claim, two are in one cluster if they share `source_id`, or their 32-byte sketches (integer MinHash over 5-token shingles) agree in at least a configured number of positions, or they are the same document. Rows from the same sentence by the same rule are one item. Union-find gives clusters.
  - **Group support** = 1 − Π over clusters (1 − max `pₑ`). **Path support** = minimum over hops. **Claim support** `S(c)` = 1 − Π over path clusters (1 − max path support), where two paths share a cluster if they share a row or their weakest hops share an evidence cluster. **`S(q)`** = minimum `S(c)` over bound claims.
  - Products are computed in fixed point.
- Why: every "e.g." in §9 becomes one rule; the minimum is the conservative choice and needs no tuning.
- Interacts: gaps 14, 15, 23, 27, 35; the entailment model choice is a Phase 5 ADR.

**Gap 34. Joint risk easily misread.**
- Resolution: every Tier 0 response carries a fixed `guarantee_text`: "Among all questions in this category, at most α are answered at this tier with an unsupported claim (confidence 1 − δ). This is not a statement about this answer." Consumers MUST show it or nothing; they MUST NOT show "certified" unless `certified = true`. The registry also publishes, per stratum, the Tier 0 rate and the observed error rate among Tier 0 answers on the calibration set, labelled as estimates.
- Why: the joint bound alone can be met by rarely answering.
- Interacts: gap 30.

**Gap 35. Certificate scope and signing throughput.**
- Resolution:
  - The **certificate** is self-contained: per cited row its core fields, salt and inclusion proof; per segment its `segment_id`, Merkle root and build signature; the generation manifest hash and signature; query and claim text hashes; span hashes computed at issue time; tier, thresholds, stratum, calibration hash, state; the gateway signature and its key certificate.
  - A **disclosure bundle** (query text, claim text, span text) is stored in the audit store and linked by hash.
  - Verification levels: **L1** signatures and inclusion proofs (certificate and public keys only). **L2** adds re-hashing bundle text. **L3** adds re-normalising source documents with `setu-norm` and checking each span.
  - Gateway signing uses an in-memory Ed25519 key certified by the build root key for at most 24 hours; the delegation certificate is embedded. The root key is used once a day and once per build.
  - "Not tombstoned as of `g`" is asserted by the gateway signature and the signed generation manifest, not by an inclusion proof. The verifier reports it as `asserted`.
- Why: no archive or live system is needed to verify; HSM load is constant.
- Interacts: gaps 7, 9, 16, 36, 37.

**Gap 36. BLAKE3 tree mode needs a custom proof format.**
- Resolution: C.6. An explicit RFC 6962-shaped tree with BLAKE3 as the hash, chunked leaves, domain-separated contexts.
- Why: a standard, easily re-implemented construction.
- Interacts: gap 35, E.1 (leaf order and blinding).

**Gap 37. Legal deletion versus retention.**
- Resolution: B.5 purge. Purge wins over history and retention. Certificates that cite purged rows still verify at L1 (they are self-contained); L2 and L3 report `source purged` on presentation of the signed purge record. Generations that contained purged rows are no longer rebuildable bit for bit; the generation log records this.
- Why: a deletion obligation cannot be subordinate to an audit convenience.
- Interacts: gaps 1, 12, 35; the retention period itself is a legal decision (Part G).

**Gap 38. Public data has no entitlements.**
- Resolution: `setu-synth` assigns deterministic synthetic labels to Setu-Public documents (for example a reader group from a hash of the filer id, a barrier tag on one form type) under a fixed seed. The twin-world test (B.7) runs on these in CI from Phase 4. Real-label testing remains an internal-pilot task.
- Why: makes G6 testable before any internal data exists.
- Interacts: gaps 26–28, 41.

### D.5 Plan, scope and facts (gaps 39–45)

**Gap 39. Team assumption.**
- What must be checked: who is building, and how many hours per week. By: you.
- Design default (D2): solo profile. Operational sections of the paper (§16 SLOs, multi-region, RACI) are deferred until there is a deployment to operate.

**Gap 40. Compaction scheduled twice.**
- Resolution: history-preserving compaction (B.5) with a single merge policy is built in Phase 3, because as-known-at correctness depends on it. Tiered policies, scheduling and the forced purge deadline are Phase 6.
- Why: correctness first, tuning later.
- Interacts: gap 1.

**Gap 41. M2 needs a synthetic billion-row graph.**
- Resolution: `setu-synth` generates canonical row tables from a parameter file: entity count, class mix, per-predicate degree distributions, valid-time spread, generation count, ACL class mix, candidate-set rate, supports per fact. All randomness comes from one seeded integer generator; the parameter file hash is the corpus id. Output goes through the normal materialiser.
- Why: exercises the real writer and reader at scale.
- Interacts: gaps 10, 38.

**Gap 42. Two evaluation corpora.**
- Resolution (D6): Setu-Public plus synthetic. PubMed and SemMedDB baselines are dropped from the v1 gates.
- Why: one ontology and one gold set is already the critical path.
- Interacts: gap 18.

**Gap 43. Figure 6.3 versus the Q2 text.**
- Resolution: under B.2 the example reads: row e₁ (the buffer requirement, open-ended) is unchanged; row e₂ (the Board action event and its `maintains` edge) is born in the later generation. If the figure's tombstone is wanted, it should illustrate closing an open-ended requirement: tombstone the open row, insert a closed one. The bitemporal test suite contains both cases.
- Why: the two cases have different row histories and both need tests.
- Interacts: gap 1.

**Gap 44. Facts not verified.**
- What must be checked, against primary sources: the Federal Reserve stress-test dates and Board action used in Q2; the Kuzu archive notice; the Ex parte Desjardins status; each cited paper and its venue; SEC fair-access limits; the current MCP transport; the licence of any parser training data or model. By: you for sources, patent counsel for the legal items.
- I have not verified any of these and the design does not depend on them.

**Gap 45. Legal preconditions.**
- What must be checked: provisional filing status; written ownership of the invention; whether a benchmark derived from EDGAR filings may be redistributed; retention periods; whether the departures in Part F affect draft claims. By: patent counsel, your employer or institution where relevant, and you.

---

## Part E. Consistency pass

### E.1 Cross-checks

| Check | Result |
|---|---|
| Segment format ↔ as-known-at | `born_gen` is per row and in the leaf; `died_gen` is in a signed sidecar. One segment set answers all `g ≥ H`. |
| As-known-at ↔ compaction | Rows are atomic; compaction never merges or edits rows, so history cannot be lost except by the explicit horizon or purge. |
| Compaction ↔ certificates | Certificates are self-contained; `fact_id` is invariant under compaction; no remap table. |
| Compaction ↔ entitlements | ACL overrides are folded into `acl_class`, which is not in the leaf, so `fact_id`s and roots of unaffected rows are stable; `aclset` is recomputed for touched nodes. |
| Entitlements ↔ certificates | A certificate reveals only rows visible to its requester. Sibling leaves are blinded. Positions are in hash order. |
| Entitlements ↔ DER | Only visible members are resolved or recorded; `CsetKey` is blinded. |
| DER ↔ segment format | Candidate sets are first-class row owners; their ids are global, so compaction and deltas need no special case. |
| DER ↔ as-known-at | A lexicon change produces a different candidate set and therefore new rows; old rows are tombstoned. The resolution cache is keyed by `g`. |
| Entitlements ↔ as-known-at | Current labels always apply. `aclset` covers all non-purged rows, so nodes that only have historical visible rows remain groundable. |
| Determinism ↔ entitlements | The blind key is a build input (by id). Same key ⇒ same bytes. |
| Handles ↔ generations | Handles carry `gen` and `id_epoch`; generations are retained for the handle TTL. |

### E.2 New holes created by the fixes, and their closures

| # | New hole | Closure |
|---|---|---|
| N1 | A Merkle tree in row order would leak hidden-row counts through proof positions (difference of two visible positions minus visible rows between). | Leaves are sorted by hash; `merkle.pos` maps rows to positions (C.6). |
| N2 | Sibling leaves and candidate-set digests are low-entropy and could be confirmed by guessing hidden content. | Per-row salt and `CsetKey` derived from a deployment blind key (C.6, B.1). |
| N3 | The blind key makes multi-class segments non-reproducible by outsiders. | Public deployments use the zero key. Others reproduce inside the trust boundary. Stated in Part G. |
| N4 | Exposing eids or NodeRefs would leak graph order. | External ids are `EntityKey` and `fact_id` only (B.1). Flight schemas change accordingly (Part F). |
| N5 | The "strict" visibility policy reveals that a restricted document also states a fact the caller can read elsewhere. | Policy removed (D8). |
| N6 | Document near-duplicate clustering over all documents lets hidden documents bridge visible ones. | Clusters are computed at verify time over visible evidence only (gap 33). |
| N7 | Class-level scoring statistics computed over the whole graph depend on hidden rows. | Computed per calibration tier over its baseline projection (B.7). |
| N8 | Scan time of a predicate run grows with hidden rows in it. | Barrier partitioning removes barrier-hidden rows from the scan; strict isolation pads the remainder (B.6, B.7). |
| N9 | Offline span verification needs the server's normaliser. | `setu-norm` is a dependency-free crate shared with the verifier; three verification levels (gap 35). |
| N10 | Recomputable handles need bit-reproducible traversal. | Fixed-point scoring and total tie-break order (gaps 21, 23). |
| N11 | Rows compiled under an old ontology could be pruned by a newer schema's reach table. | Append-only ids and cumulative permissions (B.9). |
| N12 | Delta builds make bytes depend on build history, which seems to contradict G1. | G1 is restated: a build is a pure function of (parent generation, inputs). Across histories, the set of `fact_core_hash` values MUST be equal for equal corpora; a CI check compares a from-scratch build with an incremental one. |
| N13 | One row per support increases row count and hub scan length. | Reverse entries are per group; scans are capped per run (`hub_scan_cap`, deterministic prefix in canonical order); budgets are in rows. Measured in Phase 3. |
| N14 | Purge breaks rebuildability and L3 verification of old certificates. | Signed purge records; the verifier reports `source purged`; the generation log records non-rebuildable generations (gap 37). |
| N15 | Stage A caches and the audit bundle hold document text outside segments. | They inherit the document's label, are covered by purge, and are never served directly. |
| N16 | A relabel could leave a session using a stale `class_visible` table. | The table is per (session, generation); `entitlement_hash` includes the policy table hash, so old handles fail with `HANDLE_STALE`. |
| N17 | `died_gen` is not covered by an inclusion proof. | Documented: reported as `asserted` at L1; covered by the signed generation manifest (gap 35). |
| N18 | Two builders could commit different children of one generation. | Single-writer commit with a parent check (B.4). |

### E.3 Residual limitations (documented, not holes in the spec)

- **Timing under `isolation = standard`** is not padded. Use it only for single-class deployments.
- **Within a barrier family**, scan time still varies with rows hidden by reader group; strict isolation bounds this by the deadline, and overruns are counted.
- **CPU cache and scheduler side channels** between co-located sessions are out of scope.
- **Callers who see more than their calibration tier's baseline** get thresholds calibrated on the baseline; the guarantee formally covers the baseline view. The drift monitor per tier is the safeguard.
- **Seed indices** are not bit-reproducible; their hashes are recorded.
- **Locality** degrades for entities appended after the base build until a new epoch.
- **Compressed adjacency** (format v1.1) is specified only as requirements.
- **Multi-tenant serving and partitioning beyond 5B rows** are not designed.
- **Certificates prove provenance and integrity, not truth** (as the paper says).

---

## Part F. Departures from the white paper

Patent counsel should see this list: the disclosure may need to describe both the paper's embodiment and this one.

| Paper | This design | Section |
|---|---|---|
| Edge with a provenance list | One row per support record | B.2 |
| Roaring entitlement masks per group, composite mask per caller | Per-row ACL class code; per-session class bitset | B.6 |
| Union **or** strict visibility policy | Per-row visibility only | D8 |
| `masks.roar` and tombstones inside the segment | Generation sidecars | B.4 |
| Transaction time once per segment | Per-row `born_gen` in compacted segments | B.3 |
| eid remap tables on compaction | None; `fact_id` is stable | B.5 |
| Leaf includes eid; tree in eid order; BLAKE3 tree mode | Leaf excludes eid, includes `born_gen`; blinded; tree in hash order; explicit construction | C.6 |
| Node ids locality-ordered and rebuilt at compaction | Stable within an epoch | gap 6 |
| Row order (pred, valid_from, dst) | (pred, dst, vf, vt, …) | B.2 |
| f16 edge weight | Dropped | gap 10 |
| Embeddings and ANN links inside the segment | Generation-level index artifacts | B.4 |
| Flight schemas expose `node_id`, `eid` | Expose `EntityKey`, `fact_id` | B.1 |
| Bit-identical on any hardware | Two-stage rule | D5 |
| `setu.verify(draft, path handles)` | Adds required claim bindings | D12 |
| Adaptive conformal inference adjusts thresholds between recalibrations | Shadow only while ACTIVE | gap 29 |
| Path support product or minimum; `S(q)` "e.g." minimum | Minimum, fixed | gap 33 |
| 14 crates | 20 crates | gap 20 |

---

## Part G. Remaining open items

Only items that cannot be closed without you or a third party.

1. **Approve or change defaults D1 to D14** (Part A).
2. **Repo and filing status:** is the GitHub remote private; has a provisional been filed; is ownership confirmed in writing (gaps 39, 45).
3. **Counsel review of Part F** against the draft claim families.
4. **Fact checks in gap 44**, including the current MCP transport and the licences of parser training data and candidate models.
5. **Labelling capacity:** who labels gold sentences, calibration questions and the drift audit sample, and how many hours per week. Without a labeller, every stratum stays DEGRADED or SUSPENDED by design.
6. **Blind key custody (D9):** acceptable that multi-class segments can only be rebuilt bit for bit by holders of the key?
7. **Retention and horizon:** the certificate retention period, the history horizon, and the purge deadline are legal or policy values.
8. **Calibration tiers for an internal deployment:** how many, and their baseline class sets. Not needed for Setu-Public.
9. **Whether intraday valid time is ever needed** (D14).
10. **Reference platform profile for Stage A:** which machine class you will pin.
11. **Approve the domain-pack format (D15)** and the choice of the second, unrelated pack for the Phase 2 gate (H.6).
12. **WASM runtime choice:** the runtime must offer deterministic fuel metering and let the host supply every import; which one meets this must be verified at implementation time.

---

## Part H. Domain-agnostic core and domain packs

Added requirement from the author: Setu is a generic system. SEC and Federal Reserve data is the pilot, not the product. Default D15 (the pack format) is **recommended, pending author approval**.

### H.1 Normative rule

1. **Core crates contain no domain knowledge.** The core is: IR and ontology compiler, lexicon, parse, extract, normaliser, ingest host, build, segment, store, index, traverse, authz, assure, calibration engine, certificates, transport, server, CLI, synthetic generator. None of them may name a domain class, predicate, source, identifier scheme, label, stratum or rule.
2. **Everything domain-specific lives in a domain pack** (H.2): ontology, lexicon, extraction rules, table and structured-source mappings, source fetch policies, adapters, render and claim templates, gold sets, calibration strata and thresholds configuration, synthetic profiles, pack tests.
3. **Language resources are a pack too.** Sentence-splitter and tokeniser rule tables, the assertion-trigger lexicon, the lemma dictionary and the tagger and parser models form a *language pack*, which a domain pack depends on.
4. **Enforcement.**
   - Core unit and integration tests run only against a small synthetic "toy" pack that lives in the test tree.
   - CI fails if any identifier from a shipped pack's vocabulary appears in a core crate's source (a generated deny-list check).
   - **Second-pack gate:** an unrelated pack must compile and answer a query with zero changes to core crates (H.6).
5. **What stays generic in the core:** the row model, `method` values, assertion bits, the label model (`any_of`, `all_of`), typed values, the rule and intent grammars, format front-ends (HTML, XML, JSON, CSV, plain text), the three-tier ladder and its state machine.

### H.2 Pack layout and formats

A pack is a directory. Every file is data unless it is under `adapters/`.

| Path | Content | Format | Why this format |
|---|---|---|---|
| `pack.toml` | Manifest (H.3) | TOML | Typed, comment-friendly, no implicit type coercion |
| `pack.lock` | Hash of every file; generated by `setu pack lock` | TOML | Reviewable in a diff |
| `ids.lock` | Append-only assignment of class, predicate, qualifier, rule and source ids | TOML | Keeps ids stable across pack versions (B.9) |
| `ontology/*.yaml` | Classes and relations | LinkML YAML with `setu:` annotations (gap 15) | Standard tooling; OWL and SKOS are imported by converting to LinkML when the pack is authored, not at build time |
| `lexicon/*.tsv` | Surface form, entity IRI, class, priority, case policy, public flag | TSV, UTF-8 NFC, sorted | Millions of lines; streamable and diffable |
| `rules/*.rules` | Relation, event and definition rules | The rule grammar of gap 14 | One grammar for every domain |
| `tables/*.toml` | Table mappings: header pattern → slot, row key → entity | TOML | Declarative |
| `sources/*.toml` | Structured-source mappings and fetch policy (H.4) | TOML | Declarative |
| `adapters/*.wasm` | Optional code (H.5) | WebAssembly | Sandboxed, hashable, deterministic |
| `gold/*.jsonl` | Gold sentences and gold questions | JSON Lines | One record per line; appendable |
| `calibration/strata.toml` | Query classes, strata, calibration tiers and their baseline classes, α, δ, `n_min`, fallback cut-offs, maximum calibration age | TOML | Declarative |
| `synth/*.toml` | Synthetic-graph profiles and synthetic access labels | TOML | Used by `setu-synth` |
| `tests/*.toml` | Fixture documents → expected rows; queries → expected paths and tiers | TOML + fixture files | Pack self-test |

Render templates and claim templates are annotations in the ontology files.

### H.3 Manifest, identity and provenance

`pack.toml` fields:

| Field | Meaning |
|---|---|
| `name`, `version` | Pack name and semantic version |
| `kind` | `domain` or `language` |
| `pack_format` | Integer version of this spec. The core states the range it supports and refuses others. |
| `iri_namespace` | Prefix every entity IRI minted by the pack must carry |
| `depends` | Other packs by name, version and `pack_hash` (a language pack; optionally a reference-layer pack to link to) |
| `adapters` | Per adapter: name, kind (`source` or `normaliser`), file, ABI version, fuel limit, memory limit |
| `builtin_adapters` | First-party Rust adapters used, as `name@version` |
| `licence`, `data_licences` | Declared licences of the pack and of its sources |

- **`pack_hash`** = BLAKE3-derive-key(`"setu.v1.pack"`, canonical CBOR of the manifest fields and the sorted list of (relative path, file BLAKE3) from `pack.lock`). Dependencies are included by their `pack_hash`, so the hash covers the whole closure.
- **Into segment provenance:** `manifest.core.cbor` gains `packs`: a sorted list of (`name`, `version`, `pack_hash`). `build_id` includes the same list. `ontology_ir_hash` is derived from the pack and stays as a convenience. A segment is built from one domain pack and its dependencies.
- **Into certificates:** each cited segment entry carries its `packs` list; the certificate also carries the `pack_hash` under which render and claim templates and the calibration strata were read. An auditor can therefore name the exact ontology, rules and adapters behind an answer.
- **Into calibration:** every calibration snapshot records the `pack_hash` it was labelled under. A snapshot is valid only for pack versions that leave the stratum's rules and templates unchanged; otherwise the stratum becomes DEGRADED.
- **Id space:** class, predicate, qualifier and rule ids are allocated per deployment, append-only, in a deployment registry seeded from each pack's `ids.lock`. Names are namespaced by pack. Ids are never reused.

**Versioning and compatibility**

| Change | Version bump | Effect |
|---|---|---|
| Lexicon or rule additions; new gold or tests | Patch | New `pack_hash`; affected documents recompiled as a delta |
| New classes, predicates, sources, strata | Minor | Same, plus appended ids |
| Change to IRI templates, identity slots or a predicate's meaning | Major | New `id_epoch` and full rebuild |
| Removal | Not allowed | Items are deprecated, never removed (B.9) |

### H.4 Structured-source mappings and fetch policy

A `sources/*.toml` entry declares, with no code:

- `source_id`, trust level, default label rule (how `any_of` and `all_of` are derived from a record or from a constant).
- **Fetch policy:** base locations, request rate ceiling, client identification string template, back-off rule, snapshot cadence. The core's fetcher enforces the policy; the pack supplies the numbers. (The SEC fair-access limits of §12.3.1 become one such policy.)
- **Record selection:** format (CSV, JSON, XML, HTML) and a selector for records.
- **Mapping:** for each emitted row: source entity (IRI template over fields), predicate, destination (IRI template, literal with type, or lookup through a declared crosswalk), valid-time fields and their date format, qualifiers, and the rule id.
- **Crosswalks:** identifier-to-identifier tables declared as sources, emitted as ordinary rows.
- **Cluster origin key:** which field identifies the originating source for evidence clustering (gap 33). The core knows only "origin key"; "same issuer filing" is a pack statement.

Rows from mappings have `method = structured`. Successive snapshots of a source are compared as row sets (B.2).

### H.5 Code in packs: sandboxed deterministic WASM

Code is allowed only for (a) source adapters for formats the declarative mappings cannot express and (b) custom normalisers.

- **Interface.** A module exports one pure entry point per kind. The host passes input bytes and the adapter's configuration bytes; the module returns records through a host-provided `emit` call. A source adapter emits either `NormalisedDoc` blocks or structured records for a mapping. A normaliser emits text plus an offset map.
- **Sandbox.** No WASI. The only imports are `emit` and `log`. No clock, randomness, network, filesystem, environment or threads. Fetching is done by the host under the fetch policy.
- **Determinism.**
  - `setu pack validate` rejects modules that contain floating-point instructions, thread or relaxed-SIMD features, or any import other than the two allowed.
  - Each call runs with the fuel limit and memory limit declared in the manifest. Fuel exhaustion, memory exhaustion or a trap fails that input deterministically: the document is skipped with a recorded reason, never retried with different limits.
  - The runtime and its version are part of the reference platform profile. Because modules are integer-only and metered, adapter output is Stage B (bit-identical on any hardware); outputs are still cached by (input hash, module hash).
- **Provenance.** The module hash is in `pack.lock`, hence in `pack_hash`, segment manifests and certificates.
- **First-party adapters** may be built-in Rust behind the same `SourceAdapter` and `Normaliser` traits. They are identified as `name@version` in the manifest and their versions enter `pack_hash`.
- **Verifier.** Level 3 verification of a span from a document that used a custom normaliser needs the pack's module. The verifier has an optional feature that runs it under the same limits; without it the verifier reports "custom normaliser not executed" for that span.

**`setu pack validate`** (exit status non-zero on any failure):

1. Manifest schema, `pack_format` supported, dependency hashes resolve.
2. `pack.lock` matches the files; no unlisted files.
3. Ontology loads as LinkML; Setu linter passes (every relation has domain, range, render template, claim template).
4. `ids.lock` is a superset of the previous version's and assigns every item.
5. Lexicon rows are sorted, in namespace, and produce no `EntityKey` collision.
6. Every rule, table mapping and source mapping parses and refers only to declared classes, predicates, qualifiers and sources; valid-time fields are typed.
7. Adapters pass the sandbox and determinism checks.
8. Strata refer to declared query classes and tiers.
9. Pack tests run twice and give identical rows; expected rows, paths and tiers match.

### H.6 Plan changes

- **Phase 1** still uses NIC data, delivered as the first domain pack (`setu-public`), with the core tested on the toy pack.
- **New gate, no later than the end of Phase 2:** a second, unrelated small pack compiles and answers a query with **zero changes to core crates** (verified by a diff of the core crates between the two runs). Recommended second pack: a software dependency graph built from synthetic package metadata (structured mappings only), with an optional handful of synthetic policy documents to exercise text rules. Any core change needed to pass is logged as a core defect and fixed generically.

### H.7 Gaps 46 to 53 (domain assumptions in the paper and in Parts A to G)

**Gap 46. The paper has no boundary between core and domain.** `ontologies/` and `gold/` sit in the core repository (§17.1) and WBS 5.1 lists "Ingesters (SEC, Fed, eCFR, FR)" as core work.
- Resolution: H.1 to H.3. The repository gets a `packs/` tree; `setu-ingest` is a host for adapters and mappings, with no source names.
- Why: adding a domain must not touch the core.
- Interacts: gaps 15, 16, 20.

**Gap 47. Source access rules are written into "the ingester"** (§12.3.1 SEC rate limit and User-Agent).
- Resolution: fetch policy in `sources/*.toml` (H.4).
- Interacts: gap 16.

**Gap 48. Calibration strata and query classes are domain examples treated as system structure** (§9.3; `credit/entity-linkage/tier-B/hard` in Appendix B.2).
- Resolution: strata are declared in `calibration/strata.toml`; the core knows only the stratum key shape of gap 32.
- Interacts: gaps 30 to 32.

**Gap 49. Evidence-cluster keys name domain concepts** (§9.2 "same issuer filing, same author group").
- Resolution: the core clusters by document identity, sketch similarity and a pack-declared origin key (H.4).
- Interacts: gap 33.

**Gap 50. English and one text genre are assumed** (§5.5 NegEx-style triggers, §5.7 coreference examples, the parser).
- Resolution: language pack (H.1 rule 3). The coreference policy of §5.7 stays generic; its class-label lists come from the ontology.
- Interacts: gap 13.

**Gap 51. Identifier crosswalks are described as a core feature** (§12.3.3 CIK, RSSD, LEI).
- Resolution: crosswalks are source mappings (H.4).
- Interacts: gap 8.

**Gap 52. Headline targets and goals are tied to one corpus** (§1.3 PubMed abstracts; G2 "per domain").
- Resolution: core gates are stated on the synthetic corpus and in corpus-independent units (gap 18); extraction-quality gates belong to each pack's `tests/` and `gold/`.
- Interacts: gaps 18, 42.

**Gap 53. Domain assumptions in Parts A to G of this file.**

| Where | Leak | Correction |
|---|---|---|
| D10, gap 16 | PDF deferral decided for the system | It is a decision of the Setu-Public pack. The core offers a PDF front-end slot through the adapter interface. |
| D11, gap 17 | Credit-agreement scope and the Q4 gate | Pack rules and pack tests. The `definition` rule type stays in the core grammar because it is domain-neutral. |
| Gap 16 | Front-ends listed by source | Front-ends are per format; which source uses which is in `sources/*.toml`. |
| Gap 38 | Synthetic labels derived from a filer id | Declared in the pack's `synth/` profile. |
| Gap 14, 43, examples | Predicates such as `controls` | Examples only; they are pack vocabulary. |
| Gap 33 | Non-factual sentence list for the claim splitter | Language pack. |
| First milestone | "Q1 from a signed segment" | Unchanged in content, but delivered as pack + generic core (H.6). |

### H.8 Consistency with Parts B to E

- **Determinism:** `pack_hash` is a build input, so equal packs and inputs still give equal segments. WASM adapters are Stage B by construction.
- **Entitlements:** packs supply label rules; the label model and enforcement stay in the core. A pack cannot weaken enforcement because it never sees callers.
- **Certificates:** gain pack identity; no change to proofs.
- **As-known-at and compaction:** a pack upgrade produces a delta (tombstone and insert), so answers as known before the upgrade are preserved. A compacted segment lists the union of its parents' packs.
- **Candidate sets:** come from the pack's lexicon; a lexicon change follows B.8.
- **New hole N19:** a pack could ship a malicious or non-terminating adapter. Closed by the sandbox, the instruction checks and metering (H.5), and by `pack_hash` appearing in provenance.
- **New hole N20:** two packs could mint the same entity IRI. Closed by the mandatory `iri_namespace` and the collision check; deliberate sharing goes through a declared dependency on a reference-layer pack.
