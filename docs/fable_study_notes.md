# Project Setu: study notes and build preparation brief

Source: `docs/Project_Setu_Whitepaper.docx` (RFC-SETU-2026-01, December 2026, marked "Confidential pre-filing invention disclosure").
Prepared: 2026-12-12. Read in full: all 18 sections, Appendices A to E, every table, and all 20 embedded figures.

Section references (§) point into the white paper. Items marked **[gap]** are my observations, not statements from the paper.

> **Handle before anything else.** The paper says (§15.1) it must not be published or pushed to a public repository before a patent application is filed. This repo has a GitHub remote (`origin`), and `docs/` is currently untracked. Confirm the remote is private, or keep `docs/` out of git, before the next push. The paper also asks to check whether `github.com/project-setu/setu-core` is public.

---

## 1. Purpose and problem statement

**What Setu is.** A Rust-native knowledge-graph compiler and retrieval runtime for enterprise question answering over very large document estates (reference sizing: 50M nodes, 1B directed edges, about 40M source documents). "Setu" is Sanskrit for bridge.

**The four problems it targets (§1):**

1. Building a knowledge graph with an LLM is expensive and gives a different graph on every run.
2. Pointer-chasing graph databases are slow and memory-hungry at a billion edges.
3. Agents waste context window on raw subgraphs.
4. Generators answer fluently when evidence is incomplete, which regulated firms cannot accept.

**Formal problem (§2.1).** Given a corpus, a formal ontology and a stream of questions from users with different entitlements, build and serve a graph so that every answer is (i) derived from explicit, reproducible evidence, (ii) bounded in its risk of being unsupported, (iii) restricted to what the asker may see, and (iv) fast and cheap enough for interactive agent use.

**Where it fits (§12.1).** Stable domain vocabulary, multi-document joins, facts that change over time, differing access rights, wrong answers costlier than no answer, and auditors who will ask for evidence. Target functions: credit and counterparty risk, financial crime, regulatory compliance, policy Q&A, technology dependency analysis.

**Poor fits and non-goals (§2.3, §12.1).** Open-domain extraction with no ontology; OLTP graph workloads; robustness to adversarial distribution shift (it detects shift and says so); replacing the LLM (the generator still writes prose); small corpora; programmes that cannot fund SME labelling.

**Positioning (§3).** Competes with GraphRAG, LazyGraphRAG, HippoRAG 2, LightRAG, AutoSchemaKG and SemMedDB-style rule systems. The paper concedes that LazyGraphRAG already matches vector-RAG indexing cost, so Setu must win on determinism, temporal and entitlement semantics, verifiability and stated risk.

**Claimed novel mechanisms (§1.1, §11).** The paper says most building blocks are prior art and that novelty lies in:

| # | Mechanism | Where |
|---|---|---|
| 1 | Deferred entity resolution (DER): ambiguous mentions stored as candidate sets, resolved during traversal | §5.6, §7.5 |
| 2 | Entitlement-safe calibrated refusal: all assurance outputs computed on the caller's visible projection | §10.3 |
| 3 | Correlation-corrected evidence aggregation feeding risk control | §9.2 |
| 4 | Offline-verifiable answer certificates | §9.6 |
| 5 | Drift-gated guarantee-state envelope (ACTIVE / DEGRADED / SUSPENDED) | §9.5 |
| 6 | Refusal-driven ontology co-evolution | §11.9 |
| 7 | Frontier prefetch over mmap CSR | §6.7 |
| 8 | Generation-level transaction time | §6.5 |

---

## 2. System architecture and components

### 2.1 Five planes (Figure 4.2)

Each plane depends only on the one below. Cross-cutting services: calibration registry, observability and energy, key management (HSM), audit log, entitlements.

| Plane | Contents |
|---|---|
| 5 Assurance | Claim split and verification; correlation-corrected aggregation; three-tier ladder; drift monitor and guarantee-state; signed certificates |
| 4 Transport | MCP control plane (handles, summaries); handle store (signed, TTL); Arrow Flight data plane; token budgets |
| 3 Retrieval | Seed grounding (BM25, ANN, SPARQL); intent compiler (reach tables); beam traversal with frontier prefetch; DER; multi-resolution layers |
| 2 Storage | Immutable segments with forward and reverse CSR; bitemporal columns and tombstones; Roaring masks; manifest generations; tiered compaction |
| 1 Compile | Ingest and normalise; lexical FST with candidate sets; pinned dependency parser; relation automata and assertion status; canonicalise, package, sign |

### 2.2 System context (Figure 4.1)

- **Inputs:** document stores (filings, contracts, policies); ontologies (LinkML, OWL, FIBO, MeSH); identity and entitlement labels (IdP, ACLs); lakehouse (Delta or Iceberg, pinned versions, two-way); HSM/KMS (signs roots).
- **Consumers:** LLM agents and copilots over MCP (human analysts sit behind the agents); analytical engines (DuckDB, Polars, Spark) over Arrow Flight; auditors, model-risk and examiners who verify signed certificates offline.

### 2.3 Runtime components (§4.4, Figure 4.4)

| Component | Responsibility | State |
|---|---|---|
| `setu-gateway` | AuthN, token to entitlement set, budgets, routing, handle issue and validation | Session cache of composite masks; handle store |
| `setu-index` | Seed grounding: Tantivy BM25, USearch filtered ANN, Oxigraph lookups, RRF | Read-only index files per generation |
| `setu-traverse` | Intent compilation, reach tables, beam, DER (query side), cost model | Per-query only |
| `setu-store` | Segment mapping, generation pinning, masks, prefetch, visibility | mmap views (OS page cache) |
| `setu-assure` | Claim split, NLI (ONNX Runtime), clustering, ladder, gap maps, drift statistics | Calibration snapshot per generation |
| `setu-cert` | Leaf hashing, proofs, certificate assembly, signing client | None |
| `setu-flight` | Bulk streaming (DoGet, GetFlightInfo) | None |
| Manifest service | Publish and pin generations (etcd) | Generation history |
| Calibration registry | Strata, thresholds, calibration-set hashes, guarantee-state (REST + change feed) | Versioned records |
| Audit sink | Append-only request and certificate log (Kafka/Kinesis to WORM) | Immutable log |
| Compiler (batch) | S0 to S8 pipeline, merge, signing (CLI / job spec) | Raw object store, lake |

The query tier is meant to be stateless apart from the read-only page cache.

### 2.4 Deployment (§4.3, §4.5, Figure 4.5)

- **Lake tier:** content-addressed raw object store; Delta/Iceberg tables for nodes, edges, provenance.
- **Batch compute (SLURM or Kubernetes jobs):** N compile workers per document shard, then one deterministic merge and segment writer. HSM signs the root.
- **Segment distribution:** object-storage registry keyed by root hash; etcd holds manifest generations.
- **Serving cluster per region/AZ:** L7 load balancer (mTLS) in front of query replicas, each with NVMe and a full replica of the segments; replicas sync by hash and watch etcd.
- **Security services:** HSM/KMS, IdP/entitlement service, SIEM/audit store.
- **Scale-out rule:** full replica on every node up to about 5B edges; partitioning by node-ID range is deferred and not needed for reference sizing.
- **Environments:** dev (single node, software signing key), test (pinned hardware, CI performance gates), staging (replay of audited queries), production (HSM, WORM audit).
- **Reference node profile for a query replica:** 32 to 64 vCPU, 128 to 256 GB RAM, 2 NVMe, at least 3 per region.

### 2.5 Repository layout (§17.1, Figure 17.1)

Rust workspace with 14 crates: `setu-ontology`, `setu-lexicon`, `setu-parse`, `setu-extract`, `setu-segment`, `setu-store`, `setu-index`, `setu-traverse`, `setu-assure`, `setu-cert`, `setu-flight`, `setu-mcp`, `setu-authz`, `setu-cli`; plus `ontologies/`, `gold/`, `bench/`, `docs/rfc/`.

Dependency edges read from Figure 17.1:

- `setu-lexicon` → `setu-ontology`
- `setu-extract` → `setu-lexicon`, `setu-ontology`, `setu-parse`, `setu-segment`
- `setu-segment` → `setu-cert`
- `setu-store` → `setu-segment`
- `setu-index` → `setu-store`
- `setu-traverse` → `setu-ontology`, `setu-index`, `setu-store`, `setu-authz`
- `setu-flight` → `setu-store`, `setu-authz`
- `setu-assure` → `setu-traverse`, `setu-cert`
- `setu-mcp` → `setu-traverse`, `setu-assure`
- `setu-server` → `setu-mcp`, `setu-flight`
- `setu-cli` → `setu-extract`, `setu-server`, `setu-cert`

`setu-cert` is the root with no server dependencies, so auditors can build the verifier alone (ADR-11).

### 2.6 Architecture decisions (§4.7)

| ADR | Decision | Consequence |
|---|---|---|
| 01 | Immutable segments, not an updatable graph DB | Updates via delta segments and compaction |
| 02 | Attributes stored once in forward order; reverse CSR holds (neighbour, eid) | One extra indirection on reverse traversal |
| 03 | Rows sorted by predicate with run tables; Roaring only for cross-cutting masks | Re-sort cost at compile time |
| 04 | No LLM on the primary extraction path | Lower recall on open-ended text |
| 05 | Candidate-set edges with deferred resolution | Slightly larger fan-out on ambiguous edges |
| 06 | Transaction time per generation, not per edge | Granularity equals publish cadence |
| 07 | Risk control by Learn-then-Test with joint risk | Needs labelled calibration data per stratum |
| 08 | Agents receive handles, never raw subgraphs | Second call needed for bulk data |
| 09 | Full replicas per serving node up to about 5B edges | Memory cost scales with replica count |
| 10 | Assurance outputs only on the caller's visible projection | Per-tier calibration raises labelling effort |
| 11 | Certificate verifier is a separate crate | Format changes must be versioned carefully |

---

## 3. Data flows and interfaces

### 3.1 Compile flow, S0 to S8 (§5.1, Figure 5.1)

| Stage | Output | Determinism contract |
|---|---|---|
| S0 Ingest and normalise | UTF-8 NFC text, structure map, `doc_hash = BLAKE3(bytes)` | Offsets refer to normalised text; normalisation map stored |
| S1 Segment and tokenise | Sentences, tokens | Rule-based segmenter, pinned version |
| S2 Lexical match | Mention spans with candidate entity sets | Leftmost-longest; ties by (span length, ontology priority, entity id) |
| S3 Parse | Dependency trees | Pinned weights and runtime; fixed thread partitioning; parser hash recorded |
| S4 Relation automata | Candidate relations | All matches emitted, ranked by rule priority |
| S5 Assertion status | Polarity, certainty, conditionality, attribution (1 byte) | Trigger lexicon and scope rules compiled into the FST |
| S6 Constraint check | Accepted edges | Domain/range, cardinality, disjointness; DER-aware |
| S7 Canonicalise and dedup | Canonical edges with provenance lists | Stable sort by (src, pred, dst, valid_from, doc_id, span) |
| S8 Package | `.setu` segment | Content-addressed; manifest signed |

The ontology IR (classes, lexicon, patterns, triggers) parameterises S2, S4, S5 and S6. Other compile rules:

- **DER at compile time (§5.6):** narrow by relation domain/range; propagate one sense per document; otherwise write the edge with an ambiguity flag and candidate-set id.
- **Coreference (§5.7):** conservative and deterministic; pronouns are not resolved; coreference edges are flagged.
- **N-ary facts (§5.8):** event reification (for example a `LoanEvent` node with role edges), created only when mandatory roles are filled.
- **Temporal (§5.9):** explicit expressions normalised to ISO-8601; otherwise `valid_from` defaults to the document date and the default rule is recorded per edge.
- **Build identity (§5.10):** `segment_id = BLAKE3(ontology_ir_hash ‖ compiler_version ‖ parser_model_hash ‖ sorted doc_hashes ‖ config_hash)`; CI double-build check.

### 3.2 Storage layout (§6, Figure 6.1, Appendix B.4)

A segment is a directory named by its id. Every file starts with a 64-byte header (magic `SETU`, format version, file kind, element count, CRC64, BLAKE3 of payload); arrays are 64-byte aligned and little-endian.

| File | Contents |
|---|---|
| `manifest.cbor` | Segment id, generation, parents, ontology/compiler/parser hashes, eid range, Merkle root, Ed25519 signature, statistics |
| `nodes.fst`, `nodes.fc` | Name to node id FST; node id to name front-coded blocks |
| `nodes.attr` | Class bitset id, degree summaries, locality rank, community id |
| `fwd.indptr`, `rev.indptr` | Row offsets (u64 or Elias-Fano) |
| `fwd.adj` | Neighbour ids sorted by (pred, valid_from, dst); blocks of 128, delta and bit-packed |
| `fwd.pred` | Predicate runs per row |
| `rev.adj` | Reverse neighbours plus pointer to forward eid |
| `edge.time`, `edge.closed` | `valid_from` deltas; `valid_to` only for closed edges |
| `edge.assert` | 1-byte assertion code |
| `edge.amb` | Ambiguity flag and candidate-set id |
| `prov.idx`, `prov.dat` | Provenance per edge: (doc_id, span_start, span_len, rule_id); cold data |
| `masks.roar` | Roaring bitmaps over eids: entitlement groups, method (hard/soft), source class, tombstones |
| `merkle.bin` | Interior nodes of the edge Merkle tree |
| `emb.q8`, `emb.bin` | Quantised node embeddings |

- **Edge id (§6.4):** u64 = 16-bit segment ordinal + 48-bit local index. Compaction emits an eid remap table.
- **Visibility predicate (§6.5):** `gen(e) ≤ τ ∧ ¬tomb_τ(e) ∧ vf(e) ≤ t < vt(e) ∧ mask_user(e)`, plus the assertion filter, evaluated before any scoring.
- **Updates (§6.8, Figure 6.4):** new documents compile into an L0 delta segment; retractions are tombstones; a new manifest generation is committed by atomic rename plus an etcd write; readers pin a generation per request; tiered compaction keeps live segments at 8 or fewer.
- **Memory (§6.7):** read-only shared mmap; batched `madvise(WILLNEED)` or `io_uring` prefetch per hop; `mlock` of indptr, hub runs and masks (1 to 2 GB); NUMA interleave or one process per socket.

### 3.3 Request lifecycle (§4.2, Figure 4.3)

1. Agent calls `setu.ground(text, as_of, token)`. Gateway resolves the token to an entitlement set and composite mask.
2. Retrieval runs entitlement-filtered BM25, ANN and SPARQL, fuses with RRF (`k = 60`), returns seed handles.
3. Agent calls `setu.traverse(seeds, intent, K, budget)`. Runtime compiles the intent to a DFA and reach table.
4. Per hop: one batched prefetch, predicate-run lookups, `visible(e)`, DER resolution, reach-table pruning, scoring, diverse top-B.
5. Runtime returns a path-set handle with a compact summary and gap map. No bulk data enters the context window.
6. Agent drafts an answer and calls `setu.verify(draft, path handles)`.
7. Assurance splits claims, runs structural, assertion and NLI checks, aggregates support, applies the ladder, fetches inclusion proofs and span hashes from the store.
8. Response: tier, guarantee-state, filtered answer (Tier 1), gap map, certificate handle.
9. Analytical clients call Flight `DoGet(ticket)` and receive Arrow record batches.

### 3.4 MCP tools (§8.1)

| Tool | Inputs | Returns |
|---|---|---|
| `setu.schema` | Class or predicate name | Definition, domain/range, example surface forms |
| `setu.ground` | Text, `as_of {valid, tx}` | Up to k seed handles (name, class, RRF score) |
| `setu.traverse` | Seed handles, intent `{targets, pattern, K}`, filters, budget | Path-set handle, counts, top-n one-line paths, gap map summary |
| `setu.explain` | Path handle | Edge list with assertion, time, provenance count, resolution choices |
| `setu.evidence` | Path handle, max spans | Short source spans with citations |
| `setu.verify` | Draft answer, path-set handles | Tier, filtered answer, gap map, guarantee-state, certificate handle |
| `setu.fetch` | Any handle | Flight ticket and endpoint |

Every MCP response has a caller-set hard token ceiling (default 1,500). Summaries come from templates, not an LLM. Example request and response bodies are in Appendix B.1 and B.2.

### 3.5 Flight (§8.2)

Fixed schemas: `nodes`, `edges`, `spans`, `certificates`. Tickets embed the handle, entitlement hash and expiry, and are MACed by the gateway. Flight servers re-check visibility per batch. Same-host clients may use the Arrow C Data Interface.

### 3.6 Assurance flow (§9, Figures 9.1 to 9.3)

- **Aggregation:** `S(c) = 1 − Π over clusters (1 − max pₑ in cluster)`. Clusters are keyed by document or MinHash near-duplicate family, originating source, and same rule on same sentence.
- **Ladder:** Tier 0 if `S(q) ≥ λ₀` (full answer and certificate); Tier 1 if `λ₁ ≤ S(q) < λ₀` (claims with `S(c) ≥ θ` plus gap map); Tier 2 otherwise (constructive refusal).
- **Thresholds:** Learn-then-Test, fixed-sequence testing with a binomial-tail p-value; joint risk by default.
- **Calibration data:** per stratum (domain × query class × entitlement tier × method mix). At least 500 labelled queries for α = 0.05, δ = 0.1; 1,000 to 2,000 for α = 0.02.
- **Guarantee-state machine (Figure 9.2):** new stratum starts SUSPENDED; SUSPENDED → ACTIVE when the calibration set reaches n_min and LTT thresholds exist; ACTIVE → DEGRADED when the test martingale exceeds 1/δ_alarm; DEGRADED → ACTIVE after recalibration; DEGRADED → SUSPENDED if data stays insufficient. ACI updates α while ACTIVE.
- **Certificate (Appendix B.3):** query hash, `as_of`, generation, segments with roots and signatures, per-claim paths with inclusion proofs and DER resolutions, span hashes, NLI model hash and scores, tier, thresholds, α values, stratum, calibration hash, guarantee-state, gateway signature.
- **Edge leaf:** `BLAKE3(eid ‖ src ‖ pred ‖ dst ‖ vf ‖ vt ‖ assert ‖ method ‖ doc_hash ‖ span_start ‖ span_len ‖ rule_id)`.

### 3.7 Entitlements (§10, Figure 10.1)

Source labels → compile-time mask builder → Roaring mask per group → composite mask per caller (session cache). Six enforcement points:

1. Seed indices pre-filtered.
2. Kernel `visible(e)`.
3. Scoring statistics computed on the visible graph or public aggregates.
4. Span re-check at fetch.
5. Handles and tickets bound to the mask hash.
6. Safe refusal: outputs are a function of the visible projection only, with fixed work budgets.

### 3.8 Setu-Public reference deployment (§12.3, Figure 12.1)

Public sources only: EDGAR APIs and XBRL, EDGAR filing archive (10-K, 10-Q, 8-K, Exhibits 21 and 10), Federal Reserve NIC bulk data, FR Y-9C and the MDRM dictionary, stress-test publications, SR letters, press releases and enforcement actions, eCFR (12 CFR, point in time), Federal Register.

Flow: sources → raw object store (URL, retrieval time, headers, BLAKE3) → two branches: a direct edge compiler for structured sources (`method = structured`) and ontology-compiled extraction for text → lake tables → segment materialiser → serving. Agreement between the two branches supplies calibration labels (for example NIC relationships as ground truth for control edges extracted from Exhibit 21).

Hard access rule: SEC requires a declared User-Agent with organisation and contact email, and at most 10 requests per second in aggregate.

Five worked queries (Q1 to Q5) define the demo: point-in-time legal-entity structure; capital requirement as known at two transaction times; regulatory change impact; counterparty linkage through credit agreements; and a covenant-breach question that must be refused at Tier 2.

---

## 4. Tech stack and stated constraints

### 4.1 Stack (§4.6)

| Concern | Choice |
|---|---|
| Language | Rust 2021, pinned stable toolchain |
| Parallelism | Rayon (compile), Tokio (I/O services) |
| Ontology | LinkML authoring; OWL/SKOS import; Oxigraph for SPARQL |
| Lexicon | `fst`, `aho-corasick` |
| Parsing | Transition-based dependency parser exported to ONNX; ONNX Runtime via `ort` |
| Storage | Custom segment format; `memmap2`; `roaring`; BLAKE3 |
| Lake tier | Delta Lake (`delta-rs` / `delta_kernel`) or Apache Iceberg |
| Search | Tantivy (BM25); USearch (filtered ANN) |
| Transport | MCP server (JSON-RPC 2.0 over HTTP/SSE or stdio); `arrow-flight` |
| Crypto | BLAKE3; Ed25519 (`ed25519-dalek`) with HSM/KMS; optional RFC 3161 or transparency log |
| Coordination | etcd |
| Observability | OpenTelemetry, Prometheus, Grafana |
| Packaging | OCI images, Helm, SLSA provenance, CycloneDX SBOM |
| Testing | `cargo test`, `proptest`/`quickcheck`, `cargo-fuzz`, `criterion` |

### 4.2 Stated constraints and rules

- No LLM on the primary extraction path. LLM use is allowed only in budgeted, separately masked soft segments (excluded by default) and in the reviewed ontology-proposal stage.
- Same inputs MUST produce byte-identical segments on any hardware.
- No output boundary may depend on thread scheduling or hash-map iteration order (use `BTreeMap` or sorted vectors).
- No floating-point reductions in compile paths whose order depends on threads.
- Every on-disk format has a version, a fuzz target and a reader that validates headers and bounds before casting.
- Numbers in documents must cite a bench run id. Every performance figure in the paper is an unmeasured target and must not be quoted externally.
- The certificate verifier is a separate small binary with no server-crate dependency.
- Agents never receive raw subgraphs.
- Requests without a durable audit record are rejected (fail closed). No unsigned generation is ever published.
- Span attributes and logs never carry raw query text or entity names.
- MUST / SHOULD / MAY follow RFC 2119.
- Stated dependencies (§17.9): batch cluster and pinned benchmark hardware from week 8; HSM or cloud KMS by week 6; 0.5 FTE of SME time from week 2; UMLS licence only for the biomedical benchmark.

---

## 5. Requirements

### 5.1 Functional

**Compile**

- Lower LinkML or OWL/SKOS ontologies to an IR with ordered classes, subsumption closure bitsets, lexicon entries, relations with domain/range/cardinality/inverse, dependency path patterns, assertion triggers and temporal expressions.
- Run S0 to S8 and emit signed, content-addressed segments.
- Emit candidate sets for ambiguous mentions and narrow them deterministically.
- Tag every edge with assertion status; store negated and hypothetical edges rather than dropping them.
- Reify n-ary facts as event nodes with role edges.
- Attach valid-time bounds and record when they were inferred by default.
- Compile structured sources directly, tagged `method = structured`.
- Record CPU-seconds and, where available, joules per shard (§11.11).

**Storage**

- Serve forward and reverse traversal from immutable memory-mapped segments.
- Answer queries at any (valid time, transaction time) pair.
- Accept delta segments and tombstones; compact with eid remap.
- Publish, pin and roll back manifest generations.

**Retrieval**

- Hybrid seed grounding with RRF, entitlement-filtered before ranking.
- Compile intents (target classes, predicate regex, hop limit, filters) to a DFA and reach table.
- Beam traversal with per-predicate hub penalty, intent-restricted entropy penalty, reliability prior, length normalisation and per-tail diversity cap.
- Query-time DER with forking, caching and recording of choices.
- Multi-resolution layers (community-level CSR, time buckets) for global questions.
- Advisory learned cost model for B, K and early stopping.

**Transport**

- The seven MCP tools in §3.4 with token ceilings and template summaries.
- Signed, short-lived handles bound to entitlement set and generation.
- Flight DoGet with fixed schemas and per-batch visibility re-check.

**Assurance**

- Claim decomposition, claim-to-path alignment, structural, assertion and NLI checks.
- Provenance-cluster aggregation.
- Three-tier ladder with LTT thresholds from a calibration registry.
- Gap maps computed from traversal, with "no edge" and "hidden edge" reported identically.
- Drift monitor, adaptive thresholds, guarantee-state in every response and certificate.
- Certificate issue and an offline verifier that needs only the certificate, public keys and source documents.

**Security and governance**

- Compile source labels into per-group masks; union or strict edge-visibility policy per deployment.
- Enforce at the six points in §3.7.
- Append-only audit record per request.
- Per-source edge quotas; low-trust sources in separately masked segments; evidence spans passed to generators as delimited quoted data.

**Operations (§16)**

- Runbooks: publish and roll back a generation; recalibrate a stratum; rotate signing key; urgent entitlement revocation; legal deletion.
- Prometheus metrics per plane (names listed in §16.2) and OpenTelemetry spans per stage.
- Refusal residual aggregation with k-anonymity thresholds feeding ontology co-evolution.

### 5.2 Non-functional (all targets, none measured)

| Area | Target | Source |
|---|---|---|
| Reproducibility | Bit-identical segment hashes across builds and two hardware types | G1, §14.3 |
| Extraction quality | Precision ≥ 0.90, recall ≥ 0.60 on affirmed edges; negation F1 ≥ 0.85 | G2, §14.3 |
| Compile throughput | ≥ 2,000 docs/s per 64-core node (PubMed-length abstracts) | §1.3 |
| Topology memory | ≤ 20 GB for 1B edges and 50M nodes, excluding embeddings | G3 |
| Concurrency | ≥ 1,000 concurrent readers share one physical copy | G3 |
| Warm 3-hop traversal | p50 ≤ 5 ms, p99 ≤ 25 ms (B = 64, single query thread) | §1.3 |
| Cold 3-hop traversal | p50 ≤ 25 ms, p99 ≤ 120 ms (NVMe, prefetch on) | §1.3 |
| Verification latency | p95 ≤ 800 ms for up to 10 claims | §16.1 |
| Tier-0 joint risk | ≤ α (for example 2%) with probability ≥ 1 − δ per stratum while ACTIVE | G5 |
| Risk-control gate | Empirical risk ≤ α₀ in ≥ 90% of 100 random splits | §14.3 |
| Token efficiency | ≥ 5× fewer prompt tokens than subgraph serialisation | G7 |
| Entitlement safety | No leakage via answer, refusal, diagnostic or timing; red-team suite passes | G6 |
| Bitemporal correctness | 100% on the temporal test suite | G8, §12.3.8 |
| Availability | 99.9% per 30 days per region | §16.1 |
| Freshness | ≤ 24 h batch; ≤ 1 h priority feeds | §16.1 |
| Guarantee coverage | ≥ 99% of Tier-0 answers issued while ACTIVE | §16.1 |
| Audit completeness | 100% | §16.1 |
| DR | RPO = last committed generation; RTO ≤ 1 h | §16.5 |
| Audit turnaround | Verify a 9-month-old answer offline in under 1 hour | §4.8 |
| Modifiability | New relation type from approval to serving in under 1 week with no code change | §4.8 |
| Live segments per generation | ≤ 8 | §6.8 |

**Pilot success criteria (§12.3.8):** control-edge precision/recall from text versus NIC ≥ 0.95 / ≥ 0.80; numeric agreement with XBRL ≥ 0.98; Q1 to Q4 correctness at least the best baseline on 200 SME-judged questions; bit-identical rebuild from archived raw objects; zero sustained SEC rate-limit violations.

---

## 6. Open questions, gaps and ambiguities

Ordered roughly by how much they block early design. Numbers are for reference in later discussion.

### 6.1 Blocking the segment format (resolve before Phase 1 packaging)

1. **Compaction appears to break as-known-at queries. [gap]** Transaction time is stored once per segment (ADR-06). Compaction merges segments from different generations into one and physically drops tombstoned edges (§6.8). The merged segment then has no per-edge `tx_from`, and edges that were visible at an earlier τ are gone. Either old generations must be retained and addressable for historical τ (§16.5 hints at this for certificate retention only), or compacted segments need a per-edge generation column. The paper does not say which.
2. **Segment identity is defined two ways. [gap]** §5.10 defines `segment_id` as a hash of the build *inputs*. §4.3 and §16.5 say a segment's name is its *root hash* (a hash of the output). These are different addressing schemes with different failure modes. Pick one, or carry both with defined roles.
3. **"Byte-identical" needs a defined scope. [gap]** `manifest.cbor` holds the generation number, the signature and statistics. Signing keys differ between dev and production, and the transaction-time commit timestamp is wall-clock. Decide which bytes the determinism guarantee covers (probably payload files and an unsigned manifest core).
4. **Mutable things live inside immutable segments. [gap]** `masks.roar` holds entitlement masks and tombstones. The "revoke entitlements urgently" runbook rebuilds masks only, and tombstones are applied to older segments. Both change bytes in a signed, content-addressed directory. Masks and tombstones probably need to be per-generation sidecars outside the segment hash.
5. **Where does an ambiguous edge live in the CSR? [gap]** A forward CSR row is keyed by a source node. If the source (or destination) is a candidate set, the paper does not say which row holds the edge: a row per candidate, a pseudo-node per candidate set, or something else. This affects footprint, traversal and the DER claim.
6. **Node id stability is unspecified. [gap]** Node ids are locality-ordered at compile time, and compaction "rebuilds locality order". Only an *edge* id remap is mentioned. Are node ids global or per segment? How do delta segments add nodes? Tantivy, USearch, embeddings and handles are all keyed by node id. Widths also disagree: u32 neighbours in Appendix A, u64 `node_id` in Flight.
7. **Edge id widths disagree.** u64 (16 + 48 bits) in §6.4; u32 or u40 in `rev.adj`; 4 bytes in the footprint arithmetic. How segment ordinals are assigned and kept stable is not stated.
8. **No storage for literals or qualifiers. [gap]** The ontology has numeric slots (amount, rate, threshold) and edge qualifiers (`pct_equity`, `role`). XBRL facts are "qualified relations with period". The segment bundle has no file for literal values or edge qualifiers; `nodes.attr` holds only class, degree, locality and community.
9. **Merkle leaf versus provenance list. [gap]** S7 dedups edges and gives each a provenance *list*. The leaf hash contains a single `doc_hash`, `span_start`, `span_len`, `rule_id`. Is there one leaf per edge or one per (edge, provenance) pair?
10. **The 20 GB budget is tight and incomplete. [gap]** I re-added Appendix A and the arithmetic is internally consistent (52.8, 31.2, 18.7 GB). But the 18.7 GB figure omits `edge.assert` (about 1 GB), `edge.amb`, masks, node names and attributes, and multiple provenance records per edge. It includes an f16 "weight" (2 GB) that has no file in §6.1 and no definition. `merkle.bin` with a billion leaves is on the order of 32 GB of interior nodes on disk unless leaves are grouped. It also counts provenance as "topology" although §6.2 calls it cold data.
11. **Time units are undefined.** `valid_from` is a u16/u32 delta against a segment epoch; the resolution (days, seconds) is not given. The mapping from a transaction timestamp τ to a generation number is implied but not specified.

### 6.2 Blocking the compiler

12. **Cross-hardware bit-identity of neural parsing is a real risk. [gap]** G1 says "any hardware". ONNX Runtime float inference is not guaranteed bit-identical across CPU instruction sets or architectures. Tree decisions are usually stable but not provably so. The same applies to node embeddings and Leiden community detection. Decide whether embeddings and ANN/BM25 index files are inside or outside the determinism boundary (HNSW builds and Tantivy merges are not deterministic by default).
13. **No parser is named.** There is no model, treebank, licence or training plan. Patterns use `[lemma=…]`, so a POS tagger and lemmatiser are needed, but neither appears in S0 to S8. The sentence segmenter and tokeniser are "rule-based" with no further detail.
14. **The pattern DSL and intent regex have no grammar.** Examples only: `SUBJ <nsubj [lemma=inhibit] >obj OBJ`, `(issued_by|guaranteed_by)/subsidiary_of*`, `controls+ ( acquired )?`. WBS 0.2 lists the grammar as a deliverable. How inverse traversal is written is not shown.
15. **The ontology sketch is not valid LinkML as written. [gap]** It uses a `relations:` block and keys such as `qualifiers`, `temporal` and `via`. LinkML models relations as slots. Setu-specific annotations need defining.
16. **Document ingestion is unspecified. [gap]** Stress-test PDFs, 10-K HTML, XBRL, exhibit annexes and tables are handled by "layout-aware parsing" and "table extractors per format" with no design. Q2, Q4 and the numeric criteria depend on them. Deterministic PDF text extraction in Rust is its own problem.
17. **Rule-based extraction from credit agreements is optimistic. [gap]** Q4 needs n-ary roles from long legal drafting. This is likely the lowest-recall area; the paper's own risk R2 acknowledges recall risk in general.
18. **Throughput numbers do not line up. [gap]** The headline 2,000 docs/s per 64-core node implies roughly 350 core-hours for 40M abstracts. §5.10 estimates 30 to 170 core-hours. Both are stated for PubMed abstracts; SEC filings are orders of magnitude longer per document, so neither transfers to the pilot.
19. **Lake tier role and direction conflict.** Figure 4.5 shows the merge step writing to lake tables and to the segment registry in parallel. Figure 12.1 shows lake tables upstream of a "segment materialiser". Delta versus Iceberg is also undecided.
20. **No crate owns ingestion or orchestration. [gap]** Source ingesters, shard scheduling, the deterministic merge, the lake writer and the calibration registry service have no home in §17.1.

### 6.3 Retrieval and transport

21. **Statefulness of handles. [gap]** Handles reference server-side result objects, yet replicas are described as stateless behind any load balancer. Where path sets live, their TTL, and how a Flight server on another host reaches them are not specified.
22. **Crate and component names disagree.** Figure 17.1 has `setu-server`, absent from the §17.1 list. §4.4 names `setu-gateway` and Figure 4.4 names `setu-query`; neither is a crate.
23. **Scoring inputs are undefined.** The embedding model, how cosine maps to (0, 1], how ρ(e) is calibrated, and values for β, λ, γ are open. The symbol λ is used both for the entropy weight and for ladder thresholds.
24. **MCP transport version.** The paper says HTTP/SSE or stdio. Check the current MCP specification before building; choose the transport the spec currently recommends.
25. **Authentication is unspecified.** "Bearer token" resolved by an IdP, with no protocol, token format or tenancy model. Tenancy appears only once (audit partitioning).

### 6.4 Assurance and security

26. **Entitlements are defined on edges only. [gap]** Seed grounding searches *nodes* (names, aliases, embeddings). A node whose every edge is hidden still has a name in the FST and BM25 index. Node-level visibility is not defined, so the "filter before ranking" rule has no stated mechanism.
27. **Union visibility policy can leak through provenance. [gap]** Under the union policy an edge is visible if any supporting document is visible. Provenance counts, cluster structure and the reliability prior then depend on hidden documents unless they are also projected per caller.
28. **Timing-channel defences conflict with latency goals. [gap]** Fixed work budgets and response padding (§10.3) pull against p50 ≤ 5 ms and against the cost model's early stopping (§7.7). The shared page cache and shared prefetch are also a cross-user timing channel that the paper does not address. Per-caller visible degree `d_r(u)` needs a mask scan per row, which has a cost not counted in the latency arithmetic.
29. **How LTT and adaptive conformal inference compose is not explained.** LTT gives a fixed-threshold finite-sample guarantee; ACI moves the effective α online. The paper does not say which statement holds when both run.
30. **Guarantee-state details are inconsistent.** Figure 9.2 starts new strata in SUSPENDED; §12.4 says internal strata should start in DEGRADED. Figure 9.1 sends both DEGRADED and SUSPENDED to "conservative fallback thresholds", but how those are chosen, and whether Tier 0 can be issued at all in SUSPENDED, is not stated.
31. **Drift monitoring needs ongoing labels.** The martingale runs on a "labelled audit sample of live traffic". Who labels, how fast, and the resulting detection lag are open.
32. **Calibration strata multiply quickly.** Domain × query class × entitlement tier × method mix, at 500 to 2,000 labelled queries each. The paper's own risk register rates this High/High (R3).
33. **Several assurance steps are named but not specified.** The deterministic claim splitter, claim-to-path alignment ("entity overlap and predicate compatibility"), the per-predicate templates that render an edge as a sentence for NLI, the NLI model itself, the mapping from NLI score to `pₑ`, `S(q)` ("e.g. the minimum"), and product versus minimum for path support.
34. **Joint risk is a weak guarantee if read carelessly.** It bounds P(answered at Tier 0 and wrong), which a system can satisfy by rarely answering. The paper says this; any UI wording needs care.
35. **Certificate scope.** The certificate carries hashes of query and claim text, not the text. An auditor can check integrity and inclusion but cannot re-run entailment without the audit store. Per-answer gateway signing through an HSM at 50 verifications per second is not sized.
36. **BLAKE3 tree mode for inclusion proofs** needs a custom proof format; this is not off the shelf.
37. **Legal deletion versus retention. [gap]** The deletion runbook tombstones and compacts. §16.5 retains every generation referenced by a certificate for about 7 years, plus the raw store. These need reconciling.
38. **Public data has no entitlements.** G6 and the M3 red-team gate cannot be exercised on Setu-Public without synthetic access labels. The paper defers real entitlement testing to an internal pilot.

### 6.5 Plan, scope and facts to verify

39. **Team assumption.** The plan assumes 4 to 6 engineers plus annotators for 28 weeks (130 engineer-weeks, 40 annotator-weeks). The role table sums to about 7 FTE. If this is being built by one person with Claude, scope and sequence must change (see §7).
40. **Compaction is scheduled twice.** Phase 5 in the §17.2 table; Phase 2 in WBS 2.4 and the Gantt chart.
41. **M2 needs a synthetic billion-edge graph.** Option A (ten bank holding companies) will produce a far smaller graph. A deterministic synthetic generator is required for footprint and latency gates and is not in the WBS.
42. **Two evaluation corpora.** Headline targets and §14 use PubMed with UMLS (licence required); the pilot uses Setu-Public. Decide whether the biomedical benchmark is in scope at all.
43. **Figure 6.3 versus the Q2 text.** The figure shows the earlier buffer edge tombstoned at generation 19; the text says the Board action *maintained* the current buffer. Decide what the example should demonstrate.
44. **Facts I could not verify from here.** The Q2 background (stress-test release date, Board vote), the Kuzu archive notice, the Ex parte Desjardins guidance and the cited 2025 and 2026 papers should be checked against primary sources before they are relied on in a filing or a demo.
45. **Legal preconditions sit outside engineering.** Phase 0's gate is "provisional filed". Ownership confirmation (R7) and redistribution rights for an EDGAR-derived benchmark are open.

---

## 7. Proposed phased build plan

This keeps the paper's phase order where it helps and changes two things:

- **Structured data first.** The paper starts with the text compiler. I suggest starting with a thin vertical slice on structured NIC data. It forces the segment-format decisions in §6.1 early, produces something queryable within weeks, and creates the ground truth that the text extractor is later scored against (§12.3.7).
- **Small-team sizing.** Phases are ordered by dependency and risk, without week counts, because the paper's 28 weeks assume a team of six.

### Phase 0: Decisions and scaffold

- Confirm repo privacy and patent status (banner at top of this file).
- Write short RFCs in `docs/rfc/` resolving gaps 1 to 9 and 11 (segment format v0), gap 12 (determinism boundary) and gaps 14 to 15 (IR and pattern DSL).
- Create the Cargo workspace with empty crates per §17.1, pinned toolchain, CI with fmt, clippy and tests.
- Decide scope: Setu-Public Option A only; biomedical benchmark out unless requested.
- **Exit:** RFCs accepted; workspace builds; CI green.

### Phase 1: Structured walking skeleton (first milestone, below)

### Phase 2: Text compiler MVP

- Parser spike first: choose a model, measure throughput and cross-machine determinism (paper risk R1).
- `setu-lexicon`, `setu-parse`, `setu-extract`: S1 to S6 for one relation family (`controls` / `subsidiary_of` from Exhibit 21 and 10-K text), assertion status, compile-time DER.
- HTML ingestion for EDGAR filings; rate-limited, declared SEC client.
- Gold set of about 500 sentences; precision and recall scored against NIC.
- **Exit:** double-build equality on text segments; measured P/R and parser cost.

### Phase 3: Storage at scale and full traversal

- Compressed layout, reverse CSR, delta segments, tombstones, generations, bitemporal filter with a resolved answer to gap 1.
- Synthetic graph generator at 100M then 1B edges.
- Intent compiler, reach tables, beam, prefetch, query-time DER; Tantivy and FST seed grounding (ANN later).
- **Exit:** bench run ids for footprint and warm/cold latency; bitemporal suite (Q2-style pairs) passes.

### Phase 4: Transport and entitlements

- MCP server with the seven tools, handle store, token ceilings; Flight DoGet.
- `setu-authz` with synthetic labels on Setu-Public; property tests on mask algebra and visibility.
- **Exit:** scripted agent session answers Q1 end to end over MCP; token-reduction measurement; authz property tests pass.

### Phase 5: Assurance

- `setu-cert` first (format, inclusion proofs, offline verifier); it depends only on the segment format.
- Claim split, NLI, provenance clustering, LTT calibration on the entity-control stratum using cross-source labels.
- Gap maps, Tier 2 refusal (Q5), then drift monitor and guarantee-state.
- **Exit:** risk-control gate on one stratum, then two; offline verifier passes.

### Phase 6: Hardening and pilot

- Compaction with eid remap, observability, runbooks, remaining ingesters (eCFR, Federal Register, stress tests, SR letters), Q3 and Q4, red-team suite, baselines from §14.2.
- **Exit:** §14.3 gates and §12.3.8 pilot criteria.

### First milestone: "Q1 from a signed segment"

**Goal.** Answer the paper's worked query Q1 (which insured depository institutions did holding company H control on a given date) from NIC public data, out of a deterministic, signed, memory-mapped segment, through a CLI.

**In scope**

- Minimal ontology IR: `LegalEntity`, `BankHoldingCompany`, `InsuredDepositoryInst`; `controls` and `subsidiary_of` with valid time.
- Ingest of NIC Attributes and Relationships files into a content-addressed raw store (URL, retrieval time, BLAKE3).
- Direct edge compiler producing canonical edges with `method = structured` and valid-time bounds.
- Segment writer v0: 64-byte headers, uncompressed lean layout (forward CSR, predicate runs, `edge.time`, `edge.closed`, provenance, node name table), Merkle root, Ed25519 signature with a software dev key.
- Segment reader over mmap with header and bounds validation, and `visible(e)` for valid time.
- CLI: `compile`, `inspect`, and a point-in-time `controls+` traversal from a named entity.
- CI: double-build byte equality; unit tests; one fuzz target on the reader.

**Out of scope**

Text extraction, parser, DER, reverse CSR compression, deltas and tombstones, entitlements, MCP, Flight, NLI, risk control, certificates beyond the signed root, etcd, lake tier.

**Acceptance**

- Two independent builds from the same archived raw files give byte-identical segment payloads.
- The reader rejects a corrupted or truncated file.
- For a hand-checked set of holding companies and dates, the CLI's control chains match the NIC source data exactly, including a case where a relationship ended before the query date.
- Measured bytes per edge and build time are recorded as the first bench run.

**Why this first.** It exercises the riskiest shared contract (the on-disk format and determinism rules) with the simplest data, it needs no licences, models or labelling, and everything built later (text edges, masks, proofs, traversal) plugs into the same reader and writer.

### Decisions needed from the author before Phase 1 starts

1. Is the GitHub remote private, and has the provisional been filed?
2. Who is building: one person with Claude, or a team? This sets how much of §16 and §17 applies now.
3. As-known-at after compaction: retain old generations, or store a per-edge generation (gap 1)?
4. Input-addressed or root-addressed segment ids (gap 2)?
5. Is "bit-identical on any hardware" a hard requirement for parser-derived edges, or is "bit-identical on a pinned reference platform" acceptable (gap 12)?
6. Is the PubMed/UMLS benchmark in scope?
