# ADR-0001: Segment manifest `sidecars`

Status: accepted for milestone 1, superseded in milestone 2 by the generation manifest.
Spec: C.2 (manifest fields), C.7 (format changes need an ADR), B.4 (node dictionary and node table live outside the segment).
Code: `crates/setu-segment/src/manifest.rs` (`SidecarEntry`), `crates/setu-segment/src/writer.rs` (`build_id`, manifest encoding), `crates/setu-build/src/nodes.rs` (`sidecar_entries`, `check_sidecars`, `open_segment`).

## Context

A segment holds rows keyed by NodeRef. To answer a query the reader also needs two files that are not in the segment directory: the node dictionary `dict.bin` (sorted entity keys) and the name table `names.tsv` (key, IRI, name, classes). B.4 says these belong to the generation and are named by hash from the signed generation manifest. That manifest does not exist yet. Without a signed binding, the review (docs/m1_gate_review.md, finding B1) showed two wrong-answer attacks: swapping two names in `names.tsv` redirects a query by name to the wrong entity, and editing `dict.bin` changes which entity a NodeRef means. C.2 lists no field that binds them. The existing `dict_len` and `dict_digest` cover only a prefix of the dictionary and say nothing about names.

## Decision

Add one field, `sidecars`, to `manifest.core.cbor`. It lists every file outside the segment directory that a reader needs, as (name, byte length, BLAKE3 of the whole file), sorted by name, names unique. The compiler writes exactly two entries, `dict.bin` and `names.tsv`. Because the manifest is hashed into `segment_id` and covered by the signature, the sidecars are bound to both. The list is also hashed into `build_id`.

`open_segment` reads both files once, parses those same bytes, and then requires: the manifest lists exactly two entries; each of `dict.bin` and `names.tsv` is present with the listed length and BLAKE3. Any hash mismatch, missing file or extra manifest entry fails closed. Names are plain file names (no separator, not `.` or `..`) resolved in the directory that contains the segment directory. `NodeStore::parse` additionally rejects any names line whose key is not `entity_key(iri)`.

The compile output directory holds one segment, since the sidecars are shared by directory. A second compile into a non-empty directory needs `--force` and replaces it whole.

## Consequences

- The B1 attacks (name swap, IRI swap, dictionary edit or append) fail closed. Tests: `swapped_names_are_rejected`, `iri_swaps_and_dict_edits_are_rejected` (setu-build), `swapped_names_fail_closed` (setu-cli).
- It is a stopgap. B.4 requires a segment to be immutable and derivable from rows, while the dictionary is append-only per epoch and the node table changes per generation. A whole-file hash in the segment manifest means one appended dictionary key or one renamed entity gives a new `segment_id`, and invalidates older segments that shared the file. This is acceptable only while there is one base segment per output directory.
- Readers of the `setu-segment` crate (`Segment::open`) do not check sidecars; the check lives in `setu-build::open_segment`. Any other reader must repeat it.
- The word "sidecar" is already used in C.2 for the `tomb` and `aclov` hashes under `parents`. In this ADR and the C.2 amendment, `sidecars` means only the field defined here.
- Manifest decoding is strict (unknown or missing keys are rejected), so a reader that predates the field rejects these manifests. `FORMAT_VERSION` is unchanged at 0x0100 (see the amendment for the C.7 classification).

## Move to the generation manifest (milestone 2)

When delta generations arrive, `sidecars` is removed from the segment manifest. The generation manifest names the node dictionary and node table by hash, as B.4 specifies, and the reader checks them against that signed manifest. The reader rule "exactly two entries" goes away with the field. That change is a major format change under C.7 (a field leaves the row-core manifest), needs its own ADR, and the segment `format_version` major number moves at that point. Until then every segment built by milestone 1 carries `sidecars` and keeps opening.
