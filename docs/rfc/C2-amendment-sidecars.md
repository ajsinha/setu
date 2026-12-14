# C.2 amendment: `sidecars`

Normative text added to C.2 (Manifests, identity and signing). Rationale: ADR-0001.

Add this row to the field table of `manifest.core.cbor`, after `packs`:

| Field | Content |
|---|---|
| `sidecars` | Files outside the segment directory that a reader needs to interpret the rows, as a sorted list of (name, byte length, payload BLAKE3). |

Add this text after the table:

**`sidecars`.**

1. Encoding: a CBOR array of entries, each a three-element array `[name, length, hash]`: `name` is a text string, `length` is an unsigned integer (whole-file byte length), `hash` is a 32-byte string (BLAKE3 of the whole file, no key, no context). The array is sorted by `name` in strictly increasing order; names are unique. A `name` is a plain file name: non-empty, containing none of `/`, `\` or NUL, and not `.` or `..`. A manifest that violates any of these is rejected as malformed. The field is required; a manifest without it is rejected.
2. Location: each file is resolved by name in the directory that contains the segment directory.
3. Identity: the field is part of the bytes hashed into `segment_id` and covered by the signature, and the list (name, length, hash) is hashed into `build_id`.
4. Reader rules. Before using any sidecar, a reader MUST read the file once, use those same bytes for parsing, and check them against the manifest. The reader MUST fail closed, with no partial service, on each of:
   - **hash or length mismatch**: a listed file whose length or BLAKE3 differs from its entry;
   - **missing file**: a listed file that cannot be read;
   - **extra entry**: a `sidecars` list that contains an entry the reader does not use, or does not contain a file the reader requires. For the node sidecars the list MUST be exactly `dict.bin` and `names.tsv`.
5. Writers: for a segment built from a node store, `sidecars` contains `dict.bin` (the sorted 16-byte entity keys) and `names.tsv` (the name table), each with its exact bytes.
6. Scope: this field exists until the generation manifest (B.4) carries the node dictionary and node table by hash. It is then removed (ADR-0001). The term here is unrelated to the sidecar hashes under `parents`.

**Version (C.7).** The code keeps `FORMAT_VERSION = 0x0100`; it was not bumped when the field was added. Manifest decoding is strict, so a 1.0 reader that predates the field rejects these manifests, which makes the change incompatible and, by C.7, a major change. It is recorded as an amendment to 1.0 because milestone 1 segments exist only in development and have not been released. If any segment without the field has been distributed, the version must instead move to 0x0200. Any later change to the field needs an ADR: adding an optional element is a minor bump; removing the field or changing the rules above is a major bump.
