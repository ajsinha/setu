//! Segment writer. A pure function of (rows, docs, inputs, dictionary
//! prefix, blind key, signing keys): building twice gives identical bytes.

use crate::error::BuildError;
use crate::format::{
    self, CoreFields, FORMAT_VERSION, MANIFEST_NAME, SIG_NAME, ceil_log2, encode_file, kind,
    merkle_levels, pack, roaring_encode, row_core,
};
use crate::manifest::{FileEntry, Manifest, PackRef, SidecarEntry, StageA, is_plain_name};
use crate::types::{
    DocInfo, Dst, MAX_NODE_INDEX, NodeKeys, NodeKind, NodeRef, Row, dict_digest, encode_qual,
    literal_digest, node_key, qual_digest,
};
use setu_cert::SigningKey;
use setu_cert::cbor::{self, Value};
use setu_cert::hash::{blake3, derive_key, hex};
use setu_cert::sig::{SEGMENT_SIG_CONTEXT, encode_sig_file, sign};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Canonical row order key (B.2). Field order is the sort order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SortKey {
    pub src: u32,
    pub pred: u16,
    pub dst: u32,
    pub vf: i32,
    pub vt: i32,
    pub assert: u8,
    pub qual_digest: [u8; 16],
    pub method: u8,
    pub acl_class: u16,
    pub doc_hash: [u8; 32],
    pub span_start: u32,
    pub span_len: u16,
    pub rule_id: u32,
}

impl SortKey {
    /// The fact key: first seven fields (B.2).
    pub fn fact(&self) -> (u32, u16, u32, i32, i32, u8, [u8; 16]) {
        (
            self.src,
            self.pred,
            self.dst,
            self.vf,
            self.vt,
            self.assert,
            self.qual_digest,
        )
    }
}

/// Build inputs that are not rows (C.2).
#[derive(Clone, Debug, Default)]
pub struct BuildInputs {
    /// Node dictionary epoch.
    pub id_epoch: u64,
    /// Ontology IR hash.
    pub ontology_ir_hash: [u8; 32],
    /// Compiler version string.
    pub compiler_version: String,
    /// Configuration hash.
    pub config_hash: [u8; 32],
    /// Stage A cache hashes.
    pub stage_a: StageA,
    /// Parent generation manifest hash, if any.
    pub parent_generation: Option<[u8; 32]>,
    /// Target generation.
    pub target_gen: u32,
    /// Packs the rows were produced under (H.3). Recorded in the manifest
    /// and in `build_id`.
    pub packs: Vec<PackRef>,
    /// Sidecar files bound to the segment (manifest `sidecars`). They are
    /// derived from the other inputs; they are also hashed into `build_id`
    /// so that equal `build_id` implies equal `segment_id` at this API.
    pub sidecars: Vec<SidecarEntry>,
}

/// A built segment, in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltSegment {
    /// BLAKE3-derive-key(`setu.v1.segment`, manifest bytes).
    pub segment_id: [u8; 32],
    /// Input-addressed build id.
    pub build_id: [u8; 32],
    /// Merkle root.
    pub merkle_root: [u8; 32],
    /// Every file of the directory, sorted by name, including the manifest
    /// and signature file.
    pub files: Vec<(String, Vec<u8>)>,
}

impl BuiltSegment {
    /// Directory name: lowercase hex of `segment_id`.
    #[must_use]
    pub fn dir_name(&self) -> String {
        hex(&self.segment_id)
    }

    /// Total bytes over all files.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|(_, b)| b.len() as u64).sum()
    }

    /// Writes the directory `parent/<segment_id hex>` via a temporary
    /// directory and a rename. Fails if the target exists.
    ///
    /// # Errors
    /// Any I/O error; `AlreadyExists` if the segment is already present.
    pub fn write_to(&self, parent: &Path) -> io::Result<PathBuf> {
        let target = parent.join(self.dir_name());
        if target.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let tmp = parent.join(format!(".tmp-{}", self.dir_name()));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp)?;
        }
        std::fs::create_dir(&tmp)?;
        for (name, bytes) in &self.files {
            let mut f = std::fs::File::create(tmp.join(name))?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &target)?;
        Ok(target)
    }
}

struct Prep {
    key: SortKey,
    input: usize,
    qual: Option<Vec<u8>>,
}

fn u64_of(n: usize) -> u64 {
    n as u64
}

/// Builds a segment.
///
/// Rows are validated (B.2), literal destinations interned into `lit.tab`,
/// rows sorted into canonical order and exact duplicates dropped. Every
/// row's document must appear in `docs`; unreferenced documents are left
/// out of `docs.tab` but every supplied document is a build input and is
/// covered by `build_id`. The dictionary prefix recorded is the smallest one covering every
/// referenced node.
///
/// # Errors
/// [`BuildError`]; nothing is produced on error.
///
/// # Panics
/// Only on a broken internal invariant (all inputs are validated first).
pub fn build(
    rows: &[Row],
    docs: &[DocInfo],
    inputs: &BuildInputs,
    dict: &dyn NodeKeys,
    blind_key: &[u8; 32],
    signers: &[SigningKey],
) -> Result<BuiltSegment, BuildError> {
    if rows.is_empty() {
        return Err(BuildError::Empty);
    }
    if signers.is_empty() {
        return Err(BuildError::NoSigner);
    }
    if u32::try_from(rows.len()).is_err() {
        return Err(BuildError::Limit("more than u32::MAX rows"));
    }
    let mut packs = inputs.packs.clone();
    packs.sort();
    if packs.windows(2).any(|w| w[0] == w[1]) {
        return Err(BuildError::Input("duplicate pack entry"));
    }
    let mut sidecars = inputs.sidecars.clone();
    sidecars.sort_by(|a, b| a.name.cmp(&b.name));
    if sidecars.windows(2).any(|w| w[0].name == w[1].name) {
        return Err(BuildError::Input("duplicate sidecar name"));
    }
    if sidecars.iter().any(|f| !is_plain_name(&f.name)) {
        return Err(BuildError::Input("bad sidecar name"));
    }

    // Validate rows and the dictionary prefix they need.
    let (mut ent_len, mut cset_len) = (0u32, 0u32);
    let mut note = |n: NodeRef| match n.kind() {
        NodeKind::Entity => ent_len = ent_len.max(n.index() + 1),
        NodeKind::Cset => cset_len = cset_len.max(n.index() + 1),
        _ => {}
    };
    for (i, r) in rows.iter().enumerate() {
        r.check(i)?;
        if node_key(dict, r.src).is_none() {
            return Err(BuildError::Row {
                index: i,
                what: "src not in dictionary",
            });
        }
        note(r.src);
        if let Dst::Node(d) = &r.dst {
            if node_key(dict, *d).is_none() {
                return Err(BuildError::Row {
                    index: i,
                    what: "dst not in dictionary",
                });
            }
            note(*d);
        }
    }
    let dict_digest = dict_digest(dict, ent_len, cset_len).ok_or(BuildError::Row {
        index: 0,
        what: "dictionary shorter than referenced prefix",
    })?;

    // Literals: sorted by encoded bytes, unique.
    let lits: Vec<Vec<u8>> = rows
        .iter()
        .filter_map(|r| match &r.dst {
            Dst::Literal(v) => Some(v.encode()),
            Dst::Node(_) => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if lits.len() > MAX_NODE_INDEX as usize + 1 {
        return Err(BuildError::Limit("too many literals"));
    }

    // Documents.
    let mut dmap: BTreeMap<[u8; 32], &DocInfo> = BTreeMap::new();
    for d in docs {
        if let Some(prev) = dmap.insert(d.doc_hash, d)
            && prev != d
        {
            return Err(BuildError::Doc("conflicting entries for one doc_hash"));
        }
    }
    let used_docs: BTreeSet<[u8; 32]> = rows.iter().map(|r| r.doc_hash).collect();
    let docs_used: Vec<&DocInfo> = used_docs
        .iter()
        .map(|h| dmap.get(h).copied())
        .collect::<Option<_>>()
        .ok_or(BuildError::Doc("row references a document not supplied"))?;
    if u32::try_from(docs_used.len()).is_err() {
        return Err(BuildError::Limit("too many documents"));
    }
    let doc_hashes: Vec<[u8; 32]> = used_docs.iter().copied().collect();

    // Sort keys.
    let mut prep: Vec<Prep> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let qual = (!r.qual.is_empty()).then(|| encode_qual(&r.qual));
            let dst = match &r.dst {
                Dst::Node(n) => *n,
                Dst::Literal(v) => {
                    let e = v.encode();
                    let idx = lits.binary_search(&e).expect("interned");
                    NodeRef::literal(u32::try_from(idx).expect("checked"))
                }
            };
            Prep {
                key: SortKey {
                    src: r.src.0,
                    pred: r.pred,
                    dst: dst.0,
                    vf: r.vf,
                    vt: r.vt,
                    assert: r.assert,
                    qual_digest: qual_digest(qual.as_deref()),
                    method: r.method,
                    acl_class: r.acl_class,
                    doc_hash: r.doc_hash,
                    span_start: r.span_start,
                    span_len: r.span_len,
                    rule_id: r.rule_id,
                },
                input: i,
                qual,
            }
        })
        .collect();
    prep.sort_by(|a, b| a.key.cmp(&b.key).then(a.input.cmp(&b.input)));
    let mut kept: Vec<Prep> = Vec::with_capacity(prep.len());
    for p in prep {
        if let Some(last) = kept.last()
            && last.key == p.key
        {
            if rows[last.input] == rows[p.input] {
                continue;
            }
            return Err(BuildError::ConflictingDuplicate {
                a: last.input,
                b: p.input,
            });
        }
        kept.push(p);
    }
    let m = kept.len();
    let row = |e: usize| &rows[kept[e].input];

    // Forward CSR and predicate runs.
    let mut fwd_rows: Vec<u32> = Vec::new();
    let mut indptr: Vec<u64> = Vec::new();
    let mut predptr: Vec<u64> = Vec::new();
    let mut runs: Vec<(u16, u32)> = Vec::new();
    let mut group_count = 0u64;
    for (e, p) in kept.iter().enumerate() {
        let new_src = fwd_rows.last() != Some(&p.key.src);
        if new_src {
            fwd_rows.push(p.key.src);
            indptr.push(u64_of(e));
            predptr.push(u64_of(runs.len()));
        }
        if new_src || runs.last().map(|r| r.0) != Some(p.key.pred) {
            runs.push((p.key.pred, 0));
        }
        runs.last_mut().expect("run").1 += 1;
        if e == 0 || kept[e - 1].key.fact() != p.key.fact() {
            group_count += 1;
        }
    }
    indptr.push(u64_of(m));
    predptr.push(u64_of(runs.len()));

    // Time columns.
    let epoch = kept.iter().map(|p| p.key.vf).min().expect("non-empty");
    let mut time = Vec::with_capacity(2 * m);
    let mut timex = Vec::new();
    let mut timex_n = 0u64;
    let mut closed_eids = Vec::new();
    let mut closed_vt = Vec::new();
    for (e, p) in kept.iter().enumerate() {
        let eid = u32::try_from(e).expect("checked");
        let d = i64::from(p.key.vf) - i64::from(epoch);
        let code = u16::try_from(d).ok().filter(|&c| c != 0xFFFF);
        time.extend_from_slice(&code.unwrap_or(0xFFFF).to_le_bytes());
        if code.is_none() {
            timex.extend_from_slice(&u64::from(eid).to_le_bytes());
            timex.extend_from_slice(&p.key.vf.to_le_bytes());
            timex.extend_from_slice(&[0u8; 4]);
            timex_n += 1;
        }
        if p.key.vt != i32::MAX {
            closed_eids.push(eid);
            closed_vt.extend_from_slice(&p.key.vt.to_le_bytes());
        }
    }
    let mut closed = roaring_encode(&closed_eids);
    closed.extend_from_slice(&closed_vt);

    // Meta codes.
    let meta_of = |e: usize| {
        let r = row(e);
        (r.assert, r.method, r.flags, r.acl_class)
    };
    let meta_tab: Vec<(u8, u8, u8, u16)> = (0..m)
        .map(meta_of)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let meta_w: u32 = match meta_tab.len() {
        0..=256 => 8,
        257..=65536 => 16,
        _ => return Err(BuildError::Limit("more than 65536 meta codes")),
    };
    let edge_meta = pack(
        (0..m).map(|e| u64_of(meta_tab.binary_search(&meta_of(e)).expect("present"))),
        m,
        meta_w,
    );
    let mut meta_bytes = Vec::with_capacity(8 * meta_tab.len());
    for &(a, me, f, acl) in &meta_tab {
        meta_bytes.extend_from_slice(&[a, me, f, 0]);
        meta_bytes.extend_from_slice(&acl.to_le_bytes());
        meta_bytes.extend_from_slice(&[0, 0]);
    }

    // Generations.
    let gens: Vec<u32> = (0..m)
        .map(|e| row(e).born_gen)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let gen_w = ceil_log2(u64_of(gens.len()));

    // Qualifiers.
    let qual_eids: Vec<u32> = (0..m)
        .filter(|&e| kept[e].qual.is_some())
        .map(|e| u32::try_from(e).expect("checked"))
        .collect();

    // Provenance.
    let mut prov = Vec::with_capacity(16 * m);
    for e in 0..m {
        let r = row(e);
        let di = u32::try_from(doc_hashes.binary_search(&r.doc_hash).expect("present"))
            .expect("checked");
        prov.extend_from_slice(&di.to_le_bytes());
        prov.extend_from_slice(&r.span_start.to_le_bytes());
        prov.extend_from_slice(&r.rule_id.to_le_bytes());
        prov.extend_from_slice(&r.span_len.to_le_bytes());
        prov.extend_from_slice(&[0, 0]);
    }
    let mut docs_bytes = Vec::with_capacity(96 * docs_used.len());
    for d in &docs_used {
        docs_bytes.extend_from_slice(&d.doc_hash);
        docs_bytes.extend_from_slice(&d.source_id.to_le_bytes());
        docs_bytes.extend_from_slice(&d.acl_class.to_le_bytes());
        docs_bytes.extend_from_slice(&[0, 0]);
        docs_bytes.extend_from_slice(&d.pub_day.to_le_bytes());
        docs_bytes.extend_from_slice(&[0, 0, 0, 0]);
        docs_bytes.extend_from_slice(&d.uri_digest);
        docs_bytes.extend_from_slice(&d.sketch);
    }

    // Merkle.
    let lit_digests: Vec<[u8; 16]> = lits.iter().map(|l| literal_digest(l)).collect();
    let leaves: Vec<[u8; 32]> = kept
        .iter()
        .map(|p| {
            let r = &rows[p.input];
            let k = &p.key;
            let dst = NodeRef(k.dst);
            let dst_key = match dst.kind() {
                NodeKind::Literal => lit_digests[dst.index() as usize],
                _ => node_key(dict, dst).expect("checked"),
            };
            let core = row_core(&CoreFields {
                src_kind: r.src.kind() as u8,
                src_key: node_key(dict, r.src).expect("checked"),
                pred: k.pred,
                dst_kind: dst.kind() as u8,
                dst_key,
                vf: k.vf,
                vt: k.vt,
                assert: k.assert,
                method: k.method,
                flags: r.flags,
                qual_digest: k.qual_digest,
                doc_hash: &k.doc_hash,
                span_start: k.span_start,
                span_len: k.span_len,
                rule_id: k.rule_id,
                born_gen: r.born_gen,
            });
            format::leaf(&core, blind_key)
        })
        .collect();
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(|&a, &b| leaves[a].cmp(&leaves[b]).then(a.cmp(&b)));
    let mut pos = vec![0u64; m];
    for (p, &e) in order.iter().enumerate() {
        pos[e] = u64_of(p);
    }
    let sorted_leaves: Vec<[u8; 32]> = order.iter().map(|&e| leaves[e]).collect();
    let levels = merkle_levels(&sorted_leaves);
    let merkle_root = levels.last().expect("root")[0];
    let node_count: usize = levels.iter().map(Vec::len).sum();
    let nodes: Vec<u8> = levels.iter().flatten().flatten().copied().collect();
    let pos_w = ceil_log2(u64_of(m));

    // Files.
    let mut files: Vec<(u16, u64, u32, Vec<u8>)> = vec![
        (
            kind::FWD_ROWS,
            u64_of(fwd_rows.len()),
            0,
            fwd_rows.iter().flat_map(|x| x.to_le_bytes()).collect(),
        ),
        (
            kind::FWD_INDPTR,
            u64_of(indptr.len()),
            0,
            indptr.iter().flat_map(|x| x.to_le_bytes()).collect(),
        ),
        (
            kind::FWD_PREDPTR,
            u64_of(predptr.len()),
            0,
            predptr.iter().flat_map(|x| x.to_le_bytes()).collect(),
        ),
        (
            kind::FWD_PRED,
            u64_of(runs.len()),
            0,
            runs.iter()
                .flat_map(|&(p, l)| {
                    let mut b = [0u8; 8];
                    b[..2].copy_from_slice(&p.to_le_bytes());
                    b[4..].copy_from_slice(&l.to_le_bytes());
                    b
                })
                .collect(),
        ),
        (
            kind::FWD_ADJ,
            u64_of(m),
            32,
            pack(kept.iter().map(|p| u64::from(p.key.dst)), m, 32),
        ),
        (kind::EDGE_TIME, u64_of(m), 0, time),
        (kind::EDGE_TIMEX, timex_n, 0, timex),
        (kind::EDGE_CLOSED, u64_of(closed_eids.len()), 0, closed),
        (kind::EDGE_META, u64_of(m), meta_w, edge_meta),
        (kind::META_TAB, u64_of(meta_tab.len()), 0, meta_bytes),
        (kind::LIT_TAB, u64_of(lits.len()), 0, encode_offsets(&lits)),
        (kind::PROV_DAT, u64_of(m), 0, prov),
        (kind::DOCS_TAB, u64_of(docs_used.len()), 0, docs_bytes),
        (kind::MERKLE_NODES, u64_of(node_count), 0, nodes),
        (
            kind::MERKLE_POS,
            u64_of(m),
            pos_w,
            pack(pos.iter().copied(), m, pos_w),
        ),
    ];
    if gens.len() > 1 {
        files.push((
            kind::EDGE_GEN,
            u64_of(m),
            gen_w,
            pack(
                (0..m).map(|e| u64_of(gens.binary_search(&row(e).born_gen).expect("present"))),
                m,
                gen_w,
            ),
        ));
        files.push((
            kind::GEN_TAB,
            u64_of(gens.len()),
            0,
            gens.iter().flat_map(|g| g.to_le_bytes()).collect(),
        ));
    }
    if !qual_eids.is_empty() {
        let recs: Vec<Vec<u8>> = qual_eids
            .iter()
            .map(|&e| kept[e as usize].qual.clone().expect("qualified"))
            .collect();
        let mut b = roaring_encode(&qual_eids);
        b.extend_from_slice(&encode_offsets(&recs));
        files.push((kind::EDGE_QUAL, u64_of(qual_eids.len()), 0, b));
    }
    files.sort_by_key(|f| f.0);

    let mut out_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut entries = Vec::new();
    for (k, count, param, payload) in &files {
        let name = format::file_name(*k).expect("known kind");
        let bytes = encode_file(*k, *count, *param, payload);
        entries.push(FileEntry {
            kind: *k,
            name: name.to_owned(),
            len: u64_of(bytes.len()),
            payload_hash: blake3(payload),
        });
        out_files.push((name.to_owned(), bytes));
    }

    // Manifest.
    let mut stats_pred: BTreeMap<u16, u64> = BTreeMap::new();
    let mut stats_method: BTreeMap<u8, u64> = BTreeMap::new();
    let mut acl: BTreeSet<u16> = BTreeSet::new();
    for e in 0..m {
        let r = row(e);
        *stats_pred.entry(r.pred).or_default() += 1;
        *stats_method.entry(r.method).or_default() += 1;
        acl.insert(r.acl_class);
    }
    let bkid = format::blind_key_id(blind_key);
    let all_docs: Vec<[u8; 32]> = dmap.keys().copied().collect();
    let build_id = build_id(
        inputs,
        &packs,
        &sidecars,
        &all_docs,
        bkid,
        (ent_len, cset_len),
        &dict_digest,
    );
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        build_id,
        kind: "base".into(),
        id_epoch: inputs.id_epoch,
        dict_len: (ent_len, cset_len),
        dict_digest,
        ontology_ir_hash: inputs.ontology_ir_hash,
        compiler_version: inputs.compiler_version.clone(),
        config_hash: inputs.config_hash,
        stage_a: inputs.stage_a.clone(),
        parents: vec![],
        gen_min: gens[0],
        gen_max: *gens.last().expect("non-empty"),
        vt_epoch_day: epoch,
        row_count: u64_of(m),
        group_count,
        fwd_rows: u64_of(fwd_rows.len()),
        rev_rows: 0,
        acl_classes: acl.into_iter().collect(),
        methods: stats_method.keys().copied().collect(),
        merkle_root,
        merkle_leaf_count: u64_of(m),
        blind_key_id: bkid,
        files: entries,
        stats_pred: stats_pred.into_iter().collect(),
        stats_method: stats_method.into_iter().collect(),
        packs,
        sidecars,
    };
    let manifest_bytes = manifest.to_cbor();
    let segment_id = derive_key("setu.v1.segment", &[&manifest_bytes]);
    let sigs: Vec<_> = signers
        .iter()
        .map(|k| sign(k, SEGMENT_SIG_CONTEXT, &segment_id))
        .collect();
    out_files.push((MANIFEST_NAME.into(), manifest_bytes));
    out_files.push((SIG_NAME.into(), encode_sig_file(&sigs)));
    out_files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(BuiltSegment {
        segment_id,
        build_id,
        merkle_root,
        files: out_files,
    })
}

/// `n + 1` u64 offsets (relative to the start of the data area), then the
/// concatenated items.
fn encode_offsets(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0u64;
    out.extend_from_slice(&off.to_le_bytes());
    for it in items {
        off += u64_of(it.len());
        out.extend_from_slice(&off.to_le_bytes());
    }
    for it in items {
        out.extend_from_slice(it);
    }
    out
}

fn build_id(
    inputs: &BuildInputs,
    packs: &[PackRef],
    sidecars: &[SidecarEntry],
    doc_hashes: &[[u8; 32]],
    blind_key_id: [u8; 8],
    dict_len: (u32, u32),
    dict_digest: &[u8; 32],
) -> [u8; 32] {
    let b = |x: &[u8]| Value::Bytes(x.to_vec());
    let v = Value::Map(vec![
        (Value::text("ontology_ir_hash"), b(&inputs.ontology_ir_hash)),
        (
            Value::text("compiler_version"),
            Value::text(&inputs.compiler_version),
        ),
        (Value::text("config_hash"), b(&inputs.config_hash)),
        (
            Value::text("stage_a"),
            Value::Array(vec![
                b(&inputs.stage_a.parse_cache),
                b(&inputs.stage_a.text_cache),
                b(&inputs.stage_a.normaliser),
            ]),
        ),
        (
            Value::text("doc_hashes"),
            Value::Array(doc_hashes.iter().map(|h| b(h)).collect()),
        ),
        (
            Value::text("parent"),
            Value::Array(inputs.parent_generation.iter().map(|h| b(h)).collect()),
        ),
        (
            Value::text("target_gen"),
            Value::Uint(inputs.target_gen.into()),
        ),
        (Value::text("blind_key_id"), b(&blind_key_id)),
        (Value::text("id_epoch"), Value::Uint(inputs.id_epoch)),
        (
            Value::text("dict_len"),
            Value::Array(vec![
                Value::Uint(dict_len.0.into()),
                Value::Uint(dict_len.1.into()),
            ]),
        ),
        (Value::text("dict_digest"), b(dict_digest)),
        (
            Value::text("packs"),
            Value::Array(
                packs
                    .iter()
                    .map(|p| {
                        Value::Array(vec![
                            Value::text(&p.name),
                            Value::text(&p.version),
                            b(&p.pack_hash),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            Value::text("sidecars"),
            Value::Array(
                sidecars
                    .iter()
                    .map(|f| {
                        Value::Array(vec![Value::text(&f.name), Value::Uint(f.len), b(&f.hash)])
                    })
                    .collect(),
            ),
        ),
    ]);
    derive_key("setu.v1.build", &[&cbor::encode(&v)])
}
