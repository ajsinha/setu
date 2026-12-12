//! Segment reader: open with full validation (C.4, C.8), then read-only
//! accessors over shared mmaps.

use crate::error::SegmentError;
use crate::format::{
    self, CoreFields, HEADER_LEN, Header, KIND_OPTIONAL_BIT, MANIFEST_NAME, SIG_NAME, ceil_log2,
    kind, merkle_levels, packed_len, padding_is_zero, parse_header, rd_i32, rd_u16, rd_u32, rd_u64,
    roaring_decode, row_core, unpack,
};
use crate::manifest::Manifest;
use crate::types::{
    Dst, FLAG_HAS_QUAL, FLAGS_DEFINED, METHOD_MAX, NodeKeys, NodeKind, NodeRef, Row, TypedValue,
    decode_qual, dict_digest, literal_digest, node_key, qual_digest,
};
use crate::writer::SortKey;
use memmap2::Mmap;
use setu_cert::VerifyingKey;
use setu_cert::crc64::crc64_xz;
use setu_cert::hash::{blake3, derive_key, parse_hex32};
use setu_cert::sig::{SEGMENT_SIG_CONTEXT, decode_sig_file, verify_any};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::ops::Range;
use std::path::Path;

/// What the reader needs besides the directory.
#[derive(Clone, Copy)]
pub struct OpenOptions<'a> {
    /// Keys whose signature is accepted (C.8: at least one must verify).
    pub trusted_keys: &'a [VerifyingKey],
    /// Node dictionary covering the manifest's prefix (needed to recompute
    /// leaves).
    pub dict: &'a dyn NodeKeys,
    /// Blind key; must match `blind_key_id`.
    pub blind_key: &'a [u8; 32],
}

/// Per-row metadata from `meta.tab`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Meta {
    /// Assertion bits.
    pub assert: u8,
    /// Method.
    pub method: u8,
    /// Flags.
    pub flags: u8,
    /// ACL class.
    pub acl_class: u16,
}

/// Required file kinds (always written).
const REQUIRED: &[u16] = &[
    kind::FWD_ROWS,
    kind::FWD_INDPTR,
    kind::FWD_PREDPTR,
    kind::FWD_PRED,
    kind::FWD_ADJ,
    kind::EDGE_TIME,
    kind::EDGE_TIMEX,
    kind::EDGE_CLOSED,
    kind::EDGE_META,
    kind::META_TAB,
    kind::LIT_TAB,
    kind::PROV_DAT,
    kind::DOCS_TAB,
    kind::MERKLE_NODES,
    kind::MERKLE_POS,
];

/// Kinds that may additionally appear.
const OPTIONAL: &[u16] = &[kind::EDGE_GEN, kind::GEN_TAB, kind::EDGE_QUAL];

/// An open, fully validated segment. Read-only.
pub struct Segment {
    id: [u8; 32],
    manifest: Manifest,
    maps: BTreeMap<u16, (Header, Mmap)>,
    rows: u64,
    meta_w: u32,
    gen_w: u32,
    meta_tab: Vec<Meta>,
    gen_tab: Vec<u32>,
    timex: Vec<(u64, i32)>,
    closed: Vec<(u32, i32)>,
    qual: Vec<(u32, Vec<(u16, TypedValue)>)>,
    lits: Vec<TypedValue>,
}

fn io_err(file: &str, e: &std::io::Error) -> SegmentError {
    SegmentError::Io {
        file: file.to_owned(),
        kind: e.kind(),
    }
}

/// Maps a segment file read-only.
///
/// This is the crate's only `unsafe`. Mapping is sound as long as the file
/// is not modified or truncated while mapped. C.8 ("Serve") guarantees
/// that: segment files are immutable once installed and are removed only by
/// unlink, which keeps existing mappings valid.
#[allow(unsafe_code)]
fn map_file(file: &File) -> std::io::Result<Mmap> {
    // SAFETY: see the function documentation; the mapping is read-only.
    unsafe { Mmap::map(file) }
}

fn inv(file: &'static str, what: &'static str) -> SegmentError {
    SegmentError::Invariant { file, what }
}

fn name_of(k: u16) -> &'static str {
    format::file_name(k).unwrap_or("?")
}

impl Segment {
    /// Opens the segment directory `dir` (named by its `segment_id`),
    /// verifying signature, manifest, every file header and hash, every
    /// structural invariant of C.4 that applies to this subset, and the
    /// Merkle root.
    ///
    /// # Errors
    /// [`SegmentError`]; its [`code`](SegmentError::code) is always
    /// `SEGMENT_INVALID`.
    pub fn open(dir: &Path, opts: &OpenOptions<'_>) -> Result<Segment, SegmentError> {
        let dir_id = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_hex32)
            .ok_or(SegmentError::BadDirName)?;
        let mbytes =
            std::fs::read(dir.join(MANIFEST_NAME)).map_err(|e| io_err(MANIFEST_NAME, &e))?;
        let segment_id = derive_key("setu.v1.segment", &[&mbytes]);
        if segment_id != dir_id {
            return Err(SegmentError::SegmentIdMismatch);
        }
        let sbytes = std::fs::read(dir.join(SIG_NAME)).map_err(|e| io_err(SIG_NAME, &e))?;
        let sigs = decode_sig_file(&sbytes)?;

        let manifest = Manifest::parse(&mbytes)?;
        if manifest.format_version >> 8 != format::FORMAT_VERSION >> 8 {
            return Err(SegmentError::UnsupportedVersion(manifest.format_version));
        }
        if manifest.kind != "base" {
            return Err(SegmentError::Manifest("unsupported segment kind"));
        }
        if manifest.blind_key_id != format::blind_key_id(opts.blind_key) {
            return Err(SegmentError::BlindKey);
        }

        // Directory listing must equal the manifest's file list (C.4.1).
        let mut listed: BTreeSet<String> = manifest.files.iter().map(|f| f.name.clone()).collect();
        if listed.len() != manifest.files.len() {
            return Err(SegmentError::Manifest("duplicate file names"));
        }
        listed.insert(MANIFEST_NAME.into());
        listed.insert(SIG_NAME.into());
        if listed.len() != manifest.files.len() + 2 {
            return Err(SegmentError::Manifest("file list names a manifest file"));
        }
        let mut present = BTreeSet::new();
        for ent in std::fs::read_dir(dir).map_err(|e| io_err(".", &e))? {
            let ent = ent.map_err(|e| io_err(".", &e))?;
            let n = ent.file_name();
            let n = n
                .to_str()
                .ok_or_else(|| SegmentError::UnexpectedFile(n.to_string_lossy().into()))?;
            present.insert(n.to_owned());
        }
        if let Some(x) = present.difference(&listed).next() {
            return Err(SegmentError::UnexpectedFile(x.clone()));
        }
        if let Some(x) = listed.difference(&present).next() {
            return Err(SegmentError::MissingFile(x.clone()));
        }

        let mut maps = BTreeMap::new();
        for f in &manifest.files {
            let known = match format::file_name(f.kind) {
                Some(n) => {
                    if n != f.name {
                        return Err(SegmentError::Manifest("file name does not match kind"));
                    }
                    if !REQUIRED.contains(&f.kind) && !OPTIONAL.contains(&f.kind) {
                        return Err(SegmentError::UnexpectedFile(f.name.clone()));
                    }
                    true
                }
                None if f.kind & KIND_OPTIONAL_BIT == 0 => {
                    return Err(SegmentError::UnknownKind(f.kind));
                }
                None => false,
            };
            if f.name.contains('/') || f.name == "." || f.name == ".." {
                return Err(SegmentError::Manifest("bad file name"));
            }
            let file = File::open(dir.join(&f.name)).map_err(|e| io_err(&f.name, &e))?;
            let len = file.metadata().map_err(|e| io_err(&f.name, &e))?.len();
            if len != f.len || len < HEADER_LEN as u64 {
                return Err(SegmentError::Length {
                    file: f.name.clone(),
                });
            }
            let map = map_file(&file).map_err(|e| io_err(&f.name, &e))?;
            if map.len() as u64 != len {
                return Err(SegmentError::Length {
                    file: f.name.clone(),
                });
            }
            let hdr_err = |what| SegmentError::Header {
                file: f.name.clone(),
                what,
            };
            let h = parse_header(&map).map_err(hdr_err)?;
            if h.version != manifest.format_version {
                return Err(hdr_err("version differs from manifest"));
            }
            if h.kind != f.kind {
                return Err(hdr_err("kind differs from manifest"));
            }
            let payload = &map[HEADER_LEN..];
            let ph = blake3(payload);
            if ph != h.hash || ph != f.payload_hash {
                return Err(SegmentError::PayloadHash {
                    file: f.name.clone(),
                });
            }
            if crc64_xz(payload) != h.crc {
                return Err(SegmentError::Crc {
                    file: f.name.clone(),
                });
            }
            // Unknown optional files are verified and then ignored (C.7).
            if known {
                maps.insert(f.kind, (h, map));
            }
        }
        for k in REQUIRED {
            if !maps.contains_key(k) {
                return Err(SegmentError::MissingFile(name_of(*k).into()));
            }
        }
        // Signature last among the file-level checks: it is the costliest,
        // and nothing above trusts the unsigned bytes beyond bounded parsing.
        verify_any(&sigs, opts.trusted_keys, SEGMENT_SIG_CONTEXT, &segment_id)?;

        let mut seg = Segment {
            id: segment_id,
            rows: manifest.row_count,
            manifest,
            maps,
            meta_w: 8,
            gen_w: 0,
            meta_tab: vec![],
            gen_tab: vec![],
            timex: vec![],
            closed: vec![],
            qual: vec![],
            lits: vec![],
        };
        seg.validate(opts)?;
        Ok(seg)
    }

    fn payload(&self, k: u16) -> &[u8] {
        self.maps.get(&k).map_or(&[], |(_, m)| &m[HEADER_LEN..])
    }

    fn header(&self, k: u16) -> Result<&Header, SegmentError> {
        self.maps
            .get(&k)
            .map(|(h, _)| h)
            .ok_or_else(|| SegmentError::MissingFile(name_of(k).into()))
    }

    fn hdr_err(k: u16, what: &'static str) -> SegmentError {
        SegmentError::Header {
            file: name_of(k).into(),
            what,
        }
    }

    /// Fixed-size elements: count, param 0, exact length.
    fn fixed(&self, k: u16, count: u64, size: u64) -> Result<(), SegmentError> {
        let h = self.header(k)?;
        if h.count != count {
            return Err(Self::hdr_err(k, "element_count wrong"));
        }
        if h.param != 0 {
            return Err(Self::hdr_err(k, "param must be 0"));
        }
        if count.checked_mul(size) != Some(self.payload(k).len() as u64) {
            return Err(SegmentError::Length {
                file: name_of(k).into(),
            });
        }
        Ok(())
    }

    /// Bit-packed elements: count, param = width, exact length, zero padding.
    fn packed(&self, k: u16, count: u64, w: u32) -> Result<(), SegmentError> {
        let h = self.header(k)?;
        if h.count != count {
            return Err(Self::hdr_err(k, "element_count wrong"));
        }
        if h.param != w {
            return Err(Self::hdr_err(k, "param (bit width) wrong"));
        }
        let p = self.payload(k);
        if packed_len(count, w) != Some(p.len() as u64) {
            return Err(SegmentError::Length {
                file: name_of(k).into(),
            });
        }
        if !padding_is_zero(p, count, w) {
            return Err(inv(name_of(k), "padding bits not zero"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn validate(&mut self, opts: &OpenOptions<'_>) -> Result<(), SegmentError> {
        let man = self.manifest.clone();
        let bad = SegmentError::Manifest;
        let m = man.row_count;
        if m == 0 || u32::try_from(m).is_err() {
            return Err(bad("row_count out of range"));
        }
        let mu = usize::try_from(m).map_err(|_| bad("row_count out of range"))?;
        if man.rev_rows != 0 || !man.parents.is_empty() || man.merkle_leaf_count != m {
            return Err(bad("counts inconsistent"));
        }

        // Dictionary prefix.
        let (de, dc) = man.dict_len;
        if opts.dict.entity_count() < de || opts.dict.cset_count() < dc {
            return Err(SegmentError::Dictionary("shorter than manifest prefix"));
        }
        if dict_digest(opts.dict, de, dc) != Some(man.dict_digest) {
            return Err(SegmentError::Dictionary("digest mismatch"));
        }
        let node_ok = |n: NodeRef| match n.kind() {
            NodeKind::Entity => n.index() < de,
            NodeKind::Cset => n.index() < dc,
            _ => false,
        };

        // Forward CSR (C.4.2, 3, 4).
        let r = man.fwd_rows;
        if r == 0 || r > m {
            return Err(bad("fwd_rows out of range"));
        }
        let ru = usize::try_from(r).map_err(|_| bad("fwd_rows out of range"))?;
        self.fixed(kind::FWD_ROWS, r, 4)?;
        self.fixed(kind::FWD_INDPTR, r + 1, 8)?;
        self.fixed(kind::FWD_PREDPTR, r + 1, 8)?;
        let nruns = self.header(kind::FWD_PRED)?.count;
        self.fixed(kind::FWD_PRED, nruns, 8)?;
        let rows_p = self.payload(kind::FWD_ROWS);
        let ind_p = self.payload(kind::FWD_INDPTR);
        let pp_p = self.payload(kind::FWD_PREDPTR);
        let pred_p = self.payload(kind::FWD_PRED);
        let mut src_of = vec![0u32; mu];
        let mut pred_of = vec![0u16; mu];
        if rd_u64(ind_p, 0) != 0 || rd_u64(pp_p, 0) != 0 {
            return Err(inv("fwd.indptr", "first offset not 0"));
        }
        if rd_u64(ind_p, 8 * ru) != m || rd_u64(pp_p, 8 * ru) != nruns {
            return Err(inv("fwd.indptr", "last offset wrong"));
        }
        for i in 0..ru {
            let src = rd_u32(rows_p, 4 * i);
            if !node_ok(NodeRef(src)) {
                return Err(inv("fwd.rows", "source outside dictionary prefix"));
            }
            if i > 0 && rd_u32(rows_p, 4 * (i - 1)) >= src {
                return Err(inv("fwd.rows", "not strictly ascending"));
            }
            let (a, b) = (rd_u64(ind_p, 8 * i), rd_u64(ind_p, 8 * i + 8));
            let (pa, pb) = (rd_u64(pp_p, 8 * i), rd_u64(pp_p, 8 * i + 8));
            if a >= b || b > m {
                return Err(inv("fwd.indptr", "not strictly increasing"));
            }
            if pa >= pb || pb > nruns {
                return Err(inv("fwd.predptr", "not strictly increasing"));
            }
            let mut eid = a;
            let mut prev_pred: Option<u16> = None;
            for run in pa..pb {
                let o = usize::try_from(run).map_err(|_| inv("fwd.pred", "range"))? * 8;
                let pred = rd_u16(pred_p, o);
                let len = u64::from(rd_u32(pred_p, o + 4));
                if rd_u16(pred_p, o + 2) != 0 {
                    return Err(inv("fwd.pred", "zero field not zero"));
                }
                if prev_pred.is_some_and(|p| p >= pred) {
                    return Err(inv("fwd.pred", "runs not ascending"));
                }
                prev_pred = Some(pred);
                if len == 0 || eid + len > b {
                    return Err(inv("fwd.pred", "run lengths do not sum to row length"));
                }
                for e in eid..eid + len {
                    let e = usize::try_from(e).map_err(|_| inv("fwd.pred", "range"))?;
                    src_of[e] = src;
                    pred_of[e] = pred;
                }
                eid += len;
            }
            if eid != b {
                return Err(inv("fwd.pred", "run lengths do not sum to row length"));
            }
        }

        // meta.tab and edge.meta (C.4.7).
        let nmeta = self.header(kind::META_TAB)?.count;
        if nmeta == 0 || nmeta > 65536 {
            return Err(inv("meta.tab", "size out of range"));
        }
        self.fixed(kind::META_TAB, nmeta, 8)?;
        let mt = self.payload(kind::META_TAB);
        let mut meta_tab = Vec::new();
        for c in mt.as_chunks::<8>().0 {
            if c[3] != 0 || c[6] != 0 || c[7] != 0 {
                return Err(inv("meta.tab", "zero field not zero"));
            }
            let e = Meta {
                assert: c[0],
                method: c[1],
                flags: c[2],
                acl_class: u16::from_le_bytes([c[4], c[5]]),
            };
            if e.method > METHOD_MAX || e.flags & !FLAGS_DEFINED != 0 {
                return Err(inv("meta.tab", "bad method or flags"));
            }
            if meta_tab.last().is_some_and(|p| *p >= e) {
                return Err(inv("meta.tab", "not sorted and unique"));
            }
            meta_tab.push(e);
        }
        let meta_w = if nmeta <= 256 { 8 } else { 16 };
        self.packed(kind::EDGE_META, m, meta_w)?;
        let em = self.payload(kind::EDGE_META);
        let mut meta_used = vec![false; meta_tab.len()];
        let mut meta_code = vec![0u16; mu];
        for e in 0..m {
            let c = unpack(em, e, meta_w);
            if c >= nmeta {
                return Err(inv("edge.meta", "code out of range"));
            }
            let c = u16::try_from(c).map_err(|_| inv("edge.meta", "code out of range"))?;
            meta_used[usize::from(c)] = true;
            meta_code[usize::try_from(e).map_err(|_| inv("edge.meta", "range"))?] = c;
        }
        if meta_used.contains(&false) {
            return Err(inv("meta.tab", "unused entry"));
        }

        // Generations (C.4.7, 8).
        let has_gen = self.maps.contains_key(&kind::EDGE_GEN);
        let has_gtab = self.maps.contains_key(&kind::GEN_TAB);
        if man.gen_min == 0 || man.gen_min > man.gen_max {
            return Err(bad("gen range invalid"));
        }
        let mut gen_tab = Vec::new();
        let mut gen_w = 0;
        if man.gen_min == man.gen_max {
            if has_gen || has_gtab {
                return Err(SegmentError::UnexpectedFile("edge.gen".into()));
            }
        } else {
            if !has_gen || !has_gtab {
                return Err(SegmentError::MissingFile("edge.gen".into()));
            }
            let n = self.header(kind::GEN_TAB)?.count;
            if n < 2 || n > m {
                return Err(inv("gen.tab", "size out of range"));
            }
            self.fixed(kind::GEN_TAB, n, 4)?;
            let gp = self.payload(kind::GEN_TAB);
            for c in gp.as_chunks::<4>().0 {
                let g = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                if gen_tab.last().is_some_and(|&p| p >= g) {
                    return Err(inv("gen.tab", "not strictly ascending"));
                }
                gen_tab.push(g);
            }
            if gen_tab[0] != man.gen_min || gen_tab.last() != Some(&man.gen_max) {
                return Err(inv("gen.tab", "range differs from manifest"));
            }
            gen_w = ceil_log2(n);
            self.packed(kind::EDGE_GEN, m, gen_w)?;
            let eg = self.payload(kind::EDGE_GEN);
            let mut used = vec![false; gen_tab.len()];
            for e in 0..m {
                let c = unpack(eg, e, gen_w);
                if c >= n {
                    return Err(inv("edge.gen", "code out of range"));
                }
                used[usize::try_from(c).map_err(|_| inv("edge.gen", "range"))?] = true;
            }
            if used.contains(&false) {
                return Err(inv("gen.tab", "unused entry"));
            }
        }

        // lit.tab.
        let nlit = self.header(kind::LIT_TAB)?.count;
        if self.header(kind::LIT_TAB)?.param != 0 {
            return Err(Self::hdr_err(kind::LIT_TAB, "param must be 0"));
        }
        let lits_raw = parse_offsets(self.payload(kind::LIT_TAB), nlit)
            .ok_or_else(|| inv("lit.tab", "bad offsets"))?;
        if nlit > u64::from(crate::types::MAX_NODE_INDEX) + 1 {
            return Err(inv("lit.tab", "too many literals"));
        }
        let mut lits = Vec::with_capacity(lits_raw.len());
        let mut lit_digests = Vec::with_capacity(lits_raw.len());
        for (i, raw) in lits_raw.iter().enumerate() {
            match TypedValue::decode(raw) {
                Some((v, len)) if len == raw.len() => lits.push(v),
                _ => return Err(inv("lit.tab", "bad typed value")),
            }
            if i > 0 && lits_raw[i - 1] >= *raw {
                return Err(inv("lit.tab", "not sorted and unique"));
            }
            lit_digests.push(literal_digest(raw));
        }

        // fwd.adj (C.4.6).
        self.packed(kind::FWD_ADJ, m, 32)?;
        let adj = self.payload(kind::FWD_ADJ);
        let mut lit_used = vec![false; lits.len()];
        for e in 0..m {
            let d = NodeRef(u32::try_from(unpack(adj, e, 32)).map_err(|_| inv("fwd.adj", "w"))?);
            match d.kind() {
                NodeKind::Literal if u64::from(d.index()) < nlit => {
                    lit_used[d.index() as usize] = true;
                }
                NodeKind::Entity | NodeKind::Cset if node_ok(d) => {}
                _ => return Err(inv("fwd.adj", "destination out of range")),
            }
        }
        if lit_used.contains(&false) {
            return Err(inv("lit.tab", "unused literal"));
        }

        // docs.tab and prov.dat (C.4.11).
        let ndocs = self.header(kind::DOCS_TAB)?.count;
        self.fixed(kind::DOCS_TAB, ndocs, 96)?;
        let dp = self.payload(kind::DOCS_TAB);
        for (i, c) in dp.as_chunks::<96>().0.iter().enumerate() {
            if c[38..40] != [0, 0] || c[44..48] != [0, 0, 0, 0] {
                return Err(inv("docs.tab", "zero field not zero"));
            }
            if i > 0 && dp[96 * (i - 1)..96 * (i - 1) + 32] >= c[..32] {
                return Err(inv("docs.tab", "not strictly ascending by doc_hash"));
            }
        }
        self.fixed(kind::PROV_DAT, m, 16)?;
        let pv = self.payload(kind::PROV_DAT);
        let mut doc_used = vec![false; dp.len() / 96];
        for c in pv.as_chunks::<16>().0 {
            let di = u64::from(rd_u32(c, 0));
            if di >= ndocs || c[14..16] != [0, 0] {
                return Err(inv("prov.dat", "bad doc_idx or zero field"));
            }
            doc_used[usize::try_from(di).map_err(|_| inv("prov.dat", "range"))?] = true;
        }
        if doc_used.contains(&false) {
            return Err(inv("docs.tab", "unused document"));
        }

        // Valid time (C.4.8).
        let epoch = man.vt_epoch_day;
        self.fixed(kind::EDGE_TIME, m, 2)?;
        let ntx = self.header(kind::EDGE_TIMEX)?.count;
        self.fixed(kind::EDGE_TIMEX, ntx, 16)?;
        let tp = self.payload(kind::EDGE_TIME);
        let mut timex = Vec::new();
        for c in self.payload(kind::EDGE_TIMEX).as_chunks::<16>().0 {
            let eid = rd_u64(c, 0);
            let vf = rd_i32(c, 8);
            if c[12..16] != [0, 0, 0, 0] || eid >= m {
                return Err(inv("edge.timex", "bad entry"));
            }
            if timex.last().is_some_and(|&(p, _)| p >= eid) {
                return Err(inv("edge.timex", "not strictly ascending"));
            }
            let eu = usize::try_from(eid).map_err(|_| inv("edge.timex", "range"))?;
            if rd_u16(tp, 2 * eu) != 0xFFFF || i64::from(vf) - i64::from(epoch) < 0xFFFF {
                return Err(inv("edge.timex", "entry not needed"));
            }
            timex.push((eid, vf));
        }
        let mut vf_of = vec![0i32; mu];
        let mut tx = timex.iter();
        let mut saw_epoch = false;
        for (e, vf_slot) in vf_of.iter_mut().enumerate() {
            let code = rd_u16(tp, 2 * e);
            *vf_slot = if code == 0xFFFF {
                match tx.next() {
                    Some(&(eid, vf)) if eid == e as u64 => vf,
                    _ => return Err(inv("edge.timex", "missing entry")),
                }
            } else {
                i32::try_from(i64::from(epoch) + i64::from(code))
                    .map_err(|_| inv("edge.time", "vf overflow"))?
            };
            saw_epoch |= *vf_slot == epoch;
        }
        if !saw_epoch {
            return Err(bad("vt_epoch_day is not the smallest vf"));
        }
        let mut vt_of = vec![i32::MAX; mu];
        let ncl = self.header(kind::EDGE_CLOSED)?.count;
        if self.header(kind::EDGE_CLOSED)?.param != 0 {
            return Err(Self::hdr_err(kind::EDGE_CLOSED, "param must be 0"));
        }
        let cp = self.payload(kind::EDGE_CLOSED);
        let (ceids, used) = roaring_decode(cp).map_err(|w| inv("edge.closed", w))?;
        if ceids.len() as u64 != ncl || cp.len() as u64 != used as u64 + 4 * ncl {
            return Err(SegmentError::Length {
                file: "edge.closed".into(),
            });
        }
        let mut closed = Vec::with_capacity(ceids.len());
        for (i, &eid) in ceids.iter().enumerate() {
            let vt = rd_i32(cp, used + 4 * i);
            let eu = eid as usize;
            if u64::from(eid) >= m || vt == i32::MAX || vt <= vf_of[eu] {
                return Err(inv("edge.closed", "bad closed row"));
            }
            vt_of[eu] = vt;
            closed.push((eid, vt));
        }
        for e in 0..mu {
            if vf_of[e] >= vt_of[e] {
                return Err(inv("edge.time", "vf >= vt"));
            }
        }

        // Qualifiers.
        let mut qual: Vec<(u32, Vec<(u16, TypedValue)>)> = Vec::new();
        let mut qual_rec: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        if self.maps.contains_key(&kind::EDGE_QUAL) {
            let h = *self.header(kind::EDGE_QUAL)?;
            if h.param != 0 {
                return Err(Self::hdr_err(kind::EDGE_QUAL, "param must be 0"));
            }
            let qp = self.payload(kind::EDGE_QUAL);
            let (qeids, used) = roaring_decode(qp).map_err(|w| inv("edge.qual", w))?;
            if qeids.is_empty() || qeids.len() as u64 != h.count {
                return Err(Self::hdr_err(kind::EDGE_QUAL, "element_count wrong"));
            }
            let recs = parse_offsets(&qp[used..], h.count)
                .ok_or_else(|| inv("edge.qual", "bad offsets"))?;
            for (&eid, rec) in qeids.iter().zip(recs) {
                if u64::from(eid) >= m {
                    return Err(inv("edge.qual", "eid out of range"));
                }
                let q = decode_qual(rec).ok_or_else(|| inv("edge.qual", "bad record"))?;
                qual.push((eid, q));
                qual_rec.insert(eid, rec.to_vec());
            }
        }

        // Canonical order, derived manifest fields, leaves (C.4.5, 7, 10).
        let mut prev: Option<SortKey> = None;
        let mut group_count = 0u64;
        let mut stats_pred: BTreeMap<u16, u64> = BTreeMap::new();
        let mut stats_method: BTreeMap<u8, u64> = BTreeMap::new();
        let mut acl: BTreeSet<u16> = BTreeSet::new();
        let mut leaves = Vec::with_capacity(mu);
        let eg = self.payload(kind::EDGE_GEN);
        for e in 0..mu {
            let mt = meta_tab[usize::from(meta_code[e])];
            let in_qual = qual_rec.get(&u32::try_from(e).unwrap_or(u32::MAX));
            if (mt.flags & FLAG_HAS_QUAL != 0) != in_qual.is_some() {
                return Err(inv("edge.qual", "flags bit 2 disagrees with edge.qual"));
            }
            let c = &pv[16 * e..16 * e + 16];
            let di = rd_u32(c, 0) as usize;
            let doc_hash: [u8; 32] = dp[96 * di..96 * di + 32]
                .try_into()
                .map_err(|_| inv("docs.tab", "range"))?;
            let dst = NodeRef(u32::try_from(unpack(adj, e as u64, 32)).unwrap_or(u32::MAX));
            let key = SortKey {
                src: src_of[e],
                pred: pred_of[e],
                dst: dst.0,
                vf: vf_of[e],
                vt: vt_of[e],
                assert: mt.assert,
                qual_digest: qual_digest(in_qual.map(Vec::as_slice)),
                method: mt.method,
                acl_class: mt.acl_class,
                doc_hash,
                span_start: rd_u32(c, 4),
                span_len: rd_u16(c, 12),
                rule_id: rd_u32(c, 8),
            };
            if let Some(p) = prev {
                if p >= key {
                    return Err(inv("fwd.adj", "rows not in canonical order"));
                }
                if p.fact() != key.fact() {
                    group_count += 1;
                }
            } else {
                group_count = 1;
            }
            *stats_pred.entry(key.pred).or_default() += 1;
            *stats_method.entry(key.method).or_default() += 1;
            acl.insert(key.acl_class);
            let born_gen = if gen_tab.is_empty() {
                man.gen_min
            } else {
                gen_tab[usize::try_from(unpack(eg, e as u64, gen_w)).unwrap_or(0)]
            };
            let src = NodeRef(key.src);
            let dst_key = match dst.kind() {
                NodeKind::Literal => lit_digests[dst.index() as usize],
                _ => node_key(opts.dict, dst).ok_or(SegmentError::Dictionary("missing key"))?,
            };
            let core = row_core(&CoreFields {
                src_kind: src.kind() as u8,
                src_key: node_key(opts.dict, src).ok_or(SegmentError::Dictionary("missing key"))?,
                pred: key.pred,
                dst_kind: dst.kind() as u8,
                dst_key,
                vf: key.vf,
                vt: key.vt,
                assert: key.assert,
                method: key.method,
                flags: mt.flags,
                qual_digest: key.qual_digest,
                doc_hash: &key.doc_hash,
                span_start: key.span_start,
                span_len: key.span_len,
                rule_id: key.rule_id,
                born_gen,
            });
            leaves.push(format::leaf(&core, opts.blind_key));
            prev = Some(key);
        }
        if group_count != man.group_count
            || acl.into_iter().collect::<Vec<_>>() != man.acl_classes
            || stats_method.keys().copied().collect::<Vec<_>>() != man.methods
            || stats_pred.into_iter().collect::<Vec<_>>() != man.stats_pred
            || stats_method.into_iter().collect::<Vec<_>>() != man.stats_method
        {
            return Err(bad("derived fields differ from rows"));
        }

        // Merkle tree (C.4.10, C.6).
        let pos_w = ceil_log2(m);
        self.packed(kind::MERKLE_POS, m, pos_w)?;
        let pp = self.payload(kind::MERKLE_POS);
        let mut order = vec![usize::MAX; mu];
        for e in 0..mu {
            let p = usize::try_from(unpack(pp, e as u64, pos_w)).unwrap_or(usize::MAX);
            if p >= mu || order[p] != usize::MAX {
                return Err(inv("merkle.pos", "not a permutation"));
            }
            order[p] = e;
        }
        for w in order.windows(2) {
            if (leaves[w[0]], w[0]) >= (leaves[w[1]], w[1]) {
                return Err(SegmentError::Merkle);
            }
        }
        let sorted: Vec<[u8; 32]> = order.iter().map(|&e| leaves[e]).collect();
        let levels = merkle_levels(&sorted);
        let nodes: Vec<u8> = levels.iter().flatten().flatten().copied().collect();
        let count: usize = levels.iter().map(Vec::len).sum();
        self.fixed(kind::MERKLE_NODES, count as u64, 32)?;
        if self.payload(kind::MERKLE_NODES) != nodes.as_slice()
            || levels.last().map(|l| l[0]) != Some(man.merkle_root)
        {
            return Err(SegmentError::Merkle);
        }

        self.meta_w = meta_w;
        self.gen_w = gen_w;
        self.meta_tab = meta_tab;
        self.gen_tab = gen_tab;
        self.timex = timex;
        self.closed = closed;
        self.qual = qual;
        self.lits = lits;
        Ok(())
    }

    /// The segment id.
    #[must_use]
    pub fn segment_id(&self) -> [u8; 32] {
        self.id
    }

    /// The manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Number of rows `M`.
    #[must_use]
    pub fn row_count(&self) -> u64 {
        self.rows
    }

    fn r(&self) -> usize {
        self.payload(kind::FWD_ROWS).len() / 4
    }

    fn src_index(&self, src: NodeRef) -> Option<usize> {
        let p = self.payload(kind::FWD_ROWS);
        let (mut lo, mut hi) = (0usize, self.r());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match rd_u32(p, 4 * mid).cmp(&src.0) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn indptr(&self, i: usize) -> u64 {
        rd_u64(self.payload(kind::FWD_INDPTR), 8 * i)
    }

    fn predptr(&self, i: usize) -> usize {
        usize::try_from(rd_u64(self.payload(kind::FWD_PREDPTR), 8 * i)).unwrap_or(usize::MAX)
    }

    /// Local eids of all rows with source `src` (empty if none).
    #[must_use]
    pub fn out_edges_all(&self, src: NodeRef) -> Range<u64> {
        match self.src_index(src) {
            Some(i) => self.indptr(i)..self.indptr(i + 1),
            None => 0..0,
        }
    }

    /// Local eids of rows with source `src` and predicate `pred`.
    #[must_use]
    pub fn out_edges(&self, src: NodeRef, pred: u16) -> Range<u64> {
        let Some(i) = self.src_index(src) else {
            return 0..0;
        };
        let pp = self.payload(kind::FWD_PRED);
        let mut eid = self.indptr(i);
        for run in self.predptr(i)..self.predptr(i + 1) {
            let p = rd_u16(pp, 8 * run);
            let len = u64::from(rd_u32(pp, 8 * run + 4));
            if p == pred {
                return eid..eid + len;
            }
            if p > pred {
                break;
            }
            eid += len;
        }
        0..0
    }

    /// Destination `NodeRef` of row `eid`.
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn dst(&self, eid: u64) -> NodeRef {
        assert!(eid < self.rows, "eid out of range");
        NodeRef(u32::try_from(unpack(self.payload(kind::FWD_ADJ), eid, 32)).unwrap_or(u32::MAX))
    }

    /// Literal value for a literal `NodeRef`.
    #[must_use]
    pub fn literal(&self, n: NodeRef) -> Option<&TypedValue> {
        (n.kind() == NodeKind::Literal)
            .then(|| self.lits.get(n.index() as usize))
            .flatten()
    }

    /// Valid-from day of row `eid`.
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn vf(&self, eid: u64) -> i32 {
        assert!(eid < self.rows, "eid out of range");
        let code = rd_u16(
            self.payload(kind::EDGE_TIME),
            usize::try_from(eid).unwrap_or(usize::MAX) * 2,
        );
        if code == 0xFFFF {
            let i = self
                .timex
                .binary_search_by_key(&eid, |&(e, _)| e)
                .expect("validated");
            self.timex[i].1
        } else {
            self.manifest.vt_epoch_day + i32::from(code)
        }
    }

    /// Valid-to day of row `eid` (`i32::MAX` = open).
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn vt(&self, eid: u64) -> i32 {
        assert!(eid < self.rows, "eid out of range");
        let e = u32::try_from(eid).unwrap_or(u32::MAX);
        match self.closed.binary_search_by_key(&e, |&(x, _)| x) {
            Ok(i) => self.closed[i].1,
            Err(_) => i32::MAX,
        }
    }

    /// Valid-time visibility (B.3): `vf ≤ valid_at < vt`.
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn visible(&self, eid: u64, valid_at: i32) -> bool {
        self.vf(eid) <= valid_at && valid_at < self.vt(eid)
    }

    /// Metadata of row `eid`.
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn meta(&self, eid: u64) -> Meta {
        assert!(eid < self.rows, "eid out of range");
        let c = unpack(self.payload(kind::EDGE_META), eid, self.meta_w);
        self.meta_tab[usize::try_from(c).unwrap_or(usize::MAX)]
    }

    /// Reconstructs row `eid` in full.
    ///
    /// # Panics
    /// If `eid ≥ M`.
    #[must_use]
    pub fn row(&self, eid: u64) -> Row {
        assert!(eid < self.rows, "eid out of range");
        // Source: last i with indptr[i] <= eid.
        let (mut lo, mut hi) = (0usize, self.r());
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.indptr(mid) <= eid {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let src = NodeRef(rd_u32(self.payload(kind::FWD_ROWS), 4 * lo));
        let pp = self.payload(kind::FWD_PRED);
        let mut start = self.indptr(lo);
        let mut pred = 0;
        for run in self.predptr(lo)..self.predptr(lo + 1) {
            let len = u64::from(rd_u32(pp, 8 * run + 4));
            if eid < start + len {
                pred = rd_u16(pp, 8 * run);
                break;
            }
            start += len;
        }
        let d = self.dst(eid);
        let dst = match self.literal(d) {
            Some(v) => Dst::Literal(v.clone()),
            None => Dst::Node(d),
        };
        let mt = self.meta(eid);
        let eu = usize::try_from(eid).unwrap_or(usize::MAX);
        let pv = &self.payload(kind::PROV_DAT)[16 * eu..16 * eu + 16];
        let di = rd_u32(pv, 0) as usize;
        let mut doc_hash = [0u8; 32];
        doc_hash.copy_from_slice(&self.payload(kind::DOCS_TAB)[96 * di..96 * di + 32]);
        let born_gen = if self.gen_tab.is_empty() {
            self.manifest.gen_min
        } else {
            let c = unpack(self.payload(kind::EDGE_GEN), eid, self.gen_w);
            self.gen_tab[usize::try_from(c).unwrap_or(usize::MAX)]
        };
        let e32 = u32::try_from(eid).unwrap_or(u32::MAX);
        let qual = match self.qual.binary_search_by_key(&e32, |(e, _)| *e) {
            Ok(i) => self.qual[i].1.clone(),
            Err(_) => vec![],
        };
        Row {
            src,
            pred,
            dst,
            vf: self.vf(eid),
            vt: self.vt(eid),
            assert: mt.assert,
            method: mt.method,
            flags: mt.flags,
            qual,
            acl_class: mt.acl_class,
            born_gen,
            doc_hash,
            span_start: rd_u32(pv, 4),
            span_len: rd_u16(pv, 12),
            rule_id: rd_u32(pv, 8),
        }
    }
}

/// Parses `n + 1` u64 offsets followed by a data area; offsets must start at
/// 0, increase strictly and end at the data length. Returns the items.
fn parse_offsets(b: &[u8], n: u64) -> Option<Vec<&[u8]>> {
    let n = usize::try_from(n).ok()?;
    let head = n.checked_add(1)?.checked_mul(8)?;
    if b.len() < head {
        return None;
    }
    let data = &b[head..];
    let off = |i: usize| usize::try_from(rd_u64(b, 8 * i)).ok();
    if off(0)? != 0 || off(n)? != data.len() {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (a, z) = (off(i)?, off(i + 1)?);
        if a >= z {
            return None;
        }
        out.push(data.get(a..z)?);
    }
    Some(out)
}
