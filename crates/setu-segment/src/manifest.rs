//! `manifest.core.cbor` (C.2).

use crate::error::SegmentError;
use setu_cert::cbor::{self, Value};

/// Stage A cache hashes (C.2).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct StageA {
    /// Parse cache hash.
    pub parse_cache: [u8; 32],
    /// Text-extraction cache hash.
    pub text_cache: [u8; 32],
    /// Normaliser version hash.
    pub normaliser: [u8; 32],
}

impl StageA {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::text("parse_cache"), b32(&self.parse_cache)),
            (Value::text("text_cache"), b32(&self.text_cache)),
            (Value::text("normaliser"), b32(&self.normaliser)),
        ])
    }
}

/// One entry of `files`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// File kind.
    pub kind: u16,
    /// File name.
    pub name: String,
    /// Whole file length in bytes.
    pub len: u64,
    /// BLAKE3 of the payload.
    pub payload_hash: [u8; 32],
}

/// One entry of `packs` (H.3): a pack the segment was built from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackRef {
    /// Pack name.
    pub name: String,
    /// Pack semantic version.
    pub version: String,
    /// `pack_hash` (H.3).
    pub pack_hash: [u8; 32],
}

/// One entry of `sidecars`: a file outside the segment directory that a
/// reader needs to interpret the rows (node dictionary, node names), bound
/// to the signed manifest by length and BLAKE3 of its whole content.
///
/// Extension to C.2 for the time before generation manifests exist (B.4
/// places the node dictionary and node table in the generation, named by
/// hash). Readers MUST check every listed sidecar before using it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarEntry {
    /// File name, resolved in the directory that contains the segment.
    pub name: String,
    /// Whole file length in bytes.
    pub len: u64,
    /// BLAKE3 of the whole file.
    pub hash: [u8; 32],
}

/// True for a plain file name: non-empty, no path separator, not `.`/`..`.
#[must_use]
pub fn is_plain_name(n: &str) -> bool {
    !n.is_empty() && !n.contains(['/', '\\', '\0']) && n != "." && n != ".."
}

/// The decoded manifest. Field meanings follow C.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub format_version: u16,
    pub build_id: [u8; 32],
    pub kind: String,
    pub id_epoch: u64,
    /// Dictionary prefix: (entity count, candidate-set count).
    pub dict_len: (u32, u32),
    pub dict_digest: [u8; 32],
    pub ontology_ir_hash: [u8; 32],
    pub compiler_version: String,
    pub config_hash: [u8; 32],
    pub stage_a: StageA,
    /// Base builds: empty.
    pub parents: Vec<[u8; 32]>,
    pub gen_min: u32,
    pub gen_max: u32,
    pub vt_epoch_day: i32,
    pub row_count: u64,
    pub group_count: u64,
    pub fwd_rows: u64,
    pub rev_rows: u64,
    pub acl_classes: Vec<u16>,
    pub methods: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub merkle_leaf_count: u64,
    pub blind_key_id: [u8; 8],
    pub files: Vec<FileEntry>,
    /// Rows per predicate, ascending by predicate.
    pub stats_pred: Vec<(u16, u64)>,
    /// Rows per method, ascending by method.
    pub stats_method: Vec<(u8, u64)>,
    /// Packs the segment was built from (H.3), sorted, unique.
    pub packs: Vec<PackRef>,
    /// Sidecar files bound to this segment, sorted by name, unique.
    pub sidecars: Vec<SidecarEntry>,
}

fn b32(b: &[u8; 32]) -> Value {
    Value::Bytes(b.to_vec())
}

fn t(s: &str) -> Value {
    Value::text(s)
}

impl Manifest {
    /// Canonical CBOR bytes.
    #[must_use]
    pub fn to_cbor(&self) -> Vec<u8> {
        let u = |x: u64| Value::Uint(x);
        let count_map =
            |it: Vec<(u64, u64)>| Value::Map(it.into_iter().map(|(k, v)| (u(k), u(v))).collect());
        let v = Value::Map(vec![
            (t("format_version"), u(self.format_version.into())),
            (t("build_id"), b32(&self.build_id)),
            (t("kind"), t(&self.kind)),
            (t("id_epoch"), u(self.id_epoch)),
            (
                t("dict_len"),
                Value::Array(vec![u(self.dict_len.0.into()), u(self.dict_len.1.into())]),
            ),
            (t("dict_digest"), b32(&self.dict_digest)),
            (t("ontology_ir_hash"), b32(&self.ontology_ir_hash)),
            (t("compiler_version"), t(&self.compiler_version)),
            (t("config_hash"), b32(&self.config_hash)),
            (t("stage_a"), self.stage_a.to_value()),
            (
                t("parents"),
                Value::Array(self.parents.iter().map(b32).collect()),
            ),
            (t("gen_min"), u(self.gen_min.into())),
            (t("gen_max"), u(self.gen_max.into())),
            (t("vt_epoch_day"), Value::int(self.vt_epoch_day.into())),
            (t("row_count"), u(self.row_count)),
            (t("group_count"), u(self.group_count)),
            (t("fwd_rows"), u(self.fwd_rows)),
            (t("rev_rows"), u(self.rev_rows)),
            (
                t("acl_classes"),
                Value::Array(self.acl_classes.iter().map(|&c| u(c.into())).collect()),
            ),
            (
                t("methods"),
                Value::Array(self.methods.iter().map(|&c| u(c.into())).collect()),
            ),
            (t("merkle_root"), b32(&self.merkle_root)),
            (t("merkle_leaf_count"), u(self.merkle_leaf_count)),
            (t("blind_key_id"), Value::Bytes(self.blind_key_id.to_vec())),
            (
                t("files"),
                Value::Array(
                    self.files
                        .iter()
                        .map(|f| {
                            Value::Array(vec![
                                u(f.kind.into()),
                                t(&f.name),
                                u(f.len),
                                b32(&f.payload_hash),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                t("packs"),
                Value::Array(
                    self.packs
                        .iter()
                        .map(|p| Value::Array(vec![t(&p.name), t(&p.version), b32(&p.pack_hash)]))
                        .collect(),
                ),
            ),
            (
                t("sidecars"),
                Value::Array(
                    self.sidecars
                        .iter()
                        .map(|f| Value::Array(vec![t(&f.name), u(f.len), b32(&f.hash)]))
                        .collect(),
                ),
            ),
            (
                t("stats"),
                Value::Map(vec![
                    (
                        t("per_pred"),
                        count_map(
                            self.stats_pred
                                .iter()
                                .map(|&(k, v)| (k.into(), v))
                                .collect(),
                        ),
                    ),
                    (
                        t("per_method"),
                        count_map(
                            self.stats_method
                                .iter()
                                .map(|&(k, v)| (k.into(), v))
                                .collect(),
                        ),
                    ),
                ]),
            ),
        ]);
        cbor::encode(&v)
    }

    /// Strict decode. The input must be exactly the canonical encoding of
    /// the decoded manifest, so unknown or missing keys are rejected.
    ///
    /// # Errors
    /// [`SegmentError::Manifest`].
    pub fn parse(bytes: &[u8]) -> Result<Self, SegmentError> {
        let bad = SegmentError::Manifest;
        let v = cbor::decode(bytes).map_err(|_| bad("not canonical cbor"))?;
        let get = |k: &'static str| v.get(k).ok_or(bad("missing field"));
        let uint = |x: &Value| x.as_uint().ok_or(bad("expected uint"));
        let narrow = |x: u64| u32::try_from(x).map_err(|_| bad("integer out of range"));
        let h32 = |x: &Value| -> Result<[u8; 32], SegmentError> {
            x.as_bytes()
                .and_then(|b| b.try_into().ok())
                .ok_or(bad("expected 32-byte string"))
        };
        let text = |x: &Value| x.as_text().map(str::to_owned).ok_or(bad("expected text"));
        let arr = |x: &'_ Value| -> Result<Vec<Value>, SegmentError> {
            x.as_array()
                .map(<[Value]>::to_vec)
                .ok_or(bad("expected array"))
        };
        let u16v = |x: u64| u16::try_from(x).map_err(|_| bad("integer out of range"));
        let u8v = |x: u64| u8::try_from(x).map_err(|_| bad("integer out of range"));

        let dl = arr(get("dict_len")?)?;
        let [e, c] = dl.as_slice() else {
            return Err(bad("dict_len must have two entries"));
        };
        let sa = get("stage_a")?;
        let stage_a = StageA {
            parse_cache: h32(sa.get("parse_cache").ok_or(bad("missing field"))?)?,
            text_cache: h32(sa.get("text_cache").ok_or(bad("missing field"))?)?,
            normaliser: h32(sa.get("normaliser").ok_or(bad("missing field"))?)?,
        };
        let mut files = Vec::new();
        for f in arr(get("files")?)? {
            let fa = arr(&f)?;
            let [k, n, l, h] = fa.as_slice() else {
                return Err(bad("file entry must have four fields"));
            };
            files.push(FileEntry {
                kind: u16v(uint(k)?)?,
                name: text(n)?,
                len: uint(l)?,
                payload_hash: h32(h)?,
            });
        }
        let mut packs = Vec::new();
        for p in arr(get("packs")?)? {
            let pa = arr(&p)?;
            let [n, v, h] = pa.as_slice() else {
                return Err(bad("pack entry must have three fields"));
            };
            packs.push(PackRef {
                name: text(n)?,
                version: text(v)?,
                pack_hash: h32(h)?,
            });
        }
        let mut sidecars = Vec::new();
        for f in arr(get("sidecars")?)? {
            let fa = arr(&f)?;
            let [n, l, h] = fa.as_slice() else {
                return Err(bad("sidecar entry must have three fields"));
            };
            let name = text(n)?;
            if !is_plain_name(&name) {
                return Err(bad("bad sidecar name"));
            }
            sidecars.push(SidecarEntry {
                name,
                len: uint(l)?,
                hash: h32(h)?,
            });
        }
        let stats = get("stats")?;
        let counts = |k: &'static str| -> Result<Vec<(u64, u64)>, SegmentError> {
            stats
                .get(k)
                .and_then(Value::as_map)
                .ok_or(bad("bad stats"))?
                .iter()
                .map(|(a, b)| Ok((uint(a)?, uint(b)?)))
                .collect()
        };
        let m = Manifest {
            format_version: u16v(uint(get("format_version")?)?)?,
            build_id: h32(get("build_id")?)?,
            kind: text(get("kind")?)?,
            id_epoch: uint(get("id_epoch")?)?,
            dict_len: (narrow(uint(e)?)?, narrow(uint(c)?)?),
            dict_digest: h32(get("dict_digest")?)?,
            ontology_ir_hash: h32(get("ontology_ir_hash")?)?,
            compiler_version: text(get("compiler_version")?)?,
            config_hash: h32(get("config_hash")?)?,
            stage_a,
            parents: arr(get("parents")?)?
                .iter()
                .map(h32)
                .collect::<Result<_, _>>()?,
            gen_min: narrow(uint(get("gen_min")?)?)?,
            gen_max: narrow(uint(get("gen_max")?)?)?,
            vt_epoch_day: get("vt_epoch_day")?
                .as_int()
                .and_then(|x| i32::try_from(x).ok())
                .ok_or(bad("bad vt_epoch_day"))?,
            row_count: uint(get("row_count")?)?,
            group_count: uint(get("group_count")?)?,
            fwd_rows: uint(get("fwd_rows")?)?,
            rev_rows: uint(get("rev_rows")?)?,
            acl_classes: arr(get("acl_classes")?)?
                .iter()
                .map(|x| u16v(uint(x)?))
                .collect::<Result<_, _>>()?,
            methods: arr(get("methods")?)?
                .iter()
                .map(|x| u8v(uint(x)?))
                .collect::<Result<_, _>>()?,
            merkle_root: h32(get("merkle_root")?)?,
            merkle_leaf_count: uint(get("merkle_leaf_count")?)?,
            blind_key_id: get("blind_key_id")?
                .as_bytes()
                .and_then(|b| b.try_into().ok())
                .ok_or(bad("bad blind_key_id"))?,
            files,
            stats_pred: counts("per_pred")?
                .into_iter()
                .map(|(k, v)| Ok((u16v(k)?, v)))
                .collect::<Result<_, SegmentError>>()?,
            stats_method: counts("per_method")?
                .into_iter()
                .map(|(k, v)| Ok((u8v(k)?, v)))
                .collect::<Result<_, SegmentError>>()?,
            packs,
            sidecars,
        };
        // Exact key set and canonical form: re-encoding must reproduce the input.
        if m.to_cbor() != bytes {
            return Err(bad("unknown fields or non-canonical content"));
        }
        let strictly_sorted = |w: &[u16]| w.windows(2).all(|p| p[0] < p[1]);
        if !strictly_sorted(&m.acl_classes)
            || !m.methods.windows(2).all(|p| p[0] < p[1])
            || !m.files.windows(2).all(|p| p[0].kind < p[1].kind)
            || !m.parents.windows(2).all(|p| p[0] < p[1])
            || !m.packs.windows(2).all(|p| p[0] < p[1])
            || !m.sidecars.windows(2).all(|p| p[0].name < p[1].name)
        {
            return Err(bad("lists not strictly sorted"));
        }
        Ok(m)
    }
}
