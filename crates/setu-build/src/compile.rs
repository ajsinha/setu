//! Pack mappings, structured ingest, canonical rows, signed segment.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use setu_cert::SigningKey;
use setu_cert::hash::{blake3, derive_key, hex, parse_hex32, trunc16};
use setu_ingest::exec::{EdgeRecord, Object, Records};
use setu_ingest::{RawStore, execute, find_source_file};
use setu_ontology::Pack;
use setu_segment::{BuildInputs, DocInfo, Dst, NodeRef, Row, TypedValue, VecNodeKeys, build};

use crate::error::BuildError;
use crate::nodes::{DICT_FILE, NAMES_FILE, NodeInfo, NodeStore, TRUSTED_FILE};

/// Blind key for this milestone: no entitlements exist yet, so a fixed zero
/// key is used by writer and reader alike.
pub const BLIND_KEY: [u8; 32] = [0u8; 32];

/// Stable key of an entity IRI: first 16 bytes of derive-key(`setu.v1.entity`, IRI).
#[must_use]
pub fn entity_key(iri: &str) -> [u8; 16] {
    trunc16(&derive_key("setu.v1.entity", &[iri.as_bytes()]))
}

/// Inputs of one compile.
pub struct CompileOptions<'a> {
    /// Directory with the input files named by the pack's sources.
    pub input_dir: &'a Path,
    /// Output directory (segment directory, dictionary, names).
    pub out_dir: &'a Path,
    /// Raw store directory.
    pub raw_dir: &'a Path,
    /// Signing key.
    pub key: &'a SigningKey,
    /// Import time written to raw-store sidecars only (never to a segment).
    pub import_time: &'a str,
    /// Publication day recorded in the document table (days since 1970-01-01).
    pub pub_day: i32,
}

/// What a compile produced.
#[derive(Clone, Debug)]
pub struct CompileReport {
    /// The segment directory.
    pub segment_dir: PathBuf,
    /// Lowercase hex segment id.
    pub segment_id: String,
    /// Rows written.
    pub rows: usize,
    /// Entities in the dictionary.
    pub entities: usize,
    /// Total segment bytes.
    pub bytes: u64,
    /// Edge records skipped for a missing field.
    pub skipped: u64,
    /// Edge records dropped because valid-from was not before valid-to.
    pub empty_interval: u64,
    /// Qualifier values dropped (the pack declares no qualifier ids yet).
    pub qualifiers_dropped: u64,
}

#[derive(Default)]
struct Node {
    name: String,
    classes: BTreeSet<String>,
}

struct SourceData {
    source_id: u32,
    doc_hash: [u8; 32],
    records: Records,
}

fn other(s: String) -> BuildError {
    BuildError::Other(s)
}

fn lookup(map: &BTreeMap<String, u32>, kind: &str, name: &str) -> Result<u32, BuildError> {
    map.get(name)
        .copied()
        .ok_or_else(|| other(format!("pack has no id for {kind} `{name}`")))
}

/// Compiles the pack's sources found in `opts.input_dir` into a signed
/// segment under `opts.out_dir`. The same inputs always give the same bytes.
///
/// # Errors
/// [`BuildError`] naming the first failure; nothing partial is left at the
/// final segment path.
#[allow(clippy::too_many_lines)]
pub fn compile(pack: &Pack, opts: &CompileOptions<'_>) -> Result<CompileReport, BuildError> {
    let raw = RawStore::open(opts.raw_dir)?;
    let mut sources: Vec<&_> = pack.sources.iter().collect();
    sources.sort_by(|a, b| a.source_id.cmp(&b.source_id));

    let mut data = Vec::new();
    for s in sources {
        let resource = s.record.resource.as_deref().unwrap_or(&s.source_id);
        let file = find_source_file(opts.input_dir, &s.source_id, resource, "csv")?;
        let r = raw.import_file(&file, opts.import_time)?;
        let bytes = raw.get(&r)?;
        data.push(SourceData {
            source_id: lookup(&pack.ids.sources, "source", &s.source_id)?,
            doc_hash: r.hash,
            records: execute(s, &bytes)?,
        });
    }

    // Entities: declared ones and every edge endpoint.
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    for d in &data {
        for e in &d.records.entities {
            let n = nodes.entry(e.iri.clone()).or_default();
            n.classes.insert(e.class.clone());
            if n.name.is_empty()
                && let Some(nm) = &e.name
            {
                n.name.clone_from(nm);
            }
        }
        for e in &d.records.edges {
            nodes.entry(e.subject.clone()).or_default();
            if let Object::Iri(o) = &e.object {
                nodes.entry(o.clone()).or_default();
            }
        }
    }
    // Dense indices follow ascending key order, independent of input order.
    let mut keyed: Vec<([u8; 16], &String, &Node)> = nodes
        .iter()
        .map(|(iri, n)| (entity_key(iri), iri, n))
        .collect();
    keyed.sort_by_key(|k| k.0);
    if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(other("two IRIs share one entity key".to_owned()));
    }
    let index: BTreeMap<&str, u32> = keyed
        .iter()
        .enumerate()
        .map(|(i, k)| (k.1.as_str(), u32::try_from(i).unwrap_or(u32::MAX)))
        .collect();
    let store = NodeStore {
        dict: VecNodeKeys {
            entities: keyed.iter().map(|k| k.0).collect(),
            csets: vec![],
        },
        info: keyed
            .iter()
            .map(|k| NodeInfo {
                key: k.0,
                iri: k.1.clone(),
                name: k.2.name.clone(),
                classes: k.2.classes.iter().cloned().collect(),
            })
            .collect(),
    };

    // Rows.
    let (mut empty_interval, mut skipped, mut qualifiers_dropped) = (0u64, 0u64, 0u64);
    let mut rows: Vec<Row> = Vec::new();
    let mut docs: Vec<DocInfo> = Vec::new();
    for d in &data {
        skipped += d.records.skipped;
        docs.push(DocInfo {
            doc_hash: d.doc_hash,
            source_id: d.source_id,
            acl_class: 0,
            pub_day: opts.pub_day,
            uri_digest: trunc16(&blake3(&d.doc_hash)),
            sketch: [0u8; 32],
        });
        for e in &d.records.edges {
            match edge_row(pack, e, &index, d.doc_hash)? {
                Some(r) => {
                    qualifiers_dropped += e.qualifiers.len() as u64;
                    rows.push(r);
                }
                None => empty_interval += 1,
            }
        }
    }
    rows.sort_by_cached_key(sort_key);
    rows.dedup();

    let pack_hash = parse_hex32(&pack.pack_hash)
        .ok_or_else(|| other("pack_hash is not 64 hex digits".to_owned()))?;
    let inputs = BuildInputs {
        id_epoch: 1,
        ontology_ir_hash: pack_hash,
        compiler_version: format!("setu-build {}", env!("CARGO_PKG_VERSION")),
        config_hash: derive_key("setu.v1.config", &[&pack_hash, &opts.pub_day.to_le_bytes()]),
        target_gen: 1,
        ..BuildInputs::default()
    };
    let built = build(
        &rows,
        &docs,
        &inputs,
        &store.dict,
        &BLIND_KEY,
        std::slice::from_ref(opts.key),
    )?;

    std::fs::create_dir_all(opts.out_dir).map_err(|e| BuildError::io(opts.out_dir, &e))?;
    let segment_dir = match built.write_to(opts.out_dir) {
        Ok(p) => p,
        // Content-addressed: an existing directory of this name is identical.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            opts.out_dir.join(built.dir_name())
        }
        Err(e) => return Err(BuildError::io(opts.out_dir, &e)),
    };
    for (name, bytes) in [
        (DICT_FILE, store.dict_bytes()),
        (NAMES_FILE, store.names_text().into_bytes()),
        (
            TRUSTED_FILE,
            format!("{}\n", hex(opts.key.verifying_key().as_bytes())).into_bytes(),
        ),
    ] {
        let p = opts.out_dir.join(name);
        std::fs::write(&p, bytes).map_err(|e| BuildError::io(&p, &e))?;
    }
    Ok(CompileReport {
        segment_dir,
        segment_id: built.dir_name(),
        rows: rows.len(),
        entities: store.info.len(),
        bytes: built.total_bytes(),
        skipped,
        empty_interval,
        qualifiers_dropped,
    })
}

type SortKey = (u32, u16, Vec<u8>, i32, i32, u32, [u8; 32], u32, u16);

fn sort_key(r: &Row) -> SortKey {
    let dst = match &r.dst {
        Dst::Node(n) => [vec![0u8], n.0.to_be_bytes().to_vec()].concat(),
        Dst::Literal(v) => [vec![1u8], v.encode()].concat(),
    };
    (
        r.src.0,
        r.pred,
        dst,
        r.vf,
        r.vt,
        r.rule_id,
        r.doc_hash,
        r.span_start,
        r.span_len,
    )
}

fn edge_row(
    pack: &Pack,
    e: &EdgeRecord,
    index: &BTreeMap<&str, u32>,
    doc_hash: [u8; 32],
) -> Result<Option<Row>, BuildError> {
    let pred = lookup(&pack.ids.predicates, "predicate", &e.predicate)?;
    let pred = u16::try_from(pred).map_err(|_| other("predicate id exceeds u16".to_owned()))?;
    let rule_id = lookup(&pack.ids.rules, "rule", &e.rule_id)?;
    let dst = match &e.object {
        Object::Iri(o) => Dst::Node(NodeRef::entity(index[o.as_str()])),
        Object::Literal { datatype, value } => Dst::Literal(match datatype.as_str() {
            "string" => TypedValue::String(value.clone()),
            "integer" => TypedValue::Integer(
                value
                    .parse()
                    .map_err(|_| other(format!("rule `{}`: bad integer `{value}`", e.rule_id)))?,
            ),
            other_type => {
                return Err(other(format!(
                    "rule `{}`: literal type `{other_type}` not supported yet",
                    e.rule_id
                )));
            }
        }),
    };
    // A missing valid-from is the epoch with the "inferred by default" flag.
    let (vf, flags) = e.vf.map_or((0, 1u8), |d| (d, 0u8));
    let vt = e.vt.unwrap_or(i32::MAX);
    if vf >= vt {
        return Ok(None);
    }
    Ok(Some(Row {
        src: NodeRef::entity(index[e.subject.as_str()]),
        pred,
        dst,
        vf,
        vt,
        assert: 0,
        method: 0,
        flags,
        qual: vec![],
        acl_class: 0,
        born_gen: 1,
        doc_hash,
        span_start: u32::try_from(e.span_start).unwrap_or(u32::MAX),
        span_len: u16::try_from(e.span_len).unwrap_or(u16::MAX),
        rule_id,
    }))
}
