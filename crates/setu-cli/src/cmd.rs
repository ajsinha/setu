//! Command bodies for keygen, compile, inspect and query.
#![allow(clippy::cast_precision_loss)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use setu_build::keys::{generate, read_signing_key, read_verifying_key};
use setu_build::nodes::TRUSTED_FILE;
use setu_build::{CompileOptions, NodeStore, open_segment};
use setu_cert::VerifyingKey;
use setu_cert::hash::hex;
use setu_ingest::date::{format_iso, parse_iso};
use setu_ontology::Pack;
use setu_traverse::closure;

type Res = Result<(), Box<dyn std::error::Error>>;

pub fn keygen(out: &Path) -> Res {
    let vk = generate(out)?;
    println!("wrote {} and {}.pub", out.display(), out.display());
    println!("public key {}", hex(vk.as_bytes()));
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
pub fn compile(
    pack: &Path,
    input: &Path,
    out: &Path,
    key: &Path,
    raw: Option<PathBuf>,
    import_time: Option<String>,
    pub_day: &str,
) -> Res {
    let pack = Pack::load(pack)?;
    let key = read_signing_key(key)?;
    let raw = raw.unwrap_or_else(|| out.join("raw"));
    // Sidecar only: never reaches segment bytes.
    let import_time = import_time.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or_else(|_| "0".to_owned(), |d| d.as_secs().to_string())
    });
    let started = Instant::now();
    let r = setu_build::compile(
        &pack,
        &CompileOptions {
            input_dir: input,
            out_dir: out,
            raw_dir: &raw,
            key: &key,
            import_time: &import_time,
            pub_day: parse_iso(pub_day)?,
        },
    )?;
    let ms = started.elapsed().as_millis();
    println!("segment {}", r.segment_dir.display());
    println!("segment_id {}", r.segment_id);
    println!(
        "rows {} entities {} bytes {} bytes_per_row {:.1}",
        r.rows,
        r.entities,
        r.bytes,
        r.bytes as f64 / r.rows.max(1) as f64
    );
    if r.skipped + r.empty_interval + r.qualifiers_dropped > 0 {
        println!(
            "dropped: {} records with missing fields, {} empty intervals, {} qualifier values (no qualifier ids in pack)",
            r.skipped, r.empty_interval, r.qualifiers_dropped
        );
    }
    eprintln!("build_ms {ms}");
    Ok(())
}

fn trusted_keys(
    segment: &Path,
    trusted: Option<PathBuf>,
) -> Result<Vec<VerifyingKey>, Box<dyn std::error::Error>> {
    let path = match trusted {
        Some(p) => p,
        None => segment
            .canonicalize()?
            .parent()
            .ok_or("segment has no parent directory")?
            .join(TRUSTED_FILE),
    };
    Ok(vec![read_verifying_key(&path)?])
}

pub fn inspect(segment: &Path, trusted: Option<PathBuf>) -> Res {
    let keys = trusted_keys(segment, trusted)?;
    let (seg, store) = open_segment(segment, &keys)?;
    let m = seg.manifest();
    println!("segment_id {}", hex(&seg.segment_id()));
    println!("verified signature, headers, invariants, merkle root");
    println!("merkle_root {}", hex(&m.merkle_root));
    println!("rows {} groups {}", m.row_count, m.group_count);
    println!(
        "entities {} (dictionary {})",
        m.dict_len.0,
        store.info.len()
    );
    println!("generations {}..{}", m.gen_min, m.gen_max);
    println!("compiler {}", m.compiler_version);
    for (p, n) in &m.stats_pred {
        println!("predicate {p} rows {n}");
    }
    let total: u64 = m.files.iter().map(|f| f.len).sum();
    for f in &m.files {
        println!("file {} {}", f.name, f.len);
    }
    println!(
        "total_bytes {total} bytes_per_row {:.1}",
        total as f64 / m.row_count.max(1) as f64
    );
    Ok(())
}

fn label(store: &NodeStore, n: setu_segment::NodeRef) -> String {
    match store.info_of(n) {
        Some(i) if i.name.is_empty() => i.iri.clone(),
        Some(i) => format!("{} ({})", i.iri, i.name),
        None => format!("node:{:08x}", n.0),
    }
}

pub fn query(
    segment: &Path,
    pack: &Path,
    from: &str,
    pred: &str,
    at: &str,
    depth: u32,
    trusted: Option<PathBuf>,
) -> Res {
    let pack = Pack::load(pack)?;
    let pred_id = pack
        .ids
        .predicates
        .get(pred)
        .copied()
        .ok_or_else(|| format!("pack has no predicate `{pred}`"))?;
    let pred_id = u16::try_from(pred_id)?;
    let day = parse_iso(at)?;
    let keys = trusted_keys(segment, trusted)?;
    let (seg, store) = open_segment(segment, &keys)?;
    let start = store.resolve(from, &pack.manifest.iri_namespace)?;
    let chains = closure(&seg, start, pred_id, day, depth);
    println!(
        "# {} from {} at {} depth {}: {} chains",
        pred,
        label(&store, start),
        format_iso(day),
        depth,
        chains.len()
    );
    for c in &chains {
        let line: Vec<String> = c.nodes().iter().map(|n| label(&store, *n)).collect();
        println!("{} {}", c.hops.len(), line.join(" -> "));
    }
    Ok(())
}
