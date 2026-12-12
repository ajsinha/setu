//! Executes `[[mapping]]` entries over a CSV source into canonical records.

use std::collections::BTreeMap;

use setu_ontology::mapping::{Condition, Destination, Format, RowMapping, SourceMapping};

use crate::date::parse_with;
use crate::error::IngestError;

/// A declared entity: one record per entity mapping that matched a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityRecord {
    /// Producing rule.
    pub rule_id: String,
    /// Entity IRI.
    pub iri: String,
    /// Class name.
    pub class: String,
    /// Display name, if the mapping names a field and it is non-empty.
    pub name: Option<String>,
}

/// Where an edge points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    /// An entity IRI.
    Iri(String),
    /// A literal: raw text and the declared datatype name.
    Literal {
        /// Datatype name from the mapping.
        datatype: String,
        /// Raw field text.
        value: String,
    },
}

/// A canonical edge record, valid time in days since 1970-01-01.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeRecord {
    /// Producing rule.
    pub rule_id: String,
    /// Subject IRI.
    pub subject: String,
    /// Predicate name.
    pub predicate: String,
    /// Object.
    pub object: Object,
    /// Valid from, if the source gave one.
    pub vf: Option<i32>,
    /// Valid to (exclusive); `None` is open-ended.
    pub vt: Option<i32>,
    /// Qualifier name and raw text, sorted by name.
    pub qualifiers: Vec<(String, String)>,
    /// Byte offset of the source record.
    pub span_start: u64,
    /// Byte length of the source record.
    pub span_len: u64,
}

/// All records of one source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    /// Entities, in source order.
    pub entities: Vec<EntityRecord>,
    /// Edges, in source order.
    pub edges: Vec<EdgeRecord>,
    /// Edge mappings skipped because a needed field was empty.
    pub skipped: u64,
}

fn expand(t: &str, get: &dyn Fn(&str) -> String) -> Option<String> {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let j = rest[i..].find('}')? + i;
        let v = get(&rest[i + 1..j]);
        if v.is_empty() {
            return None;
        }
        out.push_str(&v);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn holds(c: Option<&Condition>, get: &dyn Fn(&str) -> String) -> bool {
    let Some(c) = c else { return true };
    let v = get(&c.field);
    match &c.equals {
        Some(e) => v == *e,
        None => c.one_of.is_empty() || c.one_of.contains(&v),
    }
}

/// Runs every mapping of `src` over the CSV `bytes`.
///
/// # Errors
/// [`IngestError`] for an unsupported format, a missing declared column, a
/// malformed record or a date that does not match its format.
pub fn execute(src: &SourceMapping, bytes: &[u8]) -> Result<Records, IngestError> {
    if src.record.format != Format::Csv {
        return Err(IngestError::Unsupported(format!(
            "source `{}`: only csv records are supported",
            src.source_id
        )));
    }
    let delim = src
        .record
        .delimiter
        .as_deref()
        .and_then(|d| d.bytes().next())
        .unwrap_or(b',');
    let mut rd = csv::ReaderBuilder::new()
        .has_headers(false)
        .delimiter(delim)
        .from_reader(bytes);
    let mut rec = csv::ByteRecord::new();
    let csv_err = |e: csv::Error| IngestError::Csv(e.to_string());
    if !rd.read_byte_record(&mut rec).map_err(csv_err)? {
        return Ok(Records::default());
    }
    let header: Vec<String> = rec
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let s = String::from_utf8_lossy(f);
            let s = if i == 0 {
                s.trim_start_matches('\u{feff}')
            } else {
                &s
            };
            s.trim().trim_start_matches('#').to_owned()
        })
        .collect();
    let mut col: BTreeMap<&str, usize> = BTreeMap::new();
    for name in &src.record.columns {
        let i = header.iter().position(|h| h == name).ok_or_else(|| {
            IngestError::Unsupported(format!(
                "source `{}`: declared column `{name}` not in the file header",
                src.source_id
            ))
        })?;
        col.insert(name.as_str(), i);
    }

    let mut out = Records::default();
    let mut prev = rd.position().byte();
    while rd.read_byte_record(&mut rec).map_err(csv_err)? {
        let (start, end) = (prev, rd.position().byte());
        prev = end;
        if rec.iter().all(<[u8]>::is_empty) {
            continue;
        }
        if rec.len() != header.len() {
            return Err(IngestError::Record {
                what: format!("{} fields, header has {}", rec.len(), header.len()),
                pos: start,
            });
        }
        let get = |f: &str| -> String {
            col.get(f)
                .and_then(|&i| rec.get(i))
                .map(|b| String::from_utf8_lossy(b).trim().to_owned())
                .unwrap_or_default()
        };
        for m in &src.mapping {
            match m {
                RowMapping::Entity {
                    rule_id,
                    iri,
                    class,
                    class_by_field,
                    name_field,
                    when,
                } => {
                    if !holds(when.as_ref(), &get) {
                        continue;
                    }
                    let Some(iri) = expand(iri, &get) else {
                        out.skipped += 1;
                        continue;
                    };
                    let class = match (class, class_by_field) {
                        (Some(c), _) => c.clone(),
                        (None, Some(cb)) => match cb.map.get(&get(&cb.field)) {
                            Some(c) => c.clone(),
                            None => continue,
                        },
                        (None, None) => continue,
                    };
                    let name = name_field.as_deref().map(&get).filter(|s| !s.is_empty());
                    out.entities.push(EntityRecord {
                        rule_id: rule_id.clone(),
                        iri,
                        class,
                        name,
                    });
                }
                RowMapping::Edge {
                    rule_id,
                    subject,
                    predicate,
                    object,
                    when,
                    valid_from,
                    valid_to,
                    date_format,
                    open_end_sentinel,
                    qualifiers,
                } => {
                    if !holds(when.as_ref(), &get) {
                        continue;
                    }
                    let fmt = date_format.as_deref().unwrap_or("YYYY-MM-DD");
                    let date = |f: &Option<String>, sentinel: Option<&str>| {
                        let Some(f) = f else { return Ok(None) };
                        let v = get(f);
                        if v.is_empty() || sentinel == Some(v.as_str()) {
                            return Ok(None);
                        }
                        parse_with(&v, fmt).map(Some)
                    };
                    let vf = date(valid_from, None)?;
                    let vt = date(valid_to, open_end_sentinel.as_deref())?;
                    let obj = match object {
                        Destination::Iri { template } => expand(template, &get).map(Object::Iri),
                        Destination::Literal { field, datatype } => {
                            let v = get(field);
                            (!v.is_empty()).then(|| Object::Literal {
                                datatype: datatype.clone(),
                                value: v,
                            })
                        }
                        Destination::Crosswalk { .. } => {
                            return Err(IngestError::Unsupported(
                                "crosswalk destinations".to_owned(),
                            ));
                        }
                    };
                    let (Some(subject), Some(object)) = (expand(subject, &get), obj) else {
                        out.skipped += 1;
                        continue;
                    };
                    let mut quals: Vec<(String, String)> = qualifiers
                        .iter()
                        .map(|(q, f)| (q.clone(), get(f)))
                        .filter(|(_, v)| !v.is_empty())
                        .collect();
                    quals.sort();
                    out.edges.push(EdgeRecord {
                        rule_id: rule_id.clone(),
                        subject,
                        predicate: predicate.clone(),
                        object,
                        vf,
                        vt,
                        qualifiers: quals,
                        span_start: start,
                        span_len: end - start,
                    });
                }
            }
        }
    }
    Ok(out)
}
