//! Structured-source mapping IR (`sources/*.toml`, H.4). Declarative only;
//! nothing here fetches or ingests.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::error::PackError;
use crate::ontology::{Literal, Ontology};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Official,
    Regulated,
    Community,
    Unverified,
}

/// Default label rule: constants for `any_of` and `all_of`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelRule {
    #[serde(default)]
    pub any_of: Vec<String>,
    #[serde(default)]
    pub all_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backoff {
    pub initial_ms: u64,
    pub factor: f64,
    pub max_ms: u64,
    pub max_retries: u32,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchPolicy {
    pub base_urls: Vec<String>,
    /// Request rate ceiling.
    pub max_requests_per_second: f64,
    /// Client identification string template, e.g. `name/{version} (+{contact})`.
    pub user_agent_template: String,
    pub backoff: Backoff,
    /// How often a new snapshot is taken, e.g. `quarterly`.
    pub snapshot_cadence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Csv,
    Json,
    Xml,
    Html,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordSelection {
    pub format: Format,
    /// Selector for records (path expression for JSON/XML/HTML; unused for CSV).
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub delimiter: Option<String>,
    /// Declared field (column) names. Every template field must be listed.
    pub columns: Vec<String>,
    /// File-name or URL pattern the records come from, relative to a base URL.
    #[serde(default)]
    pub resource: Option<String>,
}

/// Row-level filter on one field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: String,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default)]
    pub one_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassByField {
    pub field: String,
    /// Field value to class name.
    pub map: BTreeMap<String, String>,
}

/// Where an edge points.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Destination {
    /// An entity IRI built from an IRI template.
    Iri { template: String },
    /// A typed literal read from one field.
    Literal { field: String, datatype: String },
    /// Looked up through a crosswalk declared as another source.
    Crosswalk { source: String, key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum RowMapping {
    /// Declare an entity and its class.
    Entity {
        rule_id: String,
        iri: String,
        #[serde(default)]
        class: Option<String>,
        #[serde(default)]
        class_by_field: Option<ClassByField>,
        #[serde(default)]
        name_field: Option<String>,
        #[serde(default)]
        when: Option<Condition>,
    },
    /// Emit an edge.
    Edge {
        rule_id: String,
        subject: String,
        predicate: String,
        object: Destination,
        #[serde(default)]
        when: Option<Condition>,
        #[serde(default)]
        valid_from: Option<String>,
        #[serde(default)]
        valid_to: Option<String>,
        #[serde(default)]
        date_format: Option<String>,
        /// Value of `valid_to` meaning "still open".
        #[serde(default)]
        open_end_sentinel: Option<String>,
        /// Qualifier name to source field.
        #[serde(default)]
        qualifiers: BTreeMap<String, String>,
    },
}

impl RowMapping {
    #[must_use]
    pub fn rule_id(&self) -> &str {
        match self {
            RowMapping::Entity { rule_id, .. } | RowMapping::Edge { rule_id, .. } => rule_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMapping {
    pub source_id: String,
    pub trust: Trust,
    #[serde(default)]
    pub label: LabelRule,
    pub fetch: FetchPolicy,
    pub record: RecordSelection,
    /// Field identifying the originating source, for evidence clustering.
    #[serde(default)]
    pub origin_key: Option<String>,
    #[serde(default)]
    pub mapping: Vec<RowMapping>,
}

/// Extract `{field}` placeholder names from a template.
///
/// # Errors
/// A message when braces are unbalanced or empty.
pub fn placeholders(template: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        if rest.as_bytes()[i] == b'}' {
            return Err("unmatched `}`".into());
        }
        let after = &rest[i + 1..];
        let Some(j) = after.find(['{', '}']) else {
            return Err("unclosed `{`".into());
        };
        if after.as_bytes()[j] == b'{' {
            return Err("nested `{`".into());
        }
        let name = &after[..j];
        if name.is_empty() {
            return Err("empty placeholder".into());
        }
        out.push(name);
        rest = &after[j + 1..];
    }
    Ok(out)
}

impl SourceMapping {
    /// Check this mapping against the ontology, the pack IRI namespace and the
    /// set of all source ids in the pack.
    ///
    /// # Errors
    /// The first inconsistency found.
    #[allow(clippy::too_many_lines)]
    pub fn validate(
        &self,
        ontology: &Ontology,
        namespace: &str,
        all_sources: &BTreeSet<String>,
    ) -> Result<(), PackError> {
        let cols: BTreeSet<&str> = self.record.columns.iter().map(String::as_str).collect();
        let sid = &self.source_id;
        let field = |f: &str, referrer: &str| -> Result<(), PackError> {
            if cols.contains(f) {
                Ok(())
            } else {
                Err(PackError::UnknownReference {
                    kind: "source field",
                    name: f.to_owned(),
                    referrer: format!("source `{sid}` {referrer}"),
                })
            }
        };
        let template = |t: &str, referrer: &str, is_iri: bool| -> Result<(), PackError> {
            let full = format!("source `{sid}` {referrer}");
            let names = placeholders(t).map_err(|message| PackError::TemplateSyntax {
                referrer: full.clone(),
                template: t.to_owned(),
                message,
            })?;
            if is_iri && !t.starts_with(namespace) {
                return Err(PackError::IriOutsideNamespace {
                    referrer: full,
                    template: t.to_owned(),
                    namespace: namespace.to_owned(),
                });
            }
            for n in names {
                field(n, &format!("{referrer} template"))?;
            }
            Ok(())
        };
        if let Some(o) = &self.origin_key {
            field(o, "origin_key")?;
        }
        let cond = |c: &Option<Condition>, referrer: &str| -> Result<(), PackError> {
            c.as_ref().map_or(Ok(()), |c| field(&c.field, referrer))
        };
        for m in &self.mapping {
            let rid = m.rule_id();
            let at = format!("rule `{rid}`");
            match m {
                RowMapping::Entity {
                    iri,
                    class,
                    class_by_field,
                    name_field,
                    when,
                    ..
                } => {
                    template(iri, &at, true)?;
                    cond(when, &at)?;
                    if let Some(n) = name_field {
                        field(n, &at)?;
                    }
                    let mut names: Vec<&String> = class.iter().collect();
                    if let Some(cb) = class_by_field {
                        field(&cb.field, &at)?;
                        names.extend(cb.map.values());
                    }
                    for c in names {
                        if ontology.class(c).is_none() {
                            return Err(PackError::UnknownReference {
                                kind: "class",
                                name: c.clone(),
                                referrer: format!("source `{sid}` {at}"),
                            });
                        }
                    }
                }
                RowMapping::Edge {
                    subject,
                    predicate,
                    object,
                    when,
                    valid_from,
                    valid_to,
                    qualifiers,
                    ..
                } => {
                    template(subject, &at, true)?;
                    cond(when, &at)?;
                    let pred = ontology.predicate(predicate).ok_or_else(|| {
                        PackError::UnknownReference {
                            kind: "predicate",
                            name: predicate.clone(),
                            referrer: format!("source `{sid}` {at}"),
                        }
                    })?;
                    match object {
                        Destination::Iri { template: t } => template(t, &at, true)?,
                        Destination::Literal { field: f, datatype } => {
                            field(f, &at)?;
                            if Literal::parse(datatype).is_none() {
                                return Err(PackError::UnknownReference {
                                    kind: "literal type",
                                    name: datatype.clone(),
                                    referrer: format!("source `{sid}` {at}"),
                                });
                            }
                        }
                        Destination::Crosswalk { source, key } => {
                            if !all_sources.contains(source) {
                                return Err(PackError::UnknownReference {
                                    kind: "source",
                                    name: source.clone(),
                                    referrer: format!("source `{sid}` {at} crosswalk"),
                                });
                            }
                            template(key, &at, false)?;
                        }
                    }
                    for (label, f) in [("valid_from", valid_from), ("valid_to", valid_to)] {
                        if let Some(f) = f {
                            field(f, &at)?;
                            if !pred.valid_time {
                                return Err(PackError::ValidTimeMismatch {
                                    referrer: format!("source `{sid}` {at}"),
                                    predicate: predicate.clone(),
                                    field: label.to_owned(),
                                });
                            }
                        }
                    }
                    for f in qualifiers.values() {
                        field(f, &at)?;
                    }
                }
            }
        }
        Ok(())
    }
}
