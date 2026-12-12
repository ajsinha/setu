//! Minimal ontology IR and the loader for `ontology/*.yaml` plus `ids.lock`.
//!
//! Ontology files are a LinkML-style subset: `classes` and `slots`, with
//! `setu:` annotations on slots. Ids come from `ids.lock` and are append-only
//! (B.9).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::error::PackError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClassId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PredId(pub u32);

/// Built-in literal range types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Literal {
    String,
    Integer,
    Float,
    Boolean,
    Date,
    DateTime,
}

impl Literal {
    #[must_use]
    pub fn parse(s: &str) -> Option<Literal> {
        Some(match s {
            "string" => Literal::String,
            "integer" => Literal::Integer,
            "float" => Literal::Float,
            "boolean" => Literal::Boolean,
            "date" => Literal::Date,
            "datetime" => Literal::DateTime,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Range {
    Class(ClassId),
    Literal(Literal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub id: ClassId,
    pub name: String,
    pub parent: Option<ClassId>,
    pub deprecated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predicate {
    pub id: PredId,
    pub name: String,
    pub domain: ClassId,
    pub range: Range,
    pub valid_time: bool,
    pub render: String,
    pub claims: Vec<String>,
    pub deprecated: bool,
}

/// One (domain, predicate, range) permission. The IR keeps the cumulative set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permission {
    pub domain: ClassId,
    pub predicate: PredId,
    pub range: Range,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ontology {
    /// Sorted by id.
    pub classes: Vec<Class>,
    /// Sorted by id.
    pub predicates: Vec<Predicate>,
    /// Sorted, deduplicated cumulative permissions.
    pub permissions: Vec<Permission>,
}

impl Ontology {
    #[must_use]
    pub fn class(&self, name: &str) -> Option<&Class> {
        self.classes.iter().find(|c| c.name == name)
    }
    #[must_use]
    pub fn predicate(&self, name: &str) -> Option<&Predicate> {
        self.predicates.iter().find(|p| p.name == name)
    }
}

/// `ids.lock`: append-only name to id assignment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdsLock {
    #[serde(default)]
    pub classes: BTreeMap<String, u32>,
    #[serde(default)]
    pub predicates: BTreeMap<String, u32>,
    #[serde(default)]
    pub rules: BTreeMap<String, u32>,
    #[serde(default)]
    pub sources: BTreeMap<String, u32>,
}

impl IdsLock {
    /// Reject two names sharing an id within one section.
    ///
    /// # Errors
    /// [`PackError::DuplicateId`] on the first collision.
    pub fn check_unique(&self) -> Result<(), PackError> {
        for (kind, m) in [
            ("class", &self.classes),
            ("predicate", &self.predicates),
            ("rule", &self.rules),
            ("source", &self.sources),
        ] {
            let mut seen: BTreeMap<u32, &String> = BTreeMap::new();
            for (name, id) in m {
                if let Some(first) = seen.insert(*id, name) {
                    return Err(PackError::DuplicateId {
                        kind,
                        id: *id,
                        first: first.clone(),
                        second: name.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
struct Annotations {
    #[serde(rename = "setu:valid_time", default)]
    valid_time: bool,
    #[serde(rename = "setu:render", default)]
    render: Option<String>,
    #[serde(rename = "setu:claims", default)]
    claims: Vec<String>,
    #[serde(rename = "setu:deprecated", default)]
    deprecated: bool,
    #[serde(rename = "setu:also_permits", default)]
    also_permits: Vec<AlsoPermits>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlsoPermits {
    domain: String,
    range: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassDef {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    is_a: Option<String>,
    #[serde(default)]
    annotations: Annotations,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotDef {
    #[serde(default)]
    description: Option<String>,
    domain: String,
    range: String,
    #[serde(default)]
    annotations: Annotations,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct OntologyFile {
    #[serde(default)]
    classes: BTreeMap<String, ClassDef>,
    #[serde(default)]
    slots: BTreeMap<String, SlotDef>,
}

pub(crate) fn parse_file(path: &str, v: serde_yaml_ng::Value) -> Result<OntologyFile, PackError> {
    if v.is_null() {
        return Ok(OntologyFile::default());
    }
    serde_yaml_ng::from_value(v).map_err(|e| PackError::parse(path, e))
}

fn resolve_range(
    name: &str,
    classes: &BTreeMap<&str, ClassId>,
    referrer: &str,
) -> Result<Range, PackError> {
    if let Some(id) = classes.get(name) {
        return Ok(Range::Class(*id));
    }
    Literal::parse(name)
        .map(Range::Literal)
        .ok_or_else(|| PackError::UnknownReference {
            kind: "class or literal type",
            name: name.to_owned(),
            referrer: referrer.to_owned(),
        })
}

/// Build the IR from parsed files and `ids.lock`.
#[allow(clippy::too_many_lines)]
pub(crate) fn build(
    files: Vec<(String, OntologyFile)>,
    ids: &IdsLock,
) -> Result<Ontology, PackError> {
    ids.check_unique()?;
    let mut class_defs: BTreeMap<String, ClassDef> = BTreeMap::new();
    let mut slot_defs: BTreeMap<String, SlotDef> = BTreeMap::new();
    for (_, f) in files {
        for (n, d) in f.classes {
            if class_defs.insert(n.clone(), d).is_some() {
                return Err(PackError::DuplicateName {
                    kind: "class",
                    name: n,
                });
            }
        }
        for (n, d) in f.slots {
            if slot_defs.insert(n.clone(), d).is_some() {
                return Err(PackError::DuplicateName {
                    kind: "predicate",
                    name: n,
                });
            }
        }
    }

    let mut class_ids: BTreeMap<&str, ClassId> = BTreeMap::new();
    for name in class_defs.keys() {
        let id = ids.classes.get(name).ok_or_else(|| PackError::MissingId {
            kind: "class",
            name: name.clone(),
        })?;
        class_ids.insert(name, ClassId(*id));
    }
    for name in slot_defs.keys() {
        if !ids.predicates.contains_key(name) {
            return Err(PackError::MissingId {
                kind: "predicate",
                name: name.clone(),
            });
        }
    }
    // Append-only: nothing in ids.lock may vanish unless it is still declared (deprecated).
    for name in ids.classes.keys() {
        if !class_defs.contains_key(name) {
            return Err(PackError::RemovedWithoutDeprecation {
                kind: "class",
                name: name.clone(),
            });
        }
    }
    for name in ids.predicates.keys() {
        if !slot_defs.contains_key(name) {
            return Err(PackError::RemovedWithoutDeprecation {
                kind: "predicate",
                name: name.clone(),
            });
        }
    }

    let mut classes = Vec::new();
    for (name, def) in &class_defs {
        let parent = match &def.is_a {
            None => None,
            Some(p) => {
                Some(
                    *class_ids
                        .get(p.as_str())
                        .ok_or_else(|| PackError::UnknownReference {
                            kind: "class",
                            name: p.clone(),
                            referrer: format!("class `{name}` is_a"),
                        })?,
                )
            }
        };
        let _ = &def.description;
        classes.push(Class {
            id: class_ids[name.as_str()],
            name: name.clone(),
            parent,
            deprecated: def.annotations.deprecated,
        });
    }
    classes.sort_by_key(|c| c.id);
    check_cycles(&classes)?;

    let mut predicates = Vec::new();
    let mut permissions = BTreeSet::new();
    for (name, def) in &slot_defs {
        let referrer = format!("predicate `{name}`");
        let domain =
            *class_ids
                .get(def.domain.as_str())
                .ok_or_else(|| PackError::UnknownReference {
                    kind: "class",
                    name: def.domain.clone(),
                    referrer: format!("{referrer} domain"),
                })?;
        let range = resolve_range(&def.range, &class_ids, &format!("{referrer} range"))?;
        let render = def
            .annotations
            .render
            .clone()
            .filter(|s| !s.trim().is_empty());
        let claims: Vec<String> = def
            .annotations
            .claims
            .iter()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .collect();
        let Some(render) = render else {
            return Err(PackError::MissingTemplate {
                predicate: name.clone(),
            });
        };
        if claims.is_empty() {
            return Err(PackError::MissingTemplate {
                predicate: name.clone(),
            });
        }
        let id = PredId(ids.predicates[name]);
        permissions.insert(Permission {
            domain,
            predicate: id,
            range,
        });
        for extra in &def.annotations.also_permits {
            let d = *class_ids.get(extra.domain.as_str()).ok_or_else(|| {
                PackError::UnknownReference {
                    kind: "class",
                    name: extra.domain.clone(),
                    referrer: format!("{referrer} setu:also_permits"),
                }
            })?;
            let r = resolve_range(
                &extra.range,
                &class_ids,
                &format!("{referrer} setu:also_permits"),
            )?;
            permissions.insert(Permission {
                domain: d,
                predicate: id,
                range: r,
            });
        }
        let _ = &def.description;
        predicates.push(Predicate {
            id,
            name: name.clone(),
            domain,
            range,
            valid_time: def.annotations.valid_time,
            render,
            claims,
            deprecated: def.annotations.deprecated,
        });
    }
    predicates.sort_by_key(|p| p.id);
    Ok(Ontology {
        classes,
        predicates,
        permissions: permissions.into_iter().collect(),
    })
}

fn check_cycles(classes: &[Class]) -> Result<(), PackError> {
    let by_id: BTreeMap<ClassId, &Class> = classes.iter().map(|c| (c.id, c)).collect();
    for start in classes {
        let mut chain = vec![start.name.clone()];
        let mut seen = BTreeSet::from([start.id]);
        let mut cur = start;
        while let Some(p) = cur.parent {
            let next = by_id[&p];
            chain.push(next.name.clone());
            if !seen.insert(next.id) {
                return Err(PackError::Cycle { chain });
            }
            cur = next;
        }
    }
    Ok(())
}

impl OntologyFile {
    /// Declared class and predicate names.
    pub(crate) fn names(&self) -> (Vec<String>, Vec<String>) {
        (
            self.classes.keys().cloned().collect(),
            self.slots.keys().cloned().collect(),
        )
    }
}
