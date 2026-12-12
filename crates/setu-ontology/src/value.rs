//! Format-independent value tree and canonical CBOR encoding.
//!
//! Every TOML and YAML file is parsed into [`Value`] and hashed through
//! [`Value::canonical_cbor`], so key order, whitespace and comments never
//! change a hash.

use std::collections::BTreeMap;

/// A parsed configuration value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        // n < 24 always fits.
        out.push(m | u8::try_from(n).unwrap_or(0));
    } else if let Ok(v) = u8::try_from(n) {
        out.push(m | 0x18);
        out.push(v);
    } else if let Ok(v) = u16::try_from(n) {
        out.push(m | 0x19);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(n) {
        out.push(m | 0x1a);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(m | 0x1b);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

impl Value {
    /// Encode as canonical CBOR: definite lengths, integers in their shortest
    /// form, floats always as 64-bit, and map keys sorted by their encoded bytes.
    #[must_use]
    pub fn canonical_cbor(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Null => out.push(0xf6),
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Int(i) => {
                if *i >= 0 {
                    head(out, 0, i.unsigned_abs());
                } else {
                    head(out, 1, i.unsigned_abs() - 1);
                }
            }
            Value::Float(f) => {
                out.push(0xfb);
                out.extend_from_slice(&f.to_be_bytes());
            }
            Value::Str(s) => text(out, s),
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                for v in a {
                    v.encode(out);
                }
            }
            Value::Map(m) => {
                let mut entries: Vec<(Vec<u8>, &Value)> = m
                    .iter()
                    .map(|(k, v)| {
                        let mut kb = Vec::new();
                        text(&mut kb, k);
                        (kb, v)
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    out.extend_from_slice(&k);
                    v.encode(out);
                }
            }
        }
    }

    /// Build from a TOML value. Datetimes become their canonical text form.
    #[must_use]
    pub fn from_toml(v: &toml::Value) -> Value {
        match v {
            toml::Value::String(s) => Value::Str(s.clone()),
            toml::Value::Integer(i) => Value::Int(*i),
            toml::Value::Float(f) => Value::Float(*f),
            toml::Value::Boolean(b) => Value::Bool(*b),
            toml::Value::Datetime(d) => Value::Str(d.to_string()),
            toml::Value::Array(a) => Value::Array(a.iter().map(Value::from_toml).collect()),
            toml::Value::Table(t) => Value::Map(
                t.iter()
                    .map(|(k, v)| (k.clone(), Value::from_toml(v)))
                    .collect(),
            ),
        }
    }

    /// Build from a YAML value. Returns `None` for a non-string map key or an
    /// integer outside `i64`.
    #[must_use]
    pub fn from_yaml(v: &serde_yaml_ng::Value) -> Option<Value> {
        use serde_yaml_ng::Value as Y;
        Some(match v {
            Y::Null => Value::Null,
            Y::Bool(b) => Value::Bool(*b),
            Y::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else if n.is_f64() {
                    Value::Float(n.as_f64()?)
                } else {
                    return None;
                }
            }
            Y::String(s) => Value::Str(s.clone()),
            Y::Sequence(s) => {
                Value::Array(s.iter().map(Value::from_yaml).collect::<Option<Vec<_>>>()?)
            }
            Y::Mapping(m) => {
                let mut out = BTreeMap::new();
                for (k, v) in m {
                    out.insert(k.as_str()?.to_owned(), Value::from_yaml(v)?);
                }
                Value::Map(out)
            }
            Y::Tagged(t) => Value::from_yaml(&t.value)?,
        })
    }
}
