//! The pack manifest (`pack.toml`, H.3).

use std::collections::BTreeMap;

use serde::Deserialize;

/// Inclusive range of `pack_format` versions this core can read.
pub const SUPPORTED_PACK_FORMATS: std::ops::RangeInclusive<i64> = 1..=1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackKind {
    Domain,
    Language,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    pub pack_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdapterKind {
    Source,
    Normaliser,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterDecl {
    pub name: String,
    pub kind: AdapterKind,
    pub file: String,
    pub abi_version: u32,
    pub fuel_limit: u64,
    pub memory_limit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub kind: PackKind,
    pub pack_format: i64,
    pub iri_namespace: String,
    #[serde(default)]
    pub depends: Vec<Dependency>,
    #[serde(default)]
    pub adapters: Vec<AdapterDecl>,
    /// First-party adapters as `name@version`.
    #[serde(default)]
    pub builtin_adapters: Vec<String>,
    pub licence: String,
    /// Source id to declared licence.
    #[serde(default)]
    pub data_licences: BTreeMap<String, String>,
}
