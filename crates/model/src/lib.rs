// SPDX-License-Identifier: MIT

//! Canonical types of CyberSecurityNotifyBot, from which the JSON Schemas in `schemas/` are generated
//! (docs/architecture/data-model.md#canonical-schema).
//!
//! The normalized event is defined once, here. WASM plugins, declarative sources, and the
//! canonical feed exchange events as JSON validated against the generated schema.

mod content;
mod declarative;
mod event;
mod json_path;
mod manifest;
mod organization;
mod purl;
mod rate;
mod source_secret;
mod validate;

pub use content::{Mappings, TaxonomyEntity, load_taxonomy, normalize_text};
pub use declarative::{
    DeclarativeSource, DeclarativeType, Defaults, IdentifierCase, IdentifierPattern, JsonMapping,
    OtherIdentifier, PathSpec, load_declarative_source, placeholders, render_template,
};
pub use event::{
    Affected, Breach, Component, Cvss, DataClass, Entities, Epss, EventKind, Identifiers, Incident,
    IncidentImpact, IncidentStatus, KindFamily, NormalizedEvent, Range, RangeEvent, RangeType,
    SCHEMA_VERSION, Severity, SeverityLevel,
};
pub use json_path::JsonPath;
pub use manifest::{Capabilities, PluginKind, PluginManifest, PluginRuntime, load_manifest};
pub use organization::{is_org_id, org_id};
pub use purl::{
    cargo_purl, composer_purl, ecosystem_purl, gem_purl, golang_purl, maven_purl, npm_purl,
    nuget_purl, pypi_purl, validate_purl,
};
pub use rate::RateLimit;
pub use source_secret::{SecretPlacement, SourceSecret};
pub use validate::{FieldError, ValidationError, cpe_matches, parse_event};

/// Generated JSON Schemas: file name in `schemas/` and schema document.
pub fn json_schemas() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        (
            "normalized-event.schema.json",
            serde_json::to_value(schemars::schema_for!(NormalizedEvent)).unwrap_or_default(),
        ),
        (
            "declarative-source.schema.json",
            serde_json::to_value(schemars::schema_for!(DeclarativeSource)).unwrap_or_default(),
        ),
        (
            "plugin-manifest.schema.json",
            serde_json::to_value(schemars::schema_for!(PluginManifest)).unwrap_or_default(),
        ),
        (
            "taxonomy-entity.schema.json",
            serde_json::to_value(schemars::schema_for!(TaxonomyEntity)).unwrap_or_default(),
        ),
    ]
}
