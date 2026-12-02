// SPDX-License-Identifier: MIT

//! The plugin manifest, `plugin.toml` (docs/architecture/plugins.md#plugin-manifest).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::rate::RateLimit;
use crate::source_secret::SourceSecret;

/// Kinds of plugins (docs/architecture/plugins.md#plugin-kinds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PluginKind {
    /// Fetches items on a schedule.
    Source,
    /// Turns uploaded files into components.
    Parser,
    /// Adds data to stories.
    Enricher,
    /// Checks watched identities.
    ExposureProvider,
    /// Delivers messages and receives commands.
    Platform,
}

impl PluginKind {
    /// Directory under `plugins/` holding plugins of this kind.
    pub fn directory(self) -> &'static str {
        match self {
            Self::Source => "sources",
            Self::Parser => "parsers",
            Self::Enricher => "enrichers",
            Self::ExposureProvider => "exposure",
            Self::Platform => "platforms",
        }
    }
}

/// How a plugin runs (docs/architecture/plugin-runtimes.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PluginRuntime {
    /// Compiled into the binary.
    Native,
    /// A WebAssembly component.
    Wasm,
}

/// Capabilities a plugin declares; the core enforces them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// The only hosts the plugin may contact.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Named secrets the operator must provide.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Whether the plugin keeps persistent state.
    #[serde(default)]
    pub state: bool,
}

/// `plugin.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Plugin manifest")]
pub struct PluginManifest {
    /// Plugin ID: lowercase ASCII letters, digits, and `-`; equal to its directory name.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Plugin kind.
    pub kind: PluginKind,
    /// Runtime.
    pub runtime: PluginRuntime,
    /// WIT world the plugin implements; required for WASM plugins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    /// Plugin version.
    pub version: String,
    /// SPDX license expression.
    pub license: String,
    /// Schedule, for sources and scheduled enrichers (`1h`, `30m`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Whether the plugin is enabled when the operator says nothing.
    #[serde(default = "enabled")]
    pub default_enabled: bool,
    /// Whether the source mirrors a whole database (exempt from retention).
    #[serde(default)]
    pub mirror: bool,
    /// Purl types (`npm`) a mirror covers; required for mirrors, only for mirrors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecosystems: Vec<String>,
    /// Request limit to the source's hosts, `<requests>/<duration>` (`5/30s`); sources only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<String>,
    /// The API key the HTTP layer adds to requests (`[secret]` table); sources only. Its name must
    /// also be listed in `capabilities.secrets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SourceSecret>,
    /// Declared capabilities.
    #[serde(default)]
    pub capabilities: Capabilities,
}

fn enabled() -> bool {
    true
}

fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Parses and validates a manifest found at `plugins/<directory>/<dir_name>/plugin.toml`.
pub fn load_manifest(
    directory: &str,
    dir_name: &str,
    text: &str,
) -> Result<PluginManifest, Vec<String>> {
    let manifest: PluginManifest = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
    let mut problems = Vec::new();
    if !is_id(&manifest.id) {
        problems.push(format!(
            "id `{}` must be lowercase letters, digits, and `-`",
            manifest.id
        ));
    }
    if manifest.id != dir_name {
        problems.push(format!(
            "id `{}` must equal the directory name `{dir_name}`",
            manifest.id
        ));
    }
    if manifest.kind.directory() != directory {
        problems.push(format!(
            "a {:?} plugin belongs in plugins/{}/",
            manifest.kind,
            manifest.kind.directory()
        ));
    }
    if manifest.name.trim().is_empty() || manifest.license.trim().is_empty() {
        problems.push("name and license must not be empty".to_string());
    }
    if manifest.runtime == PluginRuntime::Wasm && manifest.api.is_none() {
        problems.push("WASM plugins must declare `api`".to_string());
    }
    let scheduled = matches!(manifest.kind, PluginKind::Source | PluginKind::Enricher);
    if manifest.interval.is_some() && !scheduled {
        problems.push("only sources and enrichers have an `interval`".to_string());
    }
    if manifest.mirror && manifest.kind != PluginKind::Source {
        problems.push("only sources can set `mirror`".to_string());
    }
    if manifest.mirror == manifest.ecosystems.is_empty() {
        problems.push("mirrors, and only mirrors, list the `ecosystems` they cover".to_string());
    }
    if manifest.kind != PluginKind::Source && (manifest.rate.is_some() || manifest.secret.is_some())
    {
        problems.push("only sources can set `rate` and `[secret]`".to_string());
    }
    if let Some(rate) = &manifest.rate
        && let Err(problem) = RateLimit::parse(rate)
    {
        problems.push(problem);
    }
    if let Some(secret) = &manifest.secret {
        problems.extend(secret.validate());
        problems.extend(secret.validate_hosts(&manifest.capabilities.hosts));
        if !manifest.capabilities.secrets.contains(&secret.name) {
            problems.push(format!(
                "secret `{}` must also be listed in `capabilities.secrets`",
                secret.name
            ));
        }
    }
    if problems.is_empty() {
        Ok(manifest)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARSER: &str = "id = \"npm\"\nname = \"npm\"\nkind = \"parser\"\nruntime = \"native\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n";

    const SOURCE: &str = "id = \"npm\"\nname = \"npm\"\nkind = \"source\"\nruntime = \"native\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n";
    const SECRET: &str = "[secret]\nname = \"NPM_API_KEY\"\nheader = \"apiKey\"\n";

    #[test]
    fn manifest_rules_are_enforced() {
        assert!(load_manifest("parsers", "npm", PARSER).is_ok());
        let cases = [
            ("parsers", "pnpm", PARSER, "must equal the directory name"),
            ("sources", "npm", PARSER, "belongs in plugins/parsers/"),
            (
                "parsers",
                "npm",
                &format!("{PARSER}interval = \"1h\"\n"),
                "only sources and enrichers",
            ),
            (
                "parsers",
                "npm",
                &format!("{PARSER}mirror = true\n"),
                "only sources can set",
            ),
            (
                "parsers",
                "npm",
                &PARSER.replace("native", "wasm"),
                "must declare `api`",
            ),
            (
                "parsers",
                "npm",
                &format!("{PARSER}color = \"red\"\n"),
                "unknown field",
            ),
            (
                "sources",
                "npm",
                &format!(
                    "{}mirror = true\n",
                    PARSER.replace("\"parser\"", "\"source\"")
                ),
                "list the `ecosystems`",
            ),
            (
                "sources",
                "npm",
                &format!(
                    "{}ecosystems = [\"npm\"]\n",
                    PARSER.replace("\"parser\"", "\"source\"")
                ),
                "list the `ecosystems`",
            ),
            (
                "parsers",
                "npm",
                &format!("{PARSER}rate = \"5/30s\"\n"),
                "only sources can set",
            ),
            (
                "sources",
                "npm",
                &format!("{SOURCE}rate = \"often\"\n"),
                "is not a limit",
            ),
            (
                "sources",
                "npm",
                &format!("{SOURCE}{SECRET}"),
                "must also be listed in `capabilities.secrets`",
            ),
            (
                "sources",
                "npm",
                &format!("{SOURCE}[secret]\nname = \"lower\"\nheader = \"k\"\n"),
                "UPPER_SNAKE_CASE",
            ),
            (
                "sources",
                "npm",
                &format!(
                    "{SOURCE}[secret]\nname = \"NPM_API_KEY\"\nheader = \"k\"\nhosts = [\"other.example\"]\n\
                     [capabilities]\nsecrets = [\"NPM_API_KEY\"]\nhosts = [\"registry.npmjs.org\"]\n"
                ),
                "must also be one of the declared hosts",
            ),
        ];
        let keyed = format!(
            "{SOURCE}rate = \"5/30s\"\n{SECRET}[capabilities]\nsecrets = [\"NPM_API_KEY\"]\n"
        );
        let manifest = load_manifest("sources", "npm", &keyed).unwrap();
        assert_eq!(manifest.rate.as_deref(), Some("5/30s"));
        assert_eq!(manifest.secret.unwrap().name, "NPM_API_KEY");
        let mirror = format!(
            "{}mirror = true\necosystems = [\"npm\"]\n",
            PARSER.replace("\"parser\"", "\"source\"")
        );
        assert!(load_manifest("sources", "npm", &mirror).is_ok());
        for (directory, dir_name, text, expected) in cases {
            let problems = load_manifest(directory, dir_name, text).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains(expected)),
                "{expected}: {problems:?}"
            );
        }
    }
}
