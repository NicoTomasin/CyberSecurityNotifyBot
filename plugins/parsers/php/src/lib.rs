// SPDX-License-Identifier: MIT

//! Parser for `composer.lock`: exact versions of the `packages` and `packages-dev` entries.
//!
//! Package names are lowercased (Packagist names are case-insensitive) and the leading `v` of a
//! version is removed, as advisory data writes them. Branch versions (`dev-main`) are not
//! releases and are skipped.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::composer_purl;
use serde_json::Value;

/// The PHP parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct PhpParser;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

impl Parser for PhpParser {
    fn id(&self) -> &'static str {
        "php"
    }

    fn files(&self) -> &'static [&'static str] {
        &["composer.lock"]
    }

    fn accepts(&self, filename: &str) -> bool {
        filename == "composer.lock"
    }

    fn parse(&self, _filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        // serde_json limits nesting depth, so deeply nested input fails instead of overflowing.
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| malformed("not valid JSON"))?;
        let root = value
            .as_object()
            .ok_or_else(|| malformed("not a JSON object"))?;
        if !root.contains_key("packages") && !root.contains_key("packages-dev") {
            return Err(malformed("no packages"));
        }
        let mut parsed = Parsed {
            technologies: vec!["tech:php".to_string()],
            ..Parsed::default()
        };
        for section in ["packages", "packages-dev"] {
            let packages = root
                .get(section)
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            for package in packages {
                let (Some(name), Some(version)) = (
                    package.get("name").and_then(Value::as_str),
                    package.get("version").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let version = version.strip_prefix('v').unwrap_or(version);
                // Platform packages have no vendor; branches (`dev-main`, `1.x-dev`) have no
                // release number.
                if !name.contains('/')
                    || !version.starts_with(|c: char| c.is_ascii_digit())
                    || version.ends_with("-dev")
                {
                    continue;
                }
                parsed.components.push(ParsedComponent {
                    purl: composer_purl(&name.to_ascii_lowercase()),
                    version: Some(version.to_string()),
                });
            }
        }
        Ok(parsed)
    }
}
