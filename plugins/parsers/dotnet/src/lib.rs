// SPDX-License-Identifier: MIT

//! Parser for `NuGet`'s `packages.lock.json`: the `resolved` version of every package of every
//! target framework; entries of type `Direct` are the direct dependencies.
//!
//! Entries of type `Project` are references to other projects of the solution, not packages, and
//! are skipped.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::nuget_purl;
use serde_json::Value;

/// The .NET parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct DotnetParser;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

impl Parser for DotnetParser {
    fn id(&self) -> &'static str {
        "dotnet"
    }

    fn files(&self) -> &'static [&'static str] {
        &["packages.lock.json"]
    }

    fn accepts(&self, filename: &str) -> bool {
        filename == "packages.lock.json"
    }

    fn parse(&self, _filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        // serde_json limits nesting depth, so deeply nested input fails instead of overflowing.
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| malformed("not valid JSON"))?;
        let frameworks = value
            .get("dependencies")
            .and_then(Value::as_object)
            .ok_or_else(|| malformed("no dependencies"))?;
        let mut parsed = Parsed {
            technologies: vec!["tech:dotnet".to_string()],
            ..Parsed::default()
        };
        for packages in frameworks.values().filter_map(Value::as_object) {
            for (name, entry) in packages {
                let kind = entry.get("type").and_then(Value::as_str);
                if kind == Some("Project") {
                    continue;
                }
                let Some(version) = entry.get("resolved").and_then(Value::as_str) else {
                    continue;
                };
                if kind == Some("Direct") {
                    parsed.direct.push(nuget_purl(name));
                }
                parsed.components.push(ParsedComponent {
                    purl: nuget_purl(name),
                    version: Some(version.to_string()),
                });
            }
        }
        Ok(parsed)
    }
}
