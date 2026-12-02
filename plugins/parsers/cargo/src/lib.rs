// SPDX-License-Identifier: MIT

//! Parser for `Cargo.lock` (lockfile versions 1 to 4): exact versions of every crate from
//! crates.io, read from the `[[package]]` tables.
//!
//! Packages without a `source` are the workspace's own crates, the project itself: they are never
//! emitted (docs/architecture/inventory.md#privacy) and their dependencies are the direct ones.
//! Crates from Git, path, or alternative registries are not crates.io packages and are skipped.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::cargo_purl;
use toml::{Table, Value};

/// The Cargo parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct CargoParser;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

/// Whether a `source` is the crates.io registry (git index or sparse index).
fn crates_io(source: &str) -> bool {
    (source.starts_with("registry+") || source.starts_with("sparse+"))
        && source.contains("crates.io")
}

/// The crate name of a `dependencies` entry: `name`, `name 1.0.0`, or `name 1.0.0 (source)`.
fn dependency_name(entry: &str) -> Option<&str> {
    entry.split_whitespace().next()
}

fn declared(package: &Table, parsed: &mut Parsed) {
    let names = package
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(dependency_name);
    parsed.direct.extend(names.map(cargo_purl));
}

impl Parser for CargoParser {
    fn id(&self) -> &'static str {
        "cargo"
    }

    fn files(&self) -> &'static [&'static str] {
        &["Cargo.lock"]
    }

    fn accepts(&self, filename: &str) -> bool {
        filename == "Cargo.lock"
    }

    fn parse(&self, _filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        let text = std::str::from_utf8(bytes).map_err(|_| malformed("not UTF-8"))?;
        // The toml crate bounds nesting depth, so deeply nested input fails instead of
        // overflowing the stack.
        let lock: Table = text.parse().map_err(|_| malformed("not valid TOML"))?;
        let packages = lock.get("package").and_then(Value::as_array);
        let root = lock.get("root").and_then(Value::as_table);
        if packages.is_none() && root.is_none() {
            return Err(malformed("no packages"));
        }
        let mut parsed = Parsed {
            technologies: vec!["tech:rust".to_string()],
            ..Parsed::default()
        };
        // Lockfile version 1 keeps the project in a `[root]` table.
        if let Some(root) = root {
            declared(root, &mut parsed);
        }
        for package in packages.into_iter().flatten().filter_map(Value::as_table) {
            let Some(source) = package.get("source").and_then(Value::as_str) else {
                declared(package, &mut parsed);
                continue;
            };
            if !crates_io(source) {
                continue;
            }
            if let (Some(name), Some(version)) = (
                package.get("name").and_then(Value::as_str),
                package.get("version").and_then(Value::as_str),
            ) {
                parsed.components.push(ParsedComponent {
                    purl: cargo_purl(name),
                    version: Some(version.to_string()),
                });
            }
        }
        Ok(parsed)
    }
}
