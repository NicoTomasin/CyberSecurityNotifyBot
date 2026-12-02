// SPDX-License-Identifier: MIT

//! Parser for Python files: `requirements.txt` (and its `requirements-*.txt` variants),
//! `poetry.lock`, `Pipfile.lock`, and `uv.lock`.
//!
//! Lock files give exact versions of every package from `PyPI`. A requirement pinned with `==`
//! gives its version; any other requirement is a component without version, like the entries of
//! `package.json` (docs/architecture/inventory.md#privacy). Packages from Git, URLs, or local
//! paths, and the project itself, are never emitted.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::pypi_purl;
use serde_json::Value as Json;
use toml::{Table, Value};

/// The Python parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonParser;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

fn component(name: &str, version: Option<&str>) -> ParsedComponent {
    ParsedComponent {
        purl: pypi_purl(name),
        version: version.map(str::to_string),
    }
}

/// Whether `name` can be a project name (PEP 508).
fn project_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Whether `version` is a plain version, not a wildcard (`1.*`) or an expression.
fn exact_version(version: &str) -> bool {
    version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'))
}

/// One logical requirement line, or `None` for options, URLs, and lines that are not
/// requirements.
fn requirement(line: &str) -> Option<ParsedComponent> {
    // `-r other.txt`, `-e .`, `--index-url ...`, `--hash=...`.
    if line.starts_with('-') {
        return None;
    }
    // Environment markers and per-requirement options follow `;` or ` --`.
    let spec = line.split(';').next().unwrap_or(line);
    let spec = spec.split(" --").next().unwrap_or(spec);
    // `name @ https://...` and bare URLs or paths are not registry packages.
    if spec.contains('@') || spec.contains("://") || spec.contains('/') {
        return None;
    }
    let spec = spec.trim();
    let end = spec
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(spec.len());
    let (name, rest) = spec.split_at(end);
    if !project_name(name) {
        return None;
    }
    // Extras: `name[extra1,extra2]`.
    let rest = match rest.trim_start().strip_prefix('[') {
        Some(extras) => extras.split_once(']')?.1,
        None => rest,
    };
    // What follows the name must be a version specifier, not more prose.
    let rest_trimmed = rest.trim_start();
    if !(rest_trimmed.is_empty() || rest_trimmed.starts_with(['<', '>', '=', '!', '~', '('])) {
        return None;
    }
    let pinned = rest
        .split(',')
        .map(str::trim)
        .find_map(|clause| {
            clause
                .strip_prefix("===")
                .or_else(|| clause.strip_prefix("=="))
        })
        .map(str::trim)
        .filter(|v| exact_version(v));
    Some(component(name, pinned))
}

fn parse_requirements(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed {
        technologies: vec!["tech:python".to_string()],
        ..Parsed::default()
    };
    let mut logical = String::new();
    // Lines that are neither options nor requirements, such as a URL or prose.
    let mut rejected = 0;
    for raw in text.lines() {
        let mut line = raw.trim_end();
        let continued = line.ends_with('\\');
        if continued {
            line = &line[..line.len() - 1];
        }
        logical.push_str(line);
        if continued {
            logical.push(' ');
            continue;
        }
        // A comment starts at `#` at the beginning of a line or after whitespace.
        let mut content = logical.as_str();
        if content.trim_start().starts_with('#') {
            content = "";
        } else if let Some(at) = content.find(" #") {
            content = &content[..at];
        }
        let content = content.trim();
        if !content.is_empty() {
            match requirement(content) {
                Some(found) => parsed.components.push(found),
                None if !content.starts_with('-') => rejected += 1,
                None => {}
            }
        }
        logical.clear();
    }
    if parsed.components.is_empty() && rejected > 0 {
        return Err(malformed("no requirements"));
    }
    Ok(parsed)
}

fn toml_table(text: &str) -> Result<Table, ParseError> {
    // The toml crate bounds nesting depth, so deeply nested input fails instead of overflowing.
    text.parse().map_err(|_| malformed("not valid TOML"))
}

fn parse_poetry(text: &str) -> Result<Parsed, ParseError> {
    let lock = toml_table(text)?;
    let packages = lock
        .get("package")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("no packages"))?;
    let mut parsed = Parsed {
        technologies: vec!["tech:python".to_string()],
        ..Parsed::default()
    };
    for package in packages.iter().filter_map(Value::as_table) {
        // Packages with a `source` come from Git, URLs, paths, or other indexes.
        if package.contains_key("source") {
            continue;
        }
        if let (Some(name), Some(version)) = (
            package.get("name").and_then(Value::as_str),
            package.get("version").and_then(Value::as_str),
        ) {
            parsed.components.push(component(name, Some(version)));
        }
    }
    Ok(parsed)
}

fn dependency_names(value: Option<&Value>) -> impl Iterator<Item = &str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|d| d.get("name").and_then(Value::as_str))
}

fn parse_uv(text: &str) -> Result<Parsed, ParseError> {
    let lock = toml_table(text)?;
    let packages = lock
        .get("package")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("no packages"))?;
    let mut parsed = Parsed {
        technologies: vec!["tech:python".to_string()],
        ..Parsed::default()
    };
    for package in packages.iter().filter_map(Value::as_table) {
        let source = package.get("source").and_then(Value::as_table);
        let registry = source
            .and_then(|s| s.get("registry"))
            .and_then(Value::as_str);
        match registry {
            Some(url) if url.contains("pypi.org") => {
                if let (Some(name), Some(version)) = (
                    package.get("name").and_then(Value::as_str),
                    package.get("version").and_then(Value::as_str),
                ) {
                    parsed.components.push(component(name, Some(version)));
                }
            }
            Some(_) => {}
            // The project itself (virtual, editable, or directory source) declares the direct
            // dependencies, including optional and development groups.
            None => {
                let mut names: Vec<&str> = dependency_names(package.get("dependencies")).collect();
                for group in ["optional-dependencies", "dev-dependencies"] {
                    if let Some(groups) = package.get(group).and_then(Value::as_table) {
                        names.extend(groups.values().flat_map(|g| dependency_names(Some(g))));
                    }
                }
                parsed.direct.extend(names.into_iter().map(pypi_purl));
            }
        }
    }
    Ok(parsed)
}

fn parse_pipfile(bytes: &[u8]) -> Result<Parsed, ParseError> {
    // serde_json limits nesting depth, so deeply nested input fails instead of overflowing.
    let value: Json = serde_json::from_slice(bytes).map_err(|_| malformed("not valid JSON"))?;
    let root = value
        .as_object()
        .ok_or_else(|| malformed("not a JSON object"))?;
    if !root.contains_key("_meta") && !root.contains_key("default") {
        return Err(malformed("not a Pipfile.lock"));
    }
    let mut parsed = Parsed {
        technologies: vec!["tech:python".to_string()],
        ..Parsed::default()
    };
    for section in ["default", "develop"] {
        let Some(packages) = root.get(section).and_then(Json::as_object) else {
            continue;
        };
        for (name, entry) in packages {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            // Git, path, and file dependencies are not registry packages.
            if ["git", "path", "file", "ref", "editable"]
                .iter()
                .any(|key| entry.contains_key(*key))
            {
                continue;
            }
            let version = entry
                .get("version")
                .and_then(Json::as_str)
                .and_then(|v| v.strip_prefix("=="))
                .filter(|v| exact_version(v));
            if let Some(version) = version {
                parsed.components.push(component(name, Some(version)));
            }
        }
    }
    Ok(parsed)
}

/// `requirements.txt` and its common variants (`requirements-dev.txt`, `dev_requirements.txt`).
fn is_requirements(filename: &str) -> bool {
    let name = filename.to_ascii_lowercase();
    let Some(stem) = name.strip_suffix(".txt") else {
        return false;
    };
    stem == "requirements"
        || stem.starts_with("requirements-")
        || stem.starts_with("requirements_")
        || stem.ends_with("-requirements")
        || stem.ends_with("_requirements")
}

impl Parser for PythonParser {
    fn id(&self) -> &'static str {
        "python"
    }

    fn files(&self) -> &'static [&'static str] {
        &["requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock"]
    }

    fn accepts(&self, filename: &str) -> bool {
        matches!(filename, "poetry.lock" | "Pipfile.lock" | "uv.lock") || is_requirements(filename)
    }

    fn parse(&self, filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        if filename == "Pipfile.lock" {
            return parse_pipfile(bytes);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| malformed("not UTF-8"))?;
        match filename {
            "poetry.lock" => parse_poetry(text),
            "uv.lock" => parse_uv(text),
            _ => parse_requirements(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(line: &str) -> Option<(String, Option<String>)> {
        requirement(line).map(|c| (c.purl, c.version))
    }

    #[test]
    fn requirement_lines_in_every_form() {
        let some = |purl: &str, version: Option<&str>| {
            Some((purl.to_string(), version.map(str::to_string)))
        };
        assert_eq!(
            pair("Django==4.2.7"),
            some("pkg:pypi/django", Some("4.2.7"))
        );
        assert_eq!(
            pair("requests[security,socks] == 2.31.0 ; python_version >= '3.8'"),
            some("pkg:pypi/requests", Some("2.31.0"))
        );
        assert_eq!(
            pair("urllib3==1.26.18 --hash=sha256:abc"),
            some("pkg:pypi/urllib3", Some("1.26.18"))
        );
        assert_eq!(pair("Flask_Login>=0.6"), some("pkg:pypi/flask-login", None));
        assert_eq!(pair("numpy==1.*"), some("pkg:pypi/numpy", None));
        assert_eq!(pair("six~=1.16,!=1.15"), some("pkg:pypi/six", None));
        assert_eq!(
            pair("pkg==1.0,<2"),
            some("pkg:pypi/pkg", Some("1.0")),
            "a pin among other clauses"
        );
        assert_eq!(pair("-r base.txt"), None);
        assert_eq!(pair("-e git+https://example.com/x.git#egg=x"), None);
        assert_eq!(pair("x @ https://example.com/x.zip"), None);
        assert_eq!(pair("./local/path"), None);
        assert_eq!(pair("https://example.com/x.whl"), None);
    }

    #[test]
    fn requirements_file_names() {
        for name in [
            "requirements.txt",
            "Requirements.txt",
            "requirements-dev.txt",
            "requirements_test.txt",
            "dev-requirements.txt",
            "test_requirements.txt",
        ] {
            assert!(is_requirements(name), "{name}");
        }
        for name in [
            "notes.txt",
            "requirements.md",
            "requirements",
            "my-requirements-list.txt",
        ] {
            assert!(!is_requirements(name), "{name}");
        }
    }
}
