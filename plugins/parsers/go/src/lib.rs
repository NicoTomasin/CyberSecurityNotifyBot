// SPDX-License-Identifier: MIT

//! Parser for Go module files: `go.mod` (the `require` directives, exact versions; modules
//! without an `// indirect` comment are the direct dependencies) and `go.sum` (the module and
//! version pairs whose archive was hashed, used when `go.mod` is not at hand).
//!
//! The module's own path (`module` directive) is never emitted. Versions are written without the
//! leading `v`, as OSV records them. `replace` directives are not applied: the required version
//! is still reported.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::golang_purl;

/// The Go parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct GoParser;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

/// A module path and version, when both look like Go module syntax.
fn module_version(path: &str, version: &str) -> Option<ParsedComponent> {
    let version = version.strip_prefix('v')?;
    let valid_path = !path.is_empty()
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '~'));
    let valid_version = version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    (valid_path && valid_version).then(|| ParsedComponent {
        purl: golang_purl(path),
        version: Some(version.to_string()),
    })
}

fn parse_mod(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed {
        technologies: vec!["tech:go".to_string()],
        ..Parsed::default()
    };
    let mut has_module = false;
    let mut in_require = false;
    for raw in text.lines() {
        let (code, comment) = match raw.split_once("//") {
            Some((code, comment)) => (code.trim(), comment.trim()),
            None => (raw.trim(), ""),
        };
        let entry = if in_require {
            if code == ")" {
                in_require = false;
                continue;
            }
            code
        } else if let Some(rest) = code
            .strip_prefix("require")
            .filter(|r| r.starts_with([' ', '\t', '(']))
        {
            let rest = rest.trim_start();
            if rest == "(" {
                in_require = true;
                continue;
            }
            rest
        } else {
            has_module |= code.starts_with("module");
            continue;
        };
        let mut words = entry.split_whitespace();
        let (Some(path), Some(version)) = (words.next(), words.next()) else {
            continue;
        };
        if let Some(found) = module_version(path, version) {
            if !comment.starts_with("indirect") {
                parsed.direct.push(found.purl.clone());
            }
            parsed.components.push(found);
        }
    }
    if !has_module {
        return Err(malformed("no module directive"));
    }
    Ok(parsed)
}

fn parse_sum(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed {
        technologies: vec!["tech:go".to_string()],
        ..Parsed::default()
    };
    let mut lines = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        lines += 1;
        let mut words = line.split_whitespace();
        let (Some(path), Some(version), Some(hash)) = (words.next(), words.next(), words.next())
        else {
            return Err(malformed("not a go.sum file"));
        };
        if !hash.starts_with("h1:") {
            return Err(malformed("not a go.sum file"));
        }
        // `<version>/go.mod` lines hash only the module file, which does not mean the module is
        // used by the build.
        if version.ends_with("/go.mod") {
            continue;
        }
        parsed.components.extend(module_version(path, version));
    }
    if lines == 0 {
        return Err(malformed("empty file"));
    }
    Ok(parsed)
}

impl Parser for GoParser {
    fn id(&self) -> &'static str {
        "go"
    }

    fn files(&self) -> &'static [&'static str] {
        &["go.mod", "go.sum"]
    }

    fn accepts(&self, filename: &str) -> bool {
        matches!(filename, "go.mod" | "go.sum")
    }

    fn parse(&self, filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        let text = std::str::from_utf8(bytes).map_err(|_| malformed("not UTF-8"))?;
        if filename == "go.sum" {
            parse_sum(text)
        } else {
            parse_mod(text)
        }
    }
}
