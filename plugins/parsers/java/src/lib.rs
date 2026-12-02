// SPDX-License-Identifier: MIT

//! Parser for Java files: Gradle's `gradle.lockfile` (exact versions of every resolved
//! dependency) and Maven's `pom.xml`.
//!
//! A `pom.xml` is unresolved by nature: only the direct `<dependencies>` of the project are read.
//! A literal `<version>` gives the exact version; a property placeholder (`${spring.version}`),
//! a version range, or a version managed by a parent or BOM gives a component without version.
//! Nothing is evaluated or fetched, and the project's own coordinates are never emitted.
//!
//! The XML reader is a small tokenizer: it expands no entities, reads no DTD, and bounds the
//! nesting depth, so hostile documents cannot make it allocate or recurse without limit.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::maven_purl;

/// The Java parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct JavaParser;

/// Deepest element nesting accepted in a `pom.xml`.
const MAX_DEPTH: usize = 64;

fn malformed(message: &str) -> ParseError {
    ParseError::Malformed(message.to_string())
}

fn coordinate(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// A literal version: starts with a digit and has no placeholder or range syntax.
fn literal_version(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

fn component(group: &str, artifact: &str, version: Option<&str>) -> Option<ParsedComponent> {
    (coordinate(group) && coordinate(artifact)).then(|| ParsedComponent {
        purl: maven_purl(group, artifact),
        version: version.filter(|v| literal_version(v)).map(str::to_string),
    })
}

fn parse_gradle(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed {
        technologies: vec!["tech:java".to_string()],
        ..Parsed::default()
    };
    let mut recognized = text.contains("Gradle generated file");
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with("empty=") {
            continue;
        }
        // `group:artifact:version=configuration1,configuration2`
        let coordinates = line.split('=').next().unwrap_or(line);
        let parts: Vec<&str> = coordinates.split(':').collect();
        let [group, artifact, version] = parts[..] else {
            return Err(malformed("not a Gradle lock file"));
        };
        recognized = true;
        parsed
            .components
            .extend(component(group, artifact, Some(version)));
    }
    if !recognized {
        return Err(malformed("not a Gradle lock file"));
    }
    Ok(parsed)
}

/// What a `<dependency>` declares so far.
#[derive(Default)]
struct Declared {
    group: String,
    artifact: String,
    version: String,
}

/// The position of the reader inside the document.
const DEPENDENCY: [&str; 3] = ["project", "dependencies", "dependency"];

fn parse_pom(text: &str) -> Result<Parsed, ParseError> {
    let mut parsed = Parsed {
        technologies: vec!["tech:java".to_string()],
        ..Parsed::default()
    };
    let mut path: Vec<&str> = Vec::new();
    let mut declared: Option<Declared> = None;
    let mut content = String::new();
    let mut saw_project = false;
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let reading_field = declared.is_some() && path.len() == 4 && path[..3] == DEPENDENCY;
        let Some(open) = rest.find('<') else {
            break;
        };
        if reading_field {
            content.push_str(&rest[..open]);
        }
        at += open;
        let rest = &text[at..];
        if let Some(body) = rest.strip_prefix("<!--") {
            at += 4
                + body
                    .find("-->")
                    .ok_or_else(|| malformed("unclosed comment"))?
                + 3;
        } else if let Some(body) = rest.strip_prefix("<![CDATA[") {
            let end = body
                .find("]]>")
                .ok_or_else(|| malformed("unclosed CDATA"))?;
            if reading_field {
                content.push_str(&body[..end]);
            }
            at += 9 + end + 3;
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            // The XML declaration and the DOCTYPE; neither is interpreted.
            at += rest
                .find('>')
                .ok_or_else(|| malformed("unclosed declaration"))?
                + 1;
        } else {
            let end = rest.find('>').ok_or_else(|| malformed("unclosed tag"))?;
            let inner = rest[1..end].trim();
            at += end + 1;
            if let Some(name) = inner.strip_prefix('/') {
                if path.pop() != Some(name.trim()) {
                    return Err(malformed("mismatched tags"));
                }
                if declared.is_some() && path.len() == 3 && path[..3] == DEPENDENCY {
                    // A field of the dependency closed; `path` no longer holds it.
                    if let Some(entry) = declared.as_mut() {
                        let value = content.trim().to_string();
                        match name.trim() {
                            "groupId" => entry.group = value,
                            "artifactId" => entry.artifact = value,
                            "version" => entry.version = value,
                            _ => {}
                        }
                    }
                    content.clear();
                } else if path == DEPENDENCY[..2]
                    && name.trim() == "dependency"
                    && let Some(entry) = declared.take()
                {
                    let version = (!entry.version.is_empty()).then_some(entry.version.as_str());
                    parsed
                        .components
                        .extend(component(&entry.group, &entry.artifact, version));
                }
            } else {
                let self_closing = inner.ends_with('/');
                let name = inner
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                if name.is_empty() {
                    return Err(malformed("empty tag"));
                }
                saw_project |= path.is_empty() && name == "project";
                if self_closing {
                    continue;
                }
                if path.len() >= MAX_DEPTH {
                    return Err(malformed("nested too deeply"));
                }
                path.push(name);
                if path == DEPENDENCY {
                    declared = Some(Declared::default());
                } else if declared.is_some() && path.len() == 4 && path[..3] == DEPENDENCY {
                    content.clear();
                }
            }
        }
    }
    if !saw_project || !path.is_empty() {
        return Err(malformed("not a pom.xml"));
    }
    Ok(parsed)
}

impl Parser for JavaParser {
    fn id(&self) -> &'static str {
        "java"
    }

    fn files(&self) -> &'static [&'static str] {
        &["pom.xml", "gradle.lockfile"]
    }

    fn accepts(&self, filename: &str) -> bool {
        matches!(filename, "pom.xml" | "gradle.lockfile")
    }

    fn parse(&self, filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        let text = std::str::from_utf8(bytes).map_err(|_| malformed("not UTF-8"))?;
        if filename == "pom.xml" {
            parse_pom(text)
        } else {
            parse_gradle(text)
        }
    }
}
