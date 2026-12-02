// SPDX-License-Identifier: MIT

//! Parser for Bundler's `Gemfile.lock`: exact versions of every gem in the `GEM` sections, and
//! the `DEPENDENCIES` section as the direct dependencies.
//!
//! Gems from `GIT` and `PATH` sections are not registry gems and are skipped. A platform suffix
//! (`1.15.4-x86_64-linux`) is removed from the version.

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, ParsedComponent, Parser};
use cybersecurity_notify_bot_model::gem_purl;

/// The Ruby parser plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct RubyParser;

/// Section headers of a `Gemfile.lock`.
const SECTIONS: &[&str] = &[
    "GEM",
    "GIT",
    "PATH",
    "PLUGIN SOURCE",
    "SPECS",
    "PLATFORMS",
    "DEPENDENCIES",
    "CHECKSUMS",
    "RUBY VERSION",
    "BUNDLED WITH",
];

#[derive(PartialEq)]
enum Section {
    Gems,
    Dependencies,
    Other,
}

fn gem_name(text: &str) -> Option<&str> {
    let valid = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    valid.then_some(text)
}

impl Parser for RubyParser {
    fn id(&self) -> &'static str {
        "ruby"
    }

    fn files(&self) -> &'static [&'static str] {
        &["Gemfile.lock"]
    }

    fn accepts(&self, filename: &str) -> bool {
        filename == "Gemfile.lock"
    }

    fn parse(&self, _filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ParseError::Malformed("not UTF-8".to_string()))?;
        let mut parsed = Parsed {
            technologies: vec!["tech:ruby".to_string()],
            ..Parsed::default()
        };
        let mut section = Section::Other;
        let mut known_section = false;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // Headers start at the first column.
            if !line.starts_with(' ') {
                known_section |= SECTIONS.contains(&line.trim_end());
                section = if line.trim_end() == "GEM" {
                    Section::Gems
                } else if line.trim_end() == "DEPENDENCIES" {
                    Section::Dependencies
                } else {
                    Section::Other
                };
                continue;
            }
            match section {
                // Specs are indented by four spaces; their own dependencies by six.
                Section::Gems if line.starts_with("    ") && !line.starts_with("     ") => {
                    let Some((name, rest)) = line.trim().split_once(" (") else {
                        continue;
                    };
                    let version = rest.trim_end_matches(')');
                    let version = version.split('-').next().unwrap_or(version);
                    if let Some(name) = gem_name(name)
                        && version.starts_with(|c: char| c.is_ascii_digit())
                    {
                        parsed.components.push(ParsedComponent {
                            purl: gem_purl(name),
                            version: Some(version.to_string()),
                        });
                    }
                }
                Section::Dependencies => {
                    let name = line
                        .trim()
                        .split([' ', '!', '('])
                        .next()
                        .unwrap_or_default();
                    if let Some(name) = gem_name(name) {
                        parsed.direct.push(gem_purl(name));
                    }
                }
                _ => {}
            }
        }
        if !known_section {
            return Err(ParseError::Malformed("not a Gemfile.lock".to_string()));
        }
        Ok(parsed)
    }
}
