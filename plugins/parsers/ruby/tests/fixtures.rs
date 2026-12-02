// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from the
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_ruby::RubyParser;

fn parse(bytes: &[u8]) -> Result<Parsed, ParseError> {
    RubyParser.parse("Gemfile.lock", bytes)
}

fn pairs(parsed: &Parsed) -> Vec<String> {
    parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect()
}

#[test]
fn gemfile_lock_reads_specs_without_platform_suffixes() {
    let bytes = std::fs::read(format!(
        "{}/fixtures/Gemfile.lock",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let parsed = parse(&bytes).unwrap();
    let pairs = pairs(&parsed);
    for expected in [
        "pkg:gem/rubocop 1.92.3",
        "pkg:gem/ast 2.4.3",
        "pkg:gem/minitest 6.1.0",
        "pkg:gem/language_server-protocol 3.17.0.6",
        "pkg:gem/parser 3.3.14.0",
        // `rubydex (0.4.4-x86_64-linux)` and its three siblings.
        "pkg:gem/rubydex 0.4.4",
        "pkg:gem/sorbet-static 0.6.13707",
    ] {
        assert!(pairs.contains(&expected.to_string()), "{expected}");
    }
    assert!(
        pairs
            .iter()
            .all(|p| !p.split(' ').nth(1).unwrap().contains('-'))
    );
    // One plain line and four platform variants; the core merges them into one pair.
    assert_eq!(
        pairs
            .iter()
            .filter(|p| p.starts_with("pkg:gem/rubydex "))
            .count(),
        5
    );
    assert_eq!(parsed.technologies, ["tech:ruby"]);
    // The DEPENDENCIES section lists 37 gems.
    assert_eq!(parsed.direct.len(), 37);
    assert!(parsed.direct.contains(&"pkg:gem/rubocop".to_string()));
    assert!(!parsed.direct.contains(&"pkg:gem/ast".to_string()));
}

#[test]
fn git_and_path_gems_are_skipped() {
    // Synthetic.
    let text = "GIT\n  remote: https://example.com/x.git\n  revision: abc\n  specs:\n    \
                fromgit (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    \
                rack (3.0.0)\n      webrick\n    nokogiri (1.15.4-x86_64-linux)\n\n\
                DEPENDENCIES\n  rack (~> 3.0)\n  fromgit!\n";
    let parsed = parse(text.as_bytes()).unwrap();
    assert_eq!(
        pairs(&parsed),
        ["pkg:gem/rack 3.0.0", "pkg:gem/nokogiri 1.15.4"]
    );
    assert_eq!(parsed.direct, ["pkg:gem/rack", "pkg:gem/fromgit"]);
}

#[test]
fn malformed_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    for bytes in [
        vec![0xff, 0xfe],
        b"just text\nmore text\n".to_vec(),
        Vec::new(),
    ] {
        assert!(matches!(parse(&bytes), Err(ParseError::Malformed(_))));
    }
}
