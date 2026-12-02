// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from the
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_php::PhpParser;

fn parse(bytes: &[u8]) -> Result<Parsed, ParseError> {
    PhpParser.parse("composer.lock", bytes)
}

fn pairs(parsed: &Parsed) -> Vec<String> {
    parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect()
}

#[test]
fn composer_lock_reads_packages_and_dev_packages() {
    let bytes = std::fs::read(format!(
        "{}/fixtures/composer.lock",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        pairs(&parsed),
        [
            "pkg:composer/composer/ca-bundle 1.6.1",
            "pkg:composer/composer/class-map-generator 1.9.0",
            "pkg:composer/composer/metadata-minifier 1.0.1",
            "pkg:composer/composer/pcre 2.3.2",
            "pkg:composer/composer/semver 3.6.0",
            "pkg:composer/phpstan/phpstan 1.12.33",
            "pkg:composer/phpstan/phpstan-deprecation-rules 1.2.1",
        ]
    );
    assert_eq!(parsed.technologies, ["tech:php"]);
}

#[test]
fn v_prefix_case_branches_and_platform_packages() {
    // Synthetic.
    let lock = br#"{"packages": [
        {"name": "Vendor/Pkg", "version": "v2.1.0"},
        {"name": "vendor/branch", "version": "dev-main"},
        {"name": "vendor/old", "version": "1.x-dev"},
        {"name": "php", "version": "8.2.0"},
        {"name": "vendor/beta", "version": "3.0.0-beta1"}
    ]}"#;
    assert_eq!(
        pairs(&parse(lock).unwrap()),
        [
            "pkg:composer/vendor/pkg 2.1.0",
            "pkg:composer/vendor/beta 3.0.0-beta1"
        ]
    );
}

#[test]
fn malformed_and_deeply_nested_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    for bytes in [
        b"{not json".to_vec(),
        b"[]".to_vec(),
        b"{}".to_vec(),
        deep.into_bytes(),
    ] {
        assert!(matches!(parse(&bytes), Err(ParseError::Malformed(_))));
    }
}
