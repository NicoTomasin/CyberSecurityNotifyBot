// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from the
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_cargo::CargoParser;

fn parse(bytes: &[u8]) -> Result<Parsed, ParseError> {
    CargoParser.parse("Cargo.lock", bytes)
}

fn pairs(parsed: &Parsed) -> Vec<String> {
    parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect()
}

#[test]
fn registry_crates_get_exact_versions_and_workspace_crates_are_skipped() {
    let bytes = std::fs::read(format!(
        "{}/fixtures/Cargo.lock",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let parsed = parse(&bytes).unwrap();
    let pairs = pairs(&parsed);
    // 64 packages, ten of them the workspace's own crates (no `source`).
    assert_eq!(pairs.len(), 54);
    for expected in [
        "pkg:cargo/memchr 2.8.3",
        "pkg:cargo/regex 1.13.2",
        "pkg:cargo/serde_json 1.0.154",
        "pkg:cargo/tikv-jemalloc-sys 0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
    ] {
        assert!(pairs.contains(&expected.to_string()), "{expected}");
    }
    for local in ["ripgrep", "globset", "ignore", "grep-regex"] {
        assert!(
            !pairs
                .iter()
                .any(|p| p.starts_with(&format!("pkg:cargo/{local} "))),
            "{local}"
        );
    }
    assert_eq!(parsed.technologies, ["tech:rust"]);
    // ripgrep's own dependencies are direct.
    assert!(parsed.direct.contains(&"pkg:cargo/lexopt".to_string()));
    assert!(parsed.direct.contains(&"pkg:cargo/anyhow".to_string()));
}

#[test]
fn git_and_alternative_registry_crates_are_skipped() {
    // Synthetic.
    let lock = r#"
version = 3

[[package]]
name = "mine"
version = "0.1.0"
dependencies = ["serde", "fromgit"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "fromgit"
version = "0.2.0"
source = "git+https://example.com/fromgit?rev=abc#abc"

[[package]]
name = "private"
version = "0.3.0"
source = "registry+https://registry.example.com/index"
"#;
    let parsed = parse(lock.as_bytes()).unwrap();
    assert_eq!(pairs(&parsed), ["pkg:cargo/serde 1.0.0"]);
}

#[test]
fn malformed_and_deeply_nested_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    let deep = format!("a = {}{}", "[".repeat(10_000), "]".repeat(10_000));
    for bytes in [
        b"not = [toml".to_vec(),
        b"version = 4\n".to_vec(),
        vec![0xff, 0xfe, 0x00],
        deep.into_bytes(),
    ] {
        assert!(
            matches!(parse(&bytes), Err(ParseError::Malformed(_))),
            "{bytes:?}"
        );
    }
}
