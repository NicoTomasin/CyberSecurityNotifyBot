// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from each
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_go::GoParser;

fn parse(name: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
    GoParser.parse(name, bytes)
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn pairs(parsed: &Parsed) -> Vec<String> {
    parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect()
}

#[test]
fn go_mod_requires_without_v_prefix_and_without_the_module_itself() {
    let parsed = parse("go.mod", &fixture("go.mod")).unwrap();
    let pairs = pairs(&parsed);
    // 15 direct and 17 indirect requirements.
    assert_eq!(pairs.len(), 32);
    for expected in [
        "pkg:golang/github.com/bytedance/sonic 1.15.0",
        "pkg:golang/github.com/go-playground/validator/v10 10.30.3",
        "pkg:golang/golang.org/x/net 0.60.0",
        "pkg:golang/github.com/modern-go/concurrent 0.0.0-20180306012644-bacd9c7ef1dd",
        "pkg:golang/golang.org/x/crypto 0.57.0",
    ] {
        assert!(pairs.contains(&expected.to_string()), "{expected}");
    }
    assert!(!pairs.iter().any(|p| p.contains("gin-gonic/gin ")));
    assert_eq!(parsed.technologies, ["tech:go"]);
    // Only the first block is direct.
    assert_eq!(parsed.direct.len(), 15);
    assert!(
        parsed
            .direct
            .contains(&"pkg:golang/golang.org/x/net".to_string())
    );
    assert!(
        !parsed
            .direct
            .contains(&"pkg:golang/golang.org/x/crypto".to_string())
    );
}

#[test]
fn go_sum_lists_the_modules_whose_archive_was_hashed() {
    let parsed = parse("go.sum", &fixture("go.sum")).unwrap();
    // 97 lines, 57 of them `/go.mod` hashes only.
    assert_eq!(parsed.components.len(), 40);
    assert!(
        pairs(&parsed)
            .iter()
            .all(|p| !p.ends_with("/go.mod") && !p.contains(" v"))
    );
}

#[test]
fn single_line_require_and_replace_directives() {
    // Synthetic.
    let text = "module example.com/m\n\nrequire example.com/a v1.2.3\nrequire(\n\
                example.com/b v2.0.0+incompatible // indirect\n)\n\
                replace example.com/a => ../a\nrequirement x v1.0.0\n";
    let parsed = parse("go.mod", text.as_bytes()).unwrap();
    assert_eq!(
        pairs(&parsed),
        [
            "pkg:golang/example.com/a 1.2.3",
            "pkg:golang/example.com/b 2.0.0+incompatible"
        ]
    );
    assert_eq!(parsed.direct, ["pkg:golang/example.com/a"]);
}

#[test]
fn malformed_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    for (name, bytes) in [
        ("go.mod", b"require x v1.0.0\n".to_vec()),
        ("go.mod", vec![0xff, 0xfe]),
        ("go.sum", b"a b c\n".to_vec()),
        ("go.sum", b"\n".to_vec()),
        ("go.sum", vec![0xff]),
    ] {
        assert!(
            matches!(parse(name, &bytes), Err(ParseError::Malformed(_))),
            "{name}"
        );
    }
}
