// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from each
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_python::PythonParser;

fn parse(name: &str) -> Parsed {
    let path = format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    PythonParser
        .parse(name, &std::fs::read(path).unwrap())
        .unwrap()
}

fn pairs(parsed: &Parsed) -> Vec<String> {
    let mut list: Vec<String> = parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect();
    list.sort();
    list
}

#[test]
fn requirements_txt_pins_every_line_and_ignores_comments() {
    let parsed = parse("requirements.txt");
    let pairs = pairs(&parsed);
    assert_eq!(pairs.len(), 27);
    for expected in [
        "pkg:pypi/click 8.1.7",
        "pkg:pypi/jinja2 3.1.2",
        "pkg:pypi/markupsafe 2.1.3",
        "pkg:pypi/pyyaml-env-tag 0.1",
        "pkg:pypi/watchdog 3.0.0",
    ] {
        assert!(pairs.contains(&expected.to_string()), "{expected}");
    }
    assert_eq!(parsed.technologies, ["tech:python"]);
}

#[test]
fn poetry_lock_reads_every_package() {
    assert_eq!(
        pairs(&parse("poetry.lock")),
        [
            "pkg:pypi/anyio 4.15.1",
            "pkg:pypi/ast-serialize 0.13.1",
            "pkg:pypi/backports-tarfile 1.2.0",
            "pkg:pypi/backports-zstd 1.8.0",
            "pkg:pypi/build 1.6.1",
        ]
    );
}

#[test]
fn pipfile_lock_reads_default_and_develop_with_normalized_names() {
    assert_eq!(
        pairs(&parse("Pipfile.lock")),
        [
            "pkg:pypi/alabaster 1.0.0",
            "pkg:pypi/atomicwrites 1.4.1",
            "pkg:pypi/babel 2.18.0",
            "pkg:pypi/backports-tarfile 1.2.0",
            "pkg:pypi/distlib 0.4.4",
            "pkg:pypi/filelock 4.2.4",
            "pkg:pypi/packaging 26.3",
            "pkg:pypi/platformdirs 4.14.0",
        ]
    );
}

#[test]
fn uv_lock_skips_the_project_and_names_its_direct_dependencies() {
    let parsed = parse("uv.lock");
    assert_eq!(
        pairs(&parsed),
        [
            "pkg:pypi/alabaster 1.0.0",
            "pkg:pypi/anyio 4.8.0",
            "pkg:pypi/babel 2.16.0",
            "pkg:pypi/certifi 2026.10.18",
        ]
    );
    // The project is `fls`; it must not be emitted.
    assert!(!pairs(&parsed).iter().any(|p| p.contains("fls")));
    let mut direct = parsed.direct.clone();
    direct.sort();
    assert_eq!(direct, ["pkg:pypi/sphinx", "pkg:pypi/sphinx-autobuild"]);
}

#[test]
fn unpinned_requirements_are_components_without_version_and_urls_are_skipped() {
    // Synthetic.
    let text = b"requests>=2.0\nflask==2.3.*\nok==1.0 \\\n  --hash=sha256:aa\n-r other.txt\n\
                 git+https://example.com/x.git#egg=x\nname @ https://example.com/n.zip\n# note\n";
    let parsed = PythonParser.parse("requirements-dev.txt", text).unwrap();
    assert_eq!(
        pairs(&parsed),
        ["pkg:pypi/flask -", "pkg:pypi/ok 1.0", "pkg:pypi/requests -"]
    );
}

#[test]
fn lock_entries_from_git_urls_and_other_sources_are_skipped() {
    // Synthetic.
    let poetry = br#"
[[package]]
name = "Good_Pkg"
version = "1.0"

[[package]]
name = "vcs"
version = "2.0"
[package.source]
type = "git"
url = "https://example.com/vcs.git"
"#;
    let parsed = PythonParser.parse("poetry.lock", poetry).unwrap();
    assert_eq!(pairs(&parsed), ["pkg:pypi/good-pkg 1.0"]);
    let pipfile = br#"{"_meta": {}, "default": {
        "a": {"version": "==1.0"}, "b": {"git": "https://example.com/b.git"},
        "c": {"version": ">=2"}, "d": {"path": "./d", "editable": true}}}"#;
    let parsed = PythonParser.parse("Pipfile.lock", pipfile).unwrap();
    assert_eq!(pairs(&parsed), ["pkg:pypi/a 1.0"]);
}

#[test]
fn malformed_and_deeply_nested_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    let deep_json = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let deep_toml = format!("a = {}{}", "[".repeat(10_000), "]".repeat(10_000));
    for (name, bytes) in [
        ("Pipfile.lock", b"{not json".to_vec()),
        ("Pipfile.lock", deep_json.into_bytes()),
        ("Pipfile.lock", b"[]".to_vec()),
        ("poetry.lock", b"not = [toml".to_vec()),
        ("poetry.lock", deep_toml.clone().into_bytes()),
        ("uv.lock", b"version = 1\n".to_vec()),
        ("uv.lock", deep_toml.into_bytes()),
        ("requirements.txt", vec![0xff, 0xfe]),
        ("requirements.txt", b"just some prose here\n".to_vec()),
    ] {
        let result = PythonParser.parse(name, &bytes);
        assert!(
            matches!(result, Err(ParseError::Malformed(_))),
            "{name}: {result:?}"
        );
    }
}
