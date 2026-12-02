// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from the
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_dotnet::DotnetParser;

fn parse(bytes: &[u8]) -> Result<Parsed, ParseError> {
    DotnetParser.parse("packages.lock.json", bytes)
}

fn sorted_pairs(parsed: &Parsed) -> Vec<String> {
    let mut list: Vec<String> = parsed
        .components
        .iter()
        .map(|c| format!("{} {}", c.purl, c.version.as_deref().unwrap_or("-")))
        .collect();
    list.sort();
    list.dedup();
    list
}

#[test]
fn packages_lock_reads_resolved_versions_of_every_framework() {
    let bytes = std::fs::read(format!(
        "{}/fixtures/packages.lock.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let parsed = parse(&bytes).unwrap();
    // `System.Numerics.Vectors` resolves to 4.5.0 in net462 and 4.4.0 in netstandard2.0.
    assert_eq!(
        sorted_pairs(&parsed),
        [
            "pkg:nuget/Microsoft.NETCore.Platforms 1.1.0",
            "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies 1.0.3",
            "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies.net462 1.0.3",
            "pkg:nuget/NETStandard.Library 2.0.3",
            "pkg:nuget/Newtonsoft.Json 13.0.3",
            "pkg:nuget/System.Buffers 4.5.1",
            "pkg:nuget/System.Diagnostics.DiagnosticSource 9.0.0",
            "pkg:nuget/System.Memory 4.5.5",
            "pkg:nuget/System.Numerics.Vectors 4.4.0",
            "pkg:nuget/System.Numerics.Vectors 4.5.0",
            "pkg:nuget/System.Runtime.CompilerServices.Unsafe 6.0.0",
            "pkg:nuget/System.ValueTuple 4.4.0",
        ]
    );
    let mut direct = parsed.direct.clone();
    direct.sort();
    direct.dedup();
    assert_eq!(
        direct,
        [
            "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies",
            "pkg:nuget/NETStandard.Library",
            "pkg:nuget/Newtonsoft.Json",
            "pkg:nuget/System.Diagnostics.DiagnosticSource",
            "pkg:nuget/System.ValueTuple",
        ]
    );
    assert_eq!(parsed.technologies, ["tech:dotnet"]);
}

#[test]
fn project_references_are_not_packages() {
    // Synthetic.
    let lock = br#"{"version": 2, "dependencies": {"net8.0": {
        "Sibling": {"type": "Project", "dependencies": {"Newtonsoft.Json": "13.0.3"}},
        "Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3"}
    }}}"#;
    assert_eq!(
        sorted_pairs(&parse(lock).unwrap()),
        ["pkg:nuget/Newtonsoft.Json 13.0.3"]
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
