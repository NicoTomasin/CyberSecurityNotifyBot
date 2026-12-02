// SPDX-License-Identifier: MIT

//! Fixture tests; provenance in fixtures/README.md. Expected values were read by hand from each
//! fixture.

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{ParseError, Parsed, Parser};
use cybersecurity_notify_bot_parser_java::JavaParser;

fn parse(name: &str, bytes: &[u8]) -> Result<Parsed, ParseError> {
    JavaParser.parse(name, bytes)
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
fn gradle_lockfile_reads_every_resolved_dependency() {
    let parsed = parse("gradle.lockfile", &fixture("gradle.lockfile")).unwrap();
    let pairs = pairs(&parsed);
    assert_eq!(pairs.len(), 68);
    for expected in [
        "pkg:maven/ch.qos.logback/logback-classic 1.3.14",
        "pkg:maven/com.fasterxml.jackson.core/jackson-databind 2.16.2",
        "pkg:maven/io.netty/netty-common 4.1.109.Final",
        "pkg:maven/javax.inject/javax.inject 1",
        "pkg:maven/org.slf4j/slf4j-api 2.0.13",
    ] {
        assert!(pairs.contains(&expected.to_string()), "{expected}");
    }
    assert_eq!(parsed.technologies, ["tech:java"]);
}

#[test]
fn pom_reads_direct_dependencies_with_literal_versions_only() {
    let parsed = parse("pom.xml", &fixture("pom.xml")).unwrap();
    // Nine dependencies: three with a literal version, three with a `${...}` placeholder, three
    // whose version the parent manages. Plugins and the project itself are not read.
    assert_eq!(
        pairs(&parsed),
        [
            "pkg:maven/org.junit.jupiter/junit-jupiter -",
            "pkg:maven/org.junit-pioneer/junit-pioneer -",
            "pkg:maven/net.bytebuddy/byte-buddy -",
            "pkg:maven/net.bytebuddy/byte-buddy-agent -",
            "pkg:maven/org.mockito/mockito-inline -",
            "pkg:maven/com.google.jimfs/jimfs 1.3.2",
            "pkg:maven/org.apache.commons/commons-lang3 3.22.0",
            "pkg:maven/commons-codec/commons-codec 1.23.0",
            "pkg:maven/org.openjdk.jmh/jmh-core -",
        ]
    );
    assert!(!pairs(&parsed).iter().any(|p| p.contains("commons-io")));
}

#[test]
fn pom_ignores_management_plugins_comments_and_cdata() {
    // Synthetic.
    let pom = r#"<?xml version="1.0"?>
<!DOCTYPE project [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>example</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencyManagement><dependencies><dependency>
    <groupId>managed</groupId><artifactId>only</artifactId><version>9.9</version>
  </dependency></dependencies></dependencyManagement>
  <dependencies>
    <!-- <dependency><groupId>commented</groupId><artifactId>out</artifactId></dependency> -->
    <dependency><groupId>g</groupId><artifactId>a</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>x</groupId><artifactId><![CDATA[cdata]]></artifactId><version>2.5.1</version></dependency>
    <dependency><groupId>${project.groupId}</groupId><artifactId>y</artifactId><version>1</version></dependency>
    <dependency><groupId>z</groupId><artifactId>z</artifactId><version>&b;</version></dependency>
  </dependencies>
  <build><plugins><plugin><dependencies><dependency>
    <groupId>plugin</groupId><artifactId>dep</artifactId><version>3.0</version>
  </dependency></dependencies></plugin></plugins></build>
</project>"#;
    let parsed = parse("pom.xml", pom.as_bytes()).unwrap();
    assert_eq!(
        pairs(&parsed),
        [
            "pkg:maven/g/a -",
            "pkg:maven/x/cdata 2.5.1",
            "pkg:maven/z/z -"
        ]
    );
}

#[test]
fn malformed_and_deeply_nested_input_fails_cleanly() {
    // Synthetic adversarial inputs.
    let deep = format!("<project>{}</project>", "<a>".repeat(10_000));
    for (name, bytes) in [
        ("pom.xml", b"<project><a></b></project>".to_vec()),
        ("pom.xml", b"<project>".to_vec()),
        ("pom.xml", b"<other></other>".to_vec()),
        ("pom.xml", b"not xml".to_vec()),
        ("pom.xml", deep.into_bytes()),
        ("pom.xml", vec![0xff, 0xfe]),
        ("gradle.lockfile", b"not a lock file\n".to_vec()),
        ("gradle.lockfile", Vec::new()),
    ] {
        assert!(
            matches!(parse(name, &bytes), Err(ParseError::Malformed(_))),
            "{name}"
        );
    }
}
