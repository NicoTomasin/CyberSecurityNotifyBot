// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_osv::OsvSource;

#[test]
fn the_embedded_manifest_loads_and_matches_the_id() {
    let source = OsvSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "osv");
    assert!(info.mirror && info.structured);
    assert_eq!(info.ecosystems, ["npm"]);
    assert_eq!(info.hosts, ["osv-vulnerabilities.storage.googleapis.com"]);
}

#[test]
fn every_mirror_is_a_source_that_covers_its_purl_type() {
    let expected = [
        ("osv", "npm"),
        ("osv-pypi", "pypi"),
        ("osv-crates-io", "cargo"),
        ("osv-go", "golang"),
        ("osv-rubygems", "gem"),
        ("osv-packagist", "composer"),
        ("osv-maven", "maven"),
        ("osv-nuget", "nuget"),
    ];
    let sources = OsvSource::all().unwrap();
    assert_eq!(sources.len(), expected.len());
    for (source, (id, purl_type)) in sources.iter().zip(expected) {
        let info = source.info();
        assert_eq!(info.id, id);
        assert!(info.mirror && info.structured);
        assert_eq!(info.ecosystems, [purl_type]);
        assert_eq!(info.hosts, ["osv-vulnerabilities.storage.googleapis.com"]);
    }
}
