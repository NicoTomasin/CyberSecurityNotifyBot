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
