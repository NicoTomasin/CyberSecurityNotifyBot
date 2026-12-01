// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_cisa_kev::KevSource;

#[test]
fn the_embedded_manifest_loads_and_matches_the_id() {
    let source = KevSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "cisa-kev");
    assert_eq!(info.hosts, ["www.cisa.gov"]);
    assert!(info.structured && !info.mirror);
}
