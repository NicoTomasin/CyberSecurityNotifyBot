// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_msrc_cvrf::MsrcSource;

#[test]
fn the_embedded_manifest_loads_and_matches_the_id() {
    let source = MsrcSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "msrc-cvrf");
    assert_eq!(info.hosts, ["api.msrc.microsoft.com"]);
    assert!(info.structured && !info.mirror);
}
