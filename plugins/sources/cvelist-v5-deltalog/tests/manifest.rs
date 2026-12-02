// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_cvelist_v5_deltalog::DeltaLogSource;

#[test]
fn the_embedded_manifest_loads_and_matches_the_id() {
    let source = DeltaLogSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "cvelist-v5-deltalog");
    assert_eq!(info.hosts, ["raw.githubusercontent.com"]);
    assert!(info.structured && !info.mirror && info.default_enabled);
    assert_eq!(info.interval.as_secs(), 3600);
}
