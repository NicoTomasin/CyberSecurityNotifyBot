// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::enrichers::Enricher;
use cybersecurity_notify_bot_enricher_first_epss::EpssEnricher;
use jiff::SignedDuration;

#[test]
fn the_embedded_manifest_loads_and_matches_the_id() {
    let enricher = EpssEnricher::new().unwrap();
    let info = enricher.info();
    assert_eq!(info.id, "first-epss");
    assert_eq!(info.hosts, ["epss.empiricalsecurity.com"]);
    assert_eq!(info.interval, SignedDuration::from_hours(24));
    assert!(!info.mirror && info.secret.is_none() && info.default_enabled);
}
