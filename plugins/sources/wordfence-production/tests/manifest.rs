// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_wordfence_production::WordfenceSource;

#[test]
fn the_embedded_manifest_loads_and_requires_the_key() {
    let source = WordfenceSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "wordfence-production");
    assert_eq!(info.hosts, ["www.wordfence.com"]);
    let secret = info.secret.as_ref().unwrap();
    assert_eq!(secret.name, "WORDFENCE_API_KEY");
    assert!(secret.required);
}
