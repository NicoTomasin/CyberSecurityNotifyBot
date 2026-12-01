// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_model::SecretPlacement;
use cybersecurity_notify_bot_source_ghsa_global::GhsaSource;

#[test]
fn the_embedded_manifest_loads_and_declares_an_optional_bearer_key_and_the_strictest_rate() {
    let source = GhsaSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "ghsa-global");
    assert_eq!(info.hosts, ["api.github.com"]);
    assert!(info.structured && !info.mirror && info.default_enabled);
    let secret = info.secret.as_ref().unwrap();
    assert_eq!(secret.name, "GITHUB_API_KEY");
    assert!(!secret.required);
    assert_eq!(
        secret.placement,
        SecretPlacement::Header {
            name: "Authorization".to_string(),
            prefix: Some("Bearer ".to_string())
        }
    );
    let rate = info.rate.unwrap();
    assert_eq!((rate.requests, rate.per.as_secs()), (60, 3600));
}
