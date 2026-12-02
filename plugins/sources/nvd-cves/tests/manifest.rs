// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_model::SecretPlacement;
use cybersecurity_notify_bot_source_nvd_cves::NvdSource;

#[test]
fn the_embedded_manifest_loads_and_declares_an_optional_key_and_the_strictest_rate() {
    let source = NvdSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "nvd-cves");
    assert_eq!(info.hosts, ["services.nvd.nist.gov"]);
    assert!(info.structured && !info.mirror && info.default_enabled);
    let secret = info.secret.as_ref().unwrap();
    assert_eq!(secret.name, "NVD_API_KEY");
    assert!(!secret.required);
    assert_eq!(
        secret.placement,
        SecretPlacement::Header {
            name: "apiKey".to_string(),
            prefix: None
        }
    );
    let rate = info.rate.unwrap();
    assert_eq!((rate.requests, rate.per.as_secs()), (5, 30));
}
