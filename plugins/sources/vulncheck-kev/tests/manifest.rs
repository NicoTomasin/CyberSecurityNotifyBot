// SPDX-License-Identifier: MIT

//! The embedded `plugin.toml` is what the instance reads.

use cybersecurity_notify_bot_core::sources::Source;
use cybersecurity_notify_bot_source_vulncheck_kev::VulncheckKevSource;

#[test]
fn the_embedded_manifest_loads_and_keeps_the_key_off_the_download_host() {
    let source = VulncheckKevSource::new().unwrap();
    let info = source.info();
    assert_eq!(info.id, "vulncheck-kev");
    assert_eq!(info.hosts, ["api.vulncheck.com", "serve.vulncheck.com"]);
    let secret = info.secret.as_ref().unwrap();
    assert_eq!(secret.name, "VULNCHECK_API_KEY");
    assert!(secret.required);
    assert_eq!(secret.target_hosts(&info.hosts), ["api.vulncheck.com"]);
}
