// SPDX-License-Identifier: MIT

//! Guided input, readable details, and subscriber removal with buttons
//! (docs/architecture/platforms.md#conversation-layer, #command-set;
//! docs/architecture/delivery.md#inline-actions).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_core::scan::ScanStore;
use cybersecurity_notify_bot_core::subscribers::SubscriberId;

#[tokio::test]
async fn prompts_take_the_next_text_as_their_answer() {
    let instance = Instance::with_admin().await;
    let prompt = instance.send("alice", "ask:inv-add").await.unwrap();
    assert_eq!(
        prompt,
        "Send the package and its version, for example lodash 4.17.21 or @babel/core@7.24.0.\n\
         ↩ lodash 4.17.21"
    );
    let added = instance.send("alice", "lodash 4.17.21").await.unwrap();
    assert!(added.starts_with("Added lodash 4.17.21."), "{added}");
    // The answer was used once: the next text is plain text again.
    let plain = instance.send("alice", "lodash 4.17.21").await.unwrap();
    assert!(!plain.starts_with("Added"), "{plain}");

    instance.send("alice", "ask:inv-find").await.unwrap();
    let found = instance.send("alice", "lod").await.unwrap();
    assert!(found.starts_with("One entry matches “lod”:"), "{found}");

    // A command abandons the prompt.
    instance.send("alice", "ask:inv-find").await.unwrap();
    instance.send("alice", "/about").await.unwrap();
    let after = instance.send("alice", "lod").await.unwrap();
    assert!(!after.contains("matches"), "{after}");

    instance.send("alice", "ask:watch").await.unwrap();
    let watched = instance.send("alice", "Node.js").await.unwrap();
    assert!(watched.starts_with("You now watch Node.js."), "{watched}");
}

#[tokio::test]
async fn details_link_identifiers_and_name_the_severity() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    instance
        .send("alice", "/inventory add form-data 4.0.0")
        .await
        .unwrap();
    let story = instance
        .database
        .scan_input(
            SubscriberId(1),
            vec!["pkg:npm/form-data".to_string()],
            jiff::Timestamp::now(),
        )
        .await
        .unwrap()[0]
        .view
        .id
        .0;
    let details = instance
        .send("alice", &format!("details:{story}"))
        .await
        .unwrap();
    assert!(details.contains("\n🔴 critical"), "{details}");
    assert!(
        details.contains(
            "Identifiers: CVE-2025-7783 (https://www.cve.org/CVERecord?id=CVE-2025-7783), \
             GHSA-fjxv-7rqg-78g4 (https://github.com/advisories/GHSA-fjxv-7rqg-78g4)"
        ),
        "{details}"
    );
    assert!(!details.contains("ghsa:"), "{details}");
    assert!(
        details.contains("• Affected: form-data (fixed in"),
        "readable package names: {details}"
    );
    assert!(!details.contains("pkg:npm/"), "{details}");
}

#[tokio::test]
async fn admins_remove_subscribers_with_a_confirmation() {
    let instance = Instance::with_admin().await;
    let code = instance.invite("alice").await;
    instance
        .send("bob", &format!("/start {code}"))
        .await
        .unwrap();
    let list = instance.send("alice", "/subscribers").await.unwrap();
    assert!(list.contains("(✕ #2)"), "{list}");
    assert!(
        !list.contains("(✕ #1)"),
        "admins cannot remove themselves: {list}"
    );
    let confirm = instance.send("alice", "sub:rm:2").await.unwrap();
    assert_eq!(
        confirm,
        "Remove subscriber #2 and all their data (inventory, watches, settings)? This cannot be undone.\n\
         [✕ Yes, remove] /remove 2  (Cancel)"
    );
    // Members have no such button.
    let member = instance.send("bob", "sub:rm:1").await.unwrap();
    assert!(!member.contains("Remove subscriber"), "{member}");
    assert!(
        instance
            .send("alice", "/remove 2")
            .await
            .unwrap()
            .starts_with("Subscriber #2 and their data were removed.")
    );
}
