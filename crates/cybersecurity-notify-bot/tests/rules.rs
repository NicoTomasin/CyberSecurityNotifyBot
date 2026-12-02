// SPDX-License-Identifier: MIT

//! `/rules` through the conversation layer (docs/architecture/matching-and-rules.md#rules,
//! #minimum-severity).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;

#[tokio::test]
async fn rules_show_the_defaults_in_plain_words_and_set_the_filter() {
    let instance = Instance::with_admin().await;
    let rules = instance.send("alice", "/rules").await.unwrap();
    // One line per default rule; identities need exposure monitoring, so their rule never matches
    // yet and is not shown.
    assert_eq!(
        rules,
        "🔔 Which alerts reach you:\n\
         • Known to be exploited: always\n\
         • A version you use is affected: 🟡 medium or higher\n\
         • A package you use may be affected (version unknown): 🟠 high or higher\n\
         • News about something you watch: always\n\
         • Security alerts about a vendor or product you watch: 🟡 medium or higher\n\
         • A breach or attack at an organization you watch: 🟡 medium or higher\n\
         • An outage at an organization you watch: 🟠 high or higher\n\
         • Security alerts about a technology you watch: 🟠 high or higher\n\
         Filter: all alerts. It applies on top of the lines above, except to exploited vulnerabilities.\n\
         Choose a filter with the buttons below. /help rules explains how this works.\n\
         [✓ All] /rules severity off  [🟡 Medium and up] /rules severity medium\n\
         [🟠 High and up] /rules severity high  [🔴 Critical only] /rules severity critical\n\
         [✓ News] /rules kind news off  [✓ Breach] /rules kind breach off\n\
         [✓ Attack] /rules kind attack off  [✓ Outage] /rules kind outage off"
    );

    let set = instance
        .send("alice", "/rules severity HIGH")
        .await
        .unwrap();
    // Without an inventory there is no impact line.
    assert!(set.starts_with("✅ Saved.\n🔔"), "{set}");
    assert!(
        set.contains("[✓ 🟠 High and up] /rules severity high"),
        "{set}"
    );
    assert!(set.contains("Filter: 🟠 high and up."), "{set}");
    // `unknown` is a stored level, not a threshold.
    assert!(
        instance
            .send("alice", "/rules severity unknown")
            .await
            .unwrap()
            .contains("is not a level")
    );
    assert!(
        instance
            .send("alice", "/rules severity off")
            .await
            .unwrap()
            .starts_with("✅ Saved: no minimum severity.")
    );
    assert!(
        instance
            .send("alice", "/rules")
            .await
            .unwrap()
            .contains("Filter: all alerts.")
    );
    assert!(
        instance
            .send("alice", "/rules reset")
            .await
            .unwrap()
            .starts_with("✅ Back to the default settings.")
    );
    assert!(
        instance
            .send("alice", "/rules frobnicate")
            .await
            .unwrap()
            .starts_with("Choose a filter with the buttons below.")
    );
}

#[tokio::test]
async fn changing_the_filter_says_how_many_current_issues_would_alert() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    instance.send("alice", "/upload all").await.unwrap();
    let all = instance.send("alice", "/rules severity off").await.unwrap();
    assert!(
        all.contains("Today 2 of the 2 issues known in your inventory would reach you."),
        "{all}"
    );
    let critical = instance
        .send("alice", "/rules severity critical")
        .await
        .unwrap();
    assert!(
        critical.contains("Today 1 of the 2 issues known in your inventory would reach you."),
        "{critical}"
    );
}

#[tokio::test]
async fn kinds_of_alert_are_switched_off_and_on() {
    // matching-and-rules.md#rules: `/rules kind <kind> off` adds an ignore rule for the kind.
    let instance = Instance::with_admin().await;
    let off = instance
        .send("alice", "/rules kind NEWS off")
        .await
        .unwrap();
    assert!(
        off.starts_with("✅ News alerts are off.\n🔔 Which alerts reach you (your own rules"),
        "{off}"
    );
    assert!(
        off.contains("• When it is reported as news: never"),
        "{off}"
    );
    assert!(off.contains("[✗ News] /rules kind news on"), "{off}");
    assert!(off.contains("[✓ Breach] /rules kind breach off"), "{off}");
    assert!(
        off.contains("[↺ Back to the defaults] /rules reset"),
        "{off}"
    );
    // Another kind keeps the first switched off.
    let both = instance
        .send("alice", "/rules kind attack off")
        .await
        .unwrap();
    assert!(both.contains("[✗ News] /rules kind news on"), "{both}");
    assert!(both.contains("[✗ Attack] /rules kind attack on"), "{both}");
    // Switching them all on again returns to the defaults.
    instance.send("alice", "/rules kind news on").await.unwrap();
    let on = instance
        .send("alice", "/rules kind attack on")
        .await
        .unwrap();
    assert!(
        on.starts_with("✅ Attack alerts are on.\n🔔 Which alerts reach you:"),
        "{on}"
    );
    assert!(!on.contains("Back to the defaults"), "{on}");
    let invalid = instance
        .send("alice", "/rules kind gossip off")
        .await
        .unwrap();
    assert!(
        invalid.starts_with("“gossip” is not a kind of alert."),
        "{invalid}"
    );
}
