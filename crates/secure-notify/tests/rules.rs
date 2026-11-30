// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/rules` through the conversation layer (docs/architecture/matching-and-rules.md#rules,
//! #minimum-severity).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;

#[tokio::test]
async fn rules_show_the_defaults_and_set_the_minimum_severity() {
    let instance = Instance::with_admin().await;
    let rules = instance.send("alice", "/rules").await.unwrap();
    assert!(
        rules.starts_with("⚙️ Your rules (the defaults), in order"),
        "{rules}"
    );
    // The documented table in words, without internal terms.
    assert!(
        rules.contains("• Notify when it is known to be exploited.\n"),
        "{rules}"
    );
    assert!(
        rules.contains(
            "• Notify when a version in your inventory is affected, if medium or higher."
        ),
        "{rules}"
    );
    assert!(
        rules.contains("and it is reported as breach or attack, if medium or higher."),
        "{rules}"
    );
    assert!(
        rules.contains("• Notify when it concerns a technology you watch, if high or higher."),
        "{rules}"
    );
    assert!(!rules.contains("relevance ="), "{rules}");
    assert!(rules.contains("No minimum severity is set."));
    // The minimum severity as buttons.
    assert!(
        rules.contains("[🔴 critical] /rules severity critical  [🟠 high] /rules severity high"),
        "{rules}"
    );

    let set = instance
        .send("alice", "/rules severity HIGH")
        .await
        .unwrap();
    assert!(
        set.starts_with(
            "Minimum severity set to high. Exploited vulnerabilities are still notified.\n⚙️"
        ),
        "{set}"
    );
    assert!(set.contains("[✓ 🟠 high] /rules severity high"), "{set}");
    assert!(set.contains("Minimum severity: high."), "{set}");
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
            .starts_with("Minimum severity removed.")
    );
    assert!(
        instance
            .send("alice", "/rules")
            .await
            .unwrap()
            .contains("No minimum severity is set.")
    );
    assert!(
        instance
            .send("alice", "/rules reset")
            .await
            .unwrap()
            .starts_with("Your rules were reset to the defaults.")
    );
    assert!(
        instance
            .send("alice", "/rules frobnicate")
            .await
            .unwrap()
            .starts_with("Choose a minimum severity below")
    );
}
