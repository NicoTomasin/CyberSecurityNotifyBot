// SPDX-License-Identifier: MIT

//! Notification rendering per locale (docs/engineering/testing.md#snapshots) and `/mutes`.

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_conversation::render_plain;
use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{Notice, StoryView};
use cybersecurity_notify_bot_core::matching::{
    MatchedEntry, NoticeKind, Reason, Relevance, Snapshot,
};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};

/// The real GHSA-35jh-r3h4-6jhm story, as an update notice after it became exploited.
fn notice() -> Notice {
    Notice {
        kind: NoticeKind::Update,
        story: StoryView {
            id: StoryId(1),
            kind: EventKind::Vulnerability,
            title: "Command Injection in lodash".to_string(),
            url: Some("https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm".to_string()),
            severity: SeverityLevel::High,
            exploited: true,
            exploit_available: false,
            fix_available: true,
            cvss: Some(("3.1".to_string(), 7.2)),
            epss: None,
            summary: None,
            entities: vec!["tech:node".to_string()],
            sources: 2,
        },
        reason: Reason {
            relevance: Relevance::ExactVersion,
            entries: vec![MatchedEntry {
                component: "pkg:npm/lodash".to_string(),
                version: Some("4.17.20".to_string()),
                fixed: vec!["4.17.21".to_string()],
            }],
            entities: Vec::new(),
        },
        previous: Some(Snapshot {
            severity: SeverityLevel::High,
            exploited: false,
            exploit_available: false,
            fix_available: true,
        }),
    }
}

#[tokio::test]
async fn update_notices_render_in_english_and_spanish() {
    let instance = Instance::new();
    for language in ["en", "es"] {
        let text = render_plain(&instance.conversation.render_notice(&notice(), language));
        insta::assert_snapshot!(format!("update_notice_{language}"), text);
    }
}

/// A notice about something the subscriber watches, not about their inventory.
fn watch_notice(
    kind: EventKind,
    severity: SeverityLevel,
    title: &str,
    relevance: Relevance,
    watched: &str,
) -> Notice {
    let mut base = notice();
    base.kind = NoticeKind::New;
    base.previous = None;
    base.story = StoryView {
        kind,
        title: title.to_string(),
        severity,
        exploited: false,
        fix_available: false,
        cvss: None,
        url: Some("https://example.com/story".to_string()),
        summary: Some("Short summary from the source.".to_string()),
        sources: 1,
        entities: vec![watched.to_string()],
        ..base.story
    };
    base.reason = Reason {
        relevance,
        entries: Vec::new(),
        entities: vec![watched.to_string()],
    };
    base
}

#[tokio::test]
async fn breach_attack_and_news_notices_render_in_english_and_spanish() {
    // matching-and-rules.md#relevance: product, organization, and technology relevance.
    let instance = Instance::new();
    let cases = [
        (
            "breach",
            watch_notice(
                EventKind::Breach,
                SeverityLevel::Critical,
                "Adobe",
                Relevance::Organization,
                "org:adobe.com",
            ),
        ),
        (
            "attack",
            watch_notice(
                EventKind::Attack,
                SeverityLevel::Unknown,
                "interlock claims attack on Batten & Shaw, Inc.",
                Relevance::Organization,
                "org:batten-shaw",
            ),
        ),
        (
            "news",
            watch_notice(
                EventKind::News,
                SeverityLevel::Unknown,
                "WordPress core 6.9.1 ships security fixes",
                Relevance::Technology,
                "tech:wordpress",
            ),
        ),
        (
            "vendor",
            watch_notice(
                EventKind::Vulnerability,
                SeverityLevel::High,
                "FortiWeb - Authentication bypass in the management interface",
                Relevance::Product,
                "vendor:fortinet",
            ),
        ),
    ];
    for (name, notice) in cases {
        for language in ["en", "es"] {
            let text = render_plain(&instance.conversation.render_notice(&notice, language));
            insta::assert_snapshot!(format!("watch_notice_{name}_{language}"), text);
        }
    }
}

#[tokio::test]
async fn mutes_are_added_listed_and_removed() {
    let instance = Instance::with_admin().await;
    assert_eq!(
        instance
            .send("alice", "/mutes add story 12 7d")
            .await
            .unwrap(),
        "🔕 Muted alert #12 until 2026-12-04 12:00 UTC.\n\
         [For 30 days] /mutes add story 12 30d  [Forever] /mutes add story 12  \
         [↩ Undo] /mutes remove 1"
    );
    assert!(
        instance
            .send("alice", "/mutes add story twelve")
            .await
            .unwrap()
            .starts_with("That mute is not valid.")
    );
    assert!(
        instance
            .send("alice", "/mutes add entity tech:node 2x")
            .await
            .unwrap()
            .starts_with("That mute is not valid.")
    );
    instance
        .send("alice", "/mutes add version pkg:npm/%40babel/core@7.0.0")
        .await
        .unwrap();
    let list = instance.send("alice", "/mutes").await.unwrap();
    assert!(
        list.contains("• alert #12 until 2026-12-04 12:00 UTC"),
        "{list}"
    );
    assert!(list.contains("• @babel/core 7.0.0"), "{list}");
    assert!(
        list.contains("[✕ @babel/core 7.0.0] /mutes remove 2"),
        "each mute has a remove button: {list}"
    );
    let removed = instance.send("alice", "/mutes remove 1").await.unwrap();
    assert!(
        removed.starts_with("Mute #1 removed.\n🔕 Your mutes"),
        "{removed}"
    );
    assert!(!removed.contains("alert #12"), "{removed}");
    assert!(
        instance
            .send("alice", "/mutes remove 1")
            .await
            .unwrap()
            .starts_with("There is no mute #1.")
    );
}

#[tokio::test]
async fn only_what_changed_since_the_last_notice_is_listed() {
    let instance = Instance::new();
    let mut update = notice();
    // Already exploited when it was last sent; only the fix is new.
    update.previous = Some(Snapshot {
        exploited: true,
        fix_available: false,
        ..update.previous.unwrap()
    });
    let text = render_plain(&instance.conversation.render_notice(&update, "en"));
    assert!(text.contains("• A fix is now available."), "{text}");
    assert!(!text.contains("now known to be exploited"), "{text}");
}

#[tokio::test]
async fn a_story_without_exploitation_signals_says_nothing_about_exploits() {
    let instance = Instance::new();
    let mut new = notice();
    new.kind = NoticeKind::New;
    new.previous = None;
    new.story.exploited = false;
    let text = render_plain(&instance.conversation.render_notice(&new, "en"));
    assert!(!text.to_lowercase().contains("exploit"), "{text}");
}

#[tokio::test]
async fn a_mute_needs_a_positive_duration() {
    let instance = Instance::with_admin().await;
    let reply = instance
        .send("alice", "/mutes add story 12 0d")
        .await
        .unwrap();
    assert!(reply.starts_with("That mute is not valid."), "{reply}");
}

#[tokio::test]
async fn summaries_are_collapsed_quotes_without_markdown_backticks() {
    // platforms.md#planned-platforms: long source summaries go in an expandable quote.
    let instance = Instance::new();
    let mut notice = notice();
    notice.story.summary = Some(format!(
        "The `libheif` decoder {}",
        "overflows. ".repeat(60)
    ));
    let message = instance.conversation.render_notice(&notice, "en");
    let quote = message
        .blocks
        .iter()
        .find_map(|b| match b {
            cybersecurity_notify_bot_conversation::Block::Quote { text, collapsed } => {
                Some((text.clone(), *collapsed))
            }
            _ => None,
        })
        .unwrap();
    assert!(quote.1, "collapsed");
    assert!(quote.0.starts_with("The libheif decoder"), "{}", quote.0);
    // Longer than the old 300 characters, still bounded.
    assert!(quote.0.chars().count() > 300 && quote.0.chars().count() <= 1501);
    assert!(render_plain(&message).contains("│ The libheif decoder"));
}
