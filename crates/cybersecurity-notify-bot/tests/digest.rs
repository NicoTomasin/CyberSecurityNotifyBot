// SPDX-License-Identifier: MIT

//! Digest rendering per locale (docs/architecture/delivery.md#queue-and-dispatcher,
//! #message-content).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_conversation::render_plain;
use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{Notice, StoryView};
use cybersecurity_notify_bot_core::matching::{NoticeKind, Reason, Relevance, Snapshot};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};

fn notice(
    id: i64,
    kind: EventKind,
    severity: SeverityLevel,
    title: &str,
    notice_kind: NoticeKind,
) -> Notice {
    Notice {
        kind: notice_kind,
        story: StoryView {
            id: StoryId(id),
            kind,
            title: title.to_string(),
            url: Some(format!("https://example.com/story/{id}")),
            severity,
            exploited: false,
            exploit_available: false,
            fix_available: false,
            cvss: None,
            epss: None,
            summary: None,
            entities: vec!["tech:wordpress".to_string()],
            sources: 1,
        },
        reason: Reason {
            relevance: Relevance::Technology,
            entries: Vec::new(),
            entities: vec!["tech:wordpress".to_string()],
        },
        previous: (notice_kind == NoticeKind::Update).then_some(Snapshot {
            severity,
            exploited: false,
            exploit_available: false,
            fix_available: false,
        }),
    }
}

/// Listed out of order on purpose: the digest orders by severity, then groups by kind.
fn notices() -> Vec<Notice> {
    use EventKind::{Breach, News, Vulnerability};
    use NoticeKind::{New, Update};
    use SeverityLevel::{Critical, Low, Medium};
    vec![
        notice(
            1,
            News,
            Low,
            "WordPress core 6.9.1 ships security fixes",
            New,
        ),
        notice(
            2,
            Vulnerability,
            Medium,
            "Stored XSS in a WordPress plugin",
            New,
        ),
        notice(3, Breach, Critical, "Example Corp", New),
        notice(
            4,
            Vulnerability,
            Medium,
            "Privilege escalation in a WordPress theme",
            Update,
        ),
        notice(5, News, Medium, "WordPress hardening guide", New),
    ]
}

#[tokio::test]
async fn digests_render_in_english_and_spanish() {
    let instance = Instance::new();
    for language in ["en", "es"] {
        let text = render_plain(&instance.conversation.render_digest(&notices(), language));
        insta::assert_snapshot!(format!("digest_{language}"), text);
    }
}

#[tokio::test]
async fn a_digest_lists_the_most_severe_first_and_marks_updates() {
    // delivery.md#queue-and-dispatcher: by severity (most severe first), then by kind.
    let instance = Instance::new();
    let text = render_plain(&instance.conversation.render_digest(&notices(), "en"));
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle} in {text}"))
    };
    assert!(at("Example Corp") < at("Stored XSS"), "{text}");
    assert!(
        at("Privilege escalation") < at("WordPress hardening guide"),
        "{text}"
    );
    assert!(
        at("WordPress hardening guide") < at("WordPress core 6.9.1"),
        "{text}"
    );
    assert!(text.contains("Update: Privilege escalation"), "{text}");
    assert!(!text.contains("Update: Stored XSS"), "{text}");
}

#[tokio::test]
async fn a_digest_offers_details_for_its_first_stories_only() {
    let instance = Instance::new();
    let many: Vec<Notice> = (1..=10)
        .map(|id| {
            notice(
                id,
                EventKind::News,
                SeverityLevel::Medium,
                &format!("Story {id}"),
                NoticeKind::New,
            )
        })
        .collect();
    let message = instance.conversation.render_digest(&many, "en");
    let data: Vec<&str> = message
        .actions
        .iter()
        .flatten()
        .map(|a| a.data.as_str())
        .collect();
    assert_eq!(
        data,
        (1..=8).map(|i| format!("details:{i}")).collect::<Vec<_>>()
    );
}
