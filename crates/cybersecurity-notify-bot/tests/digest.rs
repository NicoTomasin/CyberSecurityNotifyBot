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

mod end_to_end {
    use std::sync::{Arc, Mutex};

    use super::common::{Instance, repository_taxonomy};
    use cybersecurity_notify_bot_core::correlation::Correlator;
    use cybersecurity_notify_bot_core::delivery::{
        DeliveryPrefsStore, DeliveryStore, Dispatcher, Notice, Outbox,
    };
    use cybersecurity_notify_bot_core::matching::Matcher;
    use cybersecurity_notify_bot_core::ports::SendError;
    use cybersecurity_notify_bot_core::schedule::DeliveryMode;
    use cybersecurity_notify_bot_core::sources::BoxFuture;
    use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
    use cybersecurity_notify_bot_model::SeverityLevel;
    use jiff::SignedDuration;

    /// What reached the endpoint: the titles of each message's stories.
    #[derive(Default)]
    struct Messages(Mutex<Vec<(bool, Vec<Notice>)>>);

    impl Outbox for Messages {
        fn deliver<'a>(
            &'a self,
            _: &'a EndpointRef,
            _: &'a str,
            notice: &'a Notice,
        ) -> BoxFuture<'a, Result<(), SendError>> {
            Box::pin(async move {
                self.0.lock().unwrap().push((false, vec![notice.clone()]));
                Ok(())
            })
        }

        fn deliver_digest<'a>(
            &'a self,
            _: &'a EndpointRef,
            _: &'a str,
            notices: &'a [Notice],
        ) -> BoxFuture<'a, Result<(), SendError>> {
            Box::pin(async move {
                self.0.lock().unwrap().push((true, notices.to_vec()));
                Ok(())
            })
        }

        fn deliver_report<'a>(
            &'a self,
            _: &'a EndpointRef,
            _: &'a str,
            _: &'a cybersecurity_notify_bot_core::scan::ScanReport,
        ) -> BoxFuture<'a, Result<(), SendError>> {
            Box::pin(async { Ok(()) })
        }

        fn deliver_alert<'a>(
            &'a self,
            _: &'a EndpointRef,
            _: &'a str,
            _: &'a cybersecurity_notify_bot_core::health::SourceAlert,
        ) -> BoxFuture<'a, Result<(), SendError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn advisory(id: &str, level: &str) -> cybersecurity_notify_bot_model::NormalizedEvent {
        let text = format!(
            r#"{{"schema_version":"1","source":"fortinet-psirt","source_item_id":"{id}",
"title":"FortiWeb advisory {id}","kind":"vulnerability",
"entities":{{"vendors":["vendor:fortinet"]}},"severity":{{"level":"{level}"}}}}"#
        );
        cybersecurity_notify_bot_model::parse_event(text.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn medium_stories_wait_for_the_daily_digest_while_critical_ones_go_out_at_once() {
        // delivery.md#per-severity-modes-and-quiet-hours: medium = daily@09:00, critical = instant.
        let instance = Instance::with_admin().await;
        instance.send("alice", "/watch Fortinet").await.unwrap();
        let alice = SubscriberId(1);
        instance
            .database
            .set_mode(alice, SeverityLevel::Medium, DeliveryMode::Daily(9, 0))
            .await
            .unwrap();
        let correlator = Correlator::new(
            instance.database.clone(),
            Arc::new(repository_taxonomy()),
            instance.clock.clone(),
            SignedDuration::from_mins(5),
        );
        let matcher = Matcher::new(instance.database.clone(), instance.clock.clone());
        let outbox = Arc::new(Messages::default());
        let dispatcher = Dispatcher::new(
            instance.database.clone(),
            outbox.clone(),
            instance.clock.clone(),
        );
        let events = vec![
            advisory("FG-IR-26-001", "medium"),
            advisory("FG-IR-26-002", "medium"),
            advisory("FG-IR-26-003", "medium"),
            advisory("FG-IR-26-004", "critical"),
        ];
        correlator
            .ingest_events(true, true, events, false)
            .await
            .unwrap();

        // Past the grace window: the critical story goes out alone, the medium ones wait.
        instance.advance(SignedDuration::from_mins(6));
        assert_eq!(matcher.run_once().await.unwrap(), 4);
        dispatcher.run_once().await.unwrap();
        {
            let sent = outbox.0.lock().unwrap();
            assert_eq!(sent.len(), 1, "only the critical story is instant");
            assert!(!sent[0].0);
            assert_eq!(sent[0].1[0].story.title, "FortiWeb advisory FG-IR-26-004");
        }

        // Later the same day, still before 09:00 the next day: nothing more.
        instance.advance(SignedDuration::from_hours(12));
        dispatcher.run_once().await.unwrap();
        assert_eq!(outbox.0.lock().unwrap().len(), 1);

        // At 09:00 the three medium stories arrive as one digest, once.
        instance.advance(SignedDuration::from_hours(9));
        dispatcher.run_once().await.unwrap();
        dispatcher.run_once().await.unwrap();
        let sent = outbox.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 2, "one digest and nothing else");
        let (digest, notices) = &sent[1];
        assert!(*digest);
        let mut titles: Vec<&str> = notices.iter().map(|n| n.story.title.as_str()).collect();
        titles.sort_unstable();
        assert_eq!(
            titles,
            [
                "FortiWeb advisory FG-IR-26-001",
                "FortiWeb advisory FG-IR-26-002",
                "FortiWeb advisory FG-IR-26-003"
            ]
        );
        // The ledger holds all four stories, and the queue is empty.
        let due = instance
            .database
            .due_items("2027-01-01T00:00:00Z".parse().unwrap(), 10)
            .await
            .unwrap();
        assert!(due.is_empty());
        let history = instance.send("alice", "/history").await.unwrap();
        for id in ["001", "002", "003", "004"] {
            assert!(history.contains(&format!("FG-IR-26-{id}")), "{history}");
        }
    }
}
