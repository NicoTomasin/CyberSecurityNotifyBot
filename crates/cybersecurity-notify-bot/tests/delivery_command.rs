// SPDX-License-Identifier: MIT

//! `/delivery`: view and edit the mode of each severity and the quiet hours, and reschedule what
//! is already queued (docs/architecture/platforms.md#command-set,
//! docs/architecture/delivery.md#per-severity-modes-and-quiet-hours).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::{Instance, repository_taxonomy};
use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::delivery::{DeliveryPrefsStore, Dispatcher, Notice, Outbox};
use cybersecurity_notify_bot_core::matching::Matcher;
use cybersecurity_notify_bot_core::ports::SendError;
use cybersecurity_notify_bot_core::schedule::{DeliveryMode, DeliveryPrefs, QuietHours};
use cybersecurity_notify_bot_core::sources::BoxFuture;
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
use cybersecurity_notify_bot_model::SeverityLevel;
use jiff::SignedDuration;

const ALICE: SubscriberId = SubscriberId(1);

#[tokio::test]
async fn delivery_shows_every_level_and_the_quiet_hours_in_both_languages() {
    let instance = Instance::with_admin().await;
    for language in ["en", "es"] {
        instance
            .send("alice", &format!("/language {language}"))
            .await
            .unwrap();
        instance.send("alice", "/delivery reset").await.unwrap();
        let defaults = instance.send("alice", "/delivery").await.unwrap();
        insta::assert_snapshot!(format!("delivery_defaults_{language}"), defaults);
        instance
            .send("alice", "/delivery medium daily 09:00")
            .await
            .unwrap();
        instance.send("alice", "/delivery low off").await.unwrap();
        let changed = instance
            .send("alice", "/delivery quiet 23:00-08:00 except critical,high")
            .await
            .unwrap();
        insta::assert_snapshot!(format!("delivery_changed_{language}"), changed);
    }
}

#[tokio::test]
async fn delivery_lists_the_most_severe_level_first_and_offers_buttons() {
    let instance = Instance::with_admin().await;
    let text = instance.send("alice", "/delivery").await.unwrap();
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle} in {text}"))
    };
    assert!(at("critical") < at("high"), "{text}");
    assert!(at("high") < at("medium"), "{text}");
    assert!(at("medium") < at("low"), "{text}");
    assert!(at("low") < at("unrated"), "{text}");
    assert!(text.contains("No quiet hours"), "{text}");
    let message = instance
        .conversation
        .handle(&incoming("/delivery"))
        .await
        .unwrap();
    let data: Vec<&str> = message
        .actions
        .iter()
        .flatten()
        .map(|a| a.data.as_str())
        .collect();
    for command in [
        "/delivery critical instant",
        "/delivery medium hourly",
        "/delivery medium daily 09:00",
        "/delivery low off",
        "/delivery quiet 23:00-08:00 except critical",
    ] {
        assert!(data.contains(&command), "{command} in {data:?}");
    }
    // Nothing to undo yet.
    assert!(!data.contains(&"/delivery reset"), "{data:?}");
}

fn incoming(text: &str) -> cybersecurity_notify_bot_conversation::Incoming {
    cybersecurity_notify_bot_conversation::Incoming {
        endpoint: EndpointRef {
            platform: "test".to_string(),
            address: "alice".to_string(),
        },
        chat_kind: cybersecurity_notify_bot_conversation::ChatKind::Private,
        text: text.to_string(),
        language_hint: None,
        attachment: None,
    }
}

#[tokio::test]
async fn changes_persist_and_reset_restores_the_defaults() {
    let instance = Instance::with_admin().await;
    let reply = instance
        .send("alice", "/delivery medium daily 09:00")
        .await
        .unwrap();
    assert!(reply.contains("Saved"), "{reply}");
    assert!(reply.contains("a daily digest at 09:00"), "{reply}");
    instance
        .send("alice", "/delivery high hourly")
        .await
        .unwrap();
    instance.send("alice", "/delivery low off").await.unwrap();
    instance
        .send("alice", "/delivery quiet 23:00-08:00 except critical")
        .await
        .unwrap();
    let prefs = instance.database.prefs(ALICE).await.unwrap();
    assert_eq!(prefs.mode(SeverityLevel::Critical), DeliveryMode::Instant);
    assert_eq!(prefs.mode(SeverityLevel::High), DeliveryMode::Hourly);
    assert_eq!(prefs.mode(SeverityLevel::Medium), DeliveryMode::Daily(9, 0));
    assert_eq!(prefs.mode(SeverityLevel::Low), DeliveryMode::Off);
    assert_eq!(
        prefs.quiet,
        Some(QuietHours {
            from: (23, 0),
            to: (8, 0),
            except: vec![SeverityLevel::Critical]
        })
    );
    let view = instance.send("alice", "/delivery").await.unwrap();
    assert!(
        view.contains("Quiet hours: 23:00 to 08:00, except critical"),
        "{view}"
    );

    instance.send("alice", "/delivery quiet off").await.unwrap();
    assert_eq!(instance.database.prefs(ALICE).await.unwrap().quiet, None);
    instance.send("alice", "/delivery reset").await.unwrap();
    let prefs = instance.database.prefs(ALICE).await.unwrap();
    assert_eq!(prefs, DeliveryPrefs::default());
}

#[tokio::test]
async fn invalid_input_replies_with_the_usage_and_changes_nothing() {
    let instance = Instance::with_admin().await;
    for text in [
        "/delivery bogus instant",
        "/delivery medium sometimes",
        "/delivery medium daily 25:00",
        "/delivery medium daily",
        "/delivery quiet 23:00",
        "/delivery quiet 23:00-08:00 except bogus",
    ] {
        let reply = instance.send("alice", text).await.unwrap();
        assert!(
            reply.contains("not a valid delivery setting")
                && reply.contains("/delivery <severity> instant|hourly|daily HH:MM|off"),
            "{text}: {reply}"
        );
    }
    assert_eq!(
        instance.database.prefs(ALICE).await.unwrap(),
        DeliveryPrefs::default()
    );
    instance.send("alice", "/language es").await.unwrap();
    let reply = instance.send("alice", "/delivery bogus").await.unwrap();
    assert!(reply.contains("no es válida"), "{reply}");
}

#[tokio::test]
async fn delivery_is_listed_in_help_and_has_its_own_help() {
    let instance = Instance::with_admin().await;
    let help = instance.send("alice", "/help").await.unwrap();
    assert!(help.contains("/delivery"), "{help}");
    let detail = instance.send("alice", "/help delivery").await.unwrap();
    assert!(detail.starts_with("ℹ️ /delivery —"), "{detail}");
    assert!(detail.contains("/delivery quiet 23:00-08:00"), "{detail}");
}

/// What reached the endpoint: `(is a digest, notices)` per message.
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

/// An instance watching Fortinet whose stories have been correlated, with the pipeline stages.
struct Pipeline {
    instance: Instance,
    correlator: Correlator<cybersecurity_notify_bot_storage::Database>,
    matcher: Matcher<cybersecurity_notify_bot_storage::Database>,
    dispatcher: Dispatcher<cybersecurity_notify_bot_storage::Database>,
    outbox: Arc<Messages>,
}

async fn pipeline() -> Pipeline {
    let instance = Instance::with_admin().await;
    instance.send("alice", "/watch Fortinet").await.unwrap();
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
    Pipeline {
        instance,
        correlator,
        matcher,
        dispatcher,
        outbox,
    }
}

impl Pipeline {
    async fn ingest(&self, events: Vec<cybersecurity_notify_bot_model::NormalizedEvent>) {
        self.correlator
            .ingest_events(true, true, events, false)
            .await
            .unwrap();
        self.instance.advance(SignedDuration::from_mins(6));
        self.matcher.run_once().await.unwrap();
    }

    fn sent(&self) -> Vec<(bool, Vec<String>)> {
        self.outbox
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(digest, notices)| {
                (
                    *digest,
                    notices.iter().map(|n| n.story.title.clone()).collect(),
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn a_medium_story_arrives_in_the_digest_after_delivery_medium_daily() {
    // The clock starts at 12:00 UTC (the subscriber's timezone), so 09:00 is the next morning.
    let p = pipeline().await;
    p.instance
        .send("alice", "/delivery medium daily 09:00")
        .await
        .unwrap();
    p.ingest(vec![advisory("FG-IR-26-001", "medium")]).await;
    p.dispatcher.run_once().await.unwrap();
    assert!(p.sent().is_empty(), "held for the digest");
    p.instance.advance(SignedDuration::from_hours(21));
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(
        p.sent(),
        [(true, vec!["FortiWeb advisory FG-IR-26-001".to_string()])]
    );
}

#[tokio::test]
async fn quiet_hours_hold_back_non_excepted_levels_only() {
    let p = pipeline().await;
    // 12:06 UTC is inside 12:00-18:00: high waits until 18:00, critical goes out at once.
    p.instance
        .send("alice", "/delivery quiet 12:00-18:00 except critical")
        .await
        .unwrap();
    p.ingest(vec![
        advisory("FG-IR-26-001", "high"),
        advisory("FG-IR-26-002", "critical"),
    ])
    .await;
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(
        p.sent(),
        [(false, vec!["FortiWeb advisory FG-IR-26-002".to_string()])]
    );
    p.instance.advance(SignedDuration::from_hours(6));
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(p.sent().len(), 2);
    assert_eq!(p.sent()[1].1, ["FortiWeb advisory FG-IR-26-001"]);
}

#[tokio::test]
async fn changing_a_mode_reschedules_what_is_already_queued() {
    let p = pipeline().await;
    // Three instant items are queued and due now; none has been dispatched.
    p.ingest(vec![
        advisory("FG-IR-26-001", "medium"),
        advisory("FG-IR-26-002", "high"),
        advisory("FG-IR-26-003", "critical"),
    ])
    .await;
    let reply = p
        .instance
        .send("alice", "/delivery medium daily 09:00")
        .await
        .unwrap();
    assert!(
        reply.contains("One alert already waiting was rescheduled"),
        "{reply}"
    );
    let reply = p
        .instance
        .send("alice", "/delivery high off")
        .await
        .unwrap();
    assert!(
        reply.contains("One alert already waiting was rescheduled"),
        "{reply}"
    );
    // Only the critical story is still due; the high one is gone and the medium one waits.
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(
        p.sent(),
        [(false, vec!["FortiWeb advisory FG-IR-26-003".to_string()])]
    );
    p.instance.advance(SignedDuration::from_hours(21));
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(
        p.sent()[1],
        (true, vec!["FortiWeb advisory FG-IR-26-001".to_string()])
    );
    assert_eq!(p.sent().len(), 2, "the high story was never sent");

    // Back to the defaults brings a waiting digest item forward as a message of its own.
    let p = pipeline().await;
    p.instance
        .send("alice", "/delivery medium daily 09:00")
        .await
        .unwrap();
    p.ingest(vec![advisory("FG-IR-26-001", "medium")]).await;
    let reply = p.instance.send("alice", "/delivery reset").await.unwrap();
    assert!(
        reply.contains("One alert already waiting was rescheduled"),
        "{reply}"
    );
    p.dispatcher.run_once().await.unwrap();
    assert_eq!(
        p.sent(),
        [(false, vec!["FortiWeb advisory FG-IR-26-001".to_string()])]
    );
}
