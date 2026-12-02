// SPDX-License-Identifier: MIT

//! The dispatcher with fakes at its ports (docs/architecture/delivery.md#queue-and-dispatcher,
//! docs/architecture/deduplication.md#double-check-before-dispatch).

#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{
    DeliveryStore, Dispatcher, Notice, Outbox, Prepared, QueueItem, StoryView,
};
use cybersecurity_notify_bot_core::matching::{NoticeKind, Reason, Relevance, Snapshot};
use cybersecurity_notify_bot_core::ports::{Clock, SendError, StoreError};
use cybersecurity_notify_bot_core::sources::BoxFuture;
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};
use jiff::Timestamp;

struct Fixed;

impl Clock for Fixed {
    fn now(&self) -> Timestamp {
        "2026-11-27T12:00:00Z".parse().unwrap()
    }
}

#[derive(Default)]
struct Log {
    events: Mutex<Vec<String>>,
}

impl Log {
    fn push(&self, event: String) {
        self.events.lock().unwrap().push(event);
    }
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

/// Queue items whose stories and ledger are set per test.
struct Store {
    items: Vec<(QueueItem, StoryView, Option<Snapshot>)>,
    log: Arc<Log>,
}

impl Store {
    fn entry(&self, item: &QueueItem) -> &(QueueItem, StoryView, Option<Snapshot>) {
        self.items.iter().find(|(i, _, _)| i.id == item.id).unwrap()
    }
}

impl DeliveryStore for Store {
    async fn due_items(&self, _: Timestamp, _: usize) -> Result<Vec<QueueItem>, StoreError> {
        Ok(self.items.iter().map(|(i, _, _)| i.clone()).collect())
    }
    async fn prepare(&self, item: &QueueItem) -> Result<Option<Prepared>, StoreError> {
        let (_, story, delivered) = self.entry(item);
        Ok(Some(Prepared {
            story: story.clone(),
            delivered: *delivered,
            endpoint: Some((
                10,
                EndpointRef {
                    platform: "test".to_string(),
                    address: "1".to_string(),
                },
            )),
            language: "en".to_string(),
        }))
    }
    async fn complete(
        &self,
        _: &QueueItem,
        snapshot: Snapshot,
        _: i64,
        _: Timestamp,
    ) -> Result<bool, StoreError> {
        self.log
            .push(format!("ledger exploited={}", snapshot.exploited));
        Ok(true)
    }
    async fn complete_digest(
        &self,
        items: &[(QueueItem, Snapshot)],
        _: i64,
        _: Timestamp,
    ) -> Result<usize, StoreError> {
        let rows: Vec<String> = items
            .iter()
            .map(|(item, _)| format!("{}:{:?}", item.story.0, item.kind))
            .collect();
        self.log.push(format!("ledger digest {}", rows.join(",")));
        Ok(items.len())
    }
    async fn retry_later(
        &self,
        item: &QueueItem,
        _: i64,
        error: &str,
        retry_at: Timestamp,
        _: Timestamp,
    ) -> Result<(), StoreError> {
        self.log
            .push(format!("retry {} at {retry_at} after {error}", item.id));
        Ok(())
    }
    async fn drop_item(&self, item: &QueueItem) -> Result<(), StoreError> {
        self.log.push(format!("dropped {}", item.id));
        Ok(())
    }
    async fn endpoint_gone(&self, endpoint: i64) -> Result<(), StoreError> {
        self.log.push(format!("endpoint {endpoint} gone"));
        Ok(())
    }
}

struct FakeOutbox {
    result: Result<(), SendError>,
    log: Arc<Log>,
}

impl Outbox for FakeOutbox {
    fn deliver<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        notice: &'a Notice,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            self.log.push(format!("sent {:?}", notice.kind));
            self.result.clone()
        })
    }

    fn deliver_digest<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        notices: &'a [Notice],
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            let stories: Vec<String> = notices.iter().map(|n| n.story.id.0.to_string()).collect();
            self.log.push(format!("digest {}", stories.join(",")));
            self.result.clone()
        })
    }

    fn deliver_report<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        _: &'a cybersecurity_notify_bot_core::scan::ScanReport,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move { self.result.clone() })
    }

    fn deliver_alert<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        _: &'a cybersecurity_notify_bot_core::health::SourceAlert,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move { self.result.clone() })
    }
}

fn story(exploited: bool) -> StoryView {
    story_with(1, exploited)
}

fn story_with(id: i64, exploited: bool) -> StoryView {
    StoryView {
        id: StoryId(id),
        kind: EventKind::Vulnerability,
        title: "Command Injection in lodash".to_string(),
        url: None,
        severity: SeverityLevel::High,
        exploited,
        exploit_available: false,
        fix_available: true,
        cvss: None,
        epss: None,
        summary: None,
        entities: Vec::new(),
        sources: 1,
    }
}

fn item(kind: NoticeKind) -> QueueItem {
    queued(5, 1, kind, false)
}

/// Queue item `id` of `story` for subscriber 1.
fn queued(id: i64, story: i64, kind: NoticeKind, digest: bool) -> QueueItem {
    QueueItem {
        id,
        subscriber: SubscriberId(1),
        story: StoryId(story),
        kind,
        reason: Reason {
            relevance: Relevance::ExactVersion,
            entries: Vec::new(),
            entities: Vec::new(),
        },
        attempts: 2,
        digest,
    }
}

async fn run_items(
    items: Vec<(QueueItem, StoryView, Option<Snapshot>)>,
    result: Result<(), SendError>,
) -> Vec<String> {
    let log = Arc::new(Log::default());
    let store = Store {
        items,
        log: log.clone(),
    };
    let outbox = Arc::new(FakeOutbox {
        result,
        log: log.clone(),
    });
    Dispatcher::new(store, outbox, Arc::new(Fixed))
        .run_once()
        .await
        .unwrap();
    log.events()
}

async fn run(
    kind: NoticeKind,
    exploited_now: bool,
    delivered: Option<Snapshot>,
    result: Result<(), SendError>,
) -> Vec<String> {
    run_items(vec![(item(kind), story(exploited_now), delivered)], result).await
}

#[tokio::test]
async fn a_story_already_in_the_ledger_is_not_sent_again() {
    let sent = Some(story(false).snapshot());
    assert_eq!(
        run(NoticeKind::New, false, sent, Ok(())).await,
        ["dropped 5"]
    );
}

#[tokio::test]
async fn a_new_story_is_sent_and_recorded() {
    assert_eq!(
        run(NoticeKind::New, false, None, Ok(())).await,
        ["sent New", "ledger exploited=false"]
    );
}

#[tokio::test]
async fn an_update_is_sent_only_while_the_change_still_stands() {
    let sent = Some(story(false).snapshot());
    assert_eq!(
        run(NoticeKind::Update, true, sent, Ok(())).await,
        ["sent Update", "ledger exploited=true"]
    );
    assert_eq!(
        run(NoticeKind::Update, false, sent, Ok(())).await,
        ["dropped 5"]
    );
}

#[tokio::test]
async fn temporary_failures_are_retried_with_backoff_without_a_ledger_row() {
    // Third attempt: four minutes later.
    let events = run(
        NoticeKind::New,
        false,
        None,
        Err(SendError::Temporary("timeout".to_string())),
    )
    .await;
    assert_eq!(
        events,
        ["sent New", "retry 5 at 2026-11-27T12:04:00Z after timeout"]
    );
}

#[tokio::test]
async fn a_lost_endpoint_is_deactivated() {
    let events = run(NoticeKind::New, false, None, Err(SendError::EndpointGone)).await;
    assert_eq!(events, ["sent New", "endpoint 10 gone"]);
}

fn digest_item(id: i64, kind: NoticeKind) -> (QueueItem, StoryView, Option<Snapshot>) {
    let delivered = (kind == NoticeKind::Update).then(|| story_with(id, false).snapshot());
    (
        queued(id, id, kind, true),
        story_with(id, kind == NoticeKind::Update),
        delivered,
    )
}

#[tokio::test]
async fn digest_items_of_a_subscriber_go_out_as_one_message_and_one_transaction() {
    // delivery.md#queue-and-dispatcher: digest items due together are one digest message.
    let events = run_items(
        vec![
            digest_item(1, NoticeKind::New),
            digest_item(2, NoticeKind::Update),
        ],
        Ok(()),
    )
    .await;
    assert_eq!(events, ["digest 1,2", "ledger digest 1:New,2:Update"]);
}

#[tokio::test]
async fn instant_items_keep_their_own_message_next_to_a_digest() {
    let events = run_items(
        vec![
            digest_item(1, NoticeKind::New),
            (
                queued(7, 3, NoticeKind::New, false),
                story_with(3, false),
                None,
            ),
            digest_item(2, NoticeKind::New),
        ],
        Ok(()),
    )
    .await;
    assert_eq!(
        events,
        [
            "sent New",
            "ledger exploited=false",
            "digest 1,2",
            "ledger digest 1:New,2:New"
        ]
    );
}

#[tokio::test]
async fn a_digest_drops_the_stories_that_no_longer_qualify_and_never_goes_out_empty() {
    // Story 1 is already in the ledger; story 2 is an update whose change no longer stands.
    let stale_new = (
        queued(1, 1, NoticeKind::New, true),
        story_with(1, false),
        Some(story_with(1, false).snapshot()),
    );
    let stale_update = (
        queued(2, 2, NoticeKind::Update, true),
        story_with(2, false),
        Some(story_with(2, false).snapshot()),
    );
    let events = run_items(vec![stale_new.clone(), stale_update], Ok(())).await;
    assert_eq!(events, ["dropped 1", "dropped 2"]);
    // With a third, valid story the digest carries only that one.
    let events = run_items(vec![stale_new, digest_item(3, NoticeKind::New)], Ok(())).await;
    assert_eq!(events, ["dropped 1", "digest 3", "ledger digest 3:New"]);
}

#[tokio::test]
async fn a_failed_digest_retries_every_item_with_the_same_backoff() {
    let events = run_items(
        vec![
            digest_item(1, NoticeKind::New),
            digest_item(2, NoticeKind::New),
        ],
        Err(SendError::Temporary("timeout".to_string())),
    )
    .await;
    assert_eq!(
        events,
        [
            "digest 1,2",
            "retry 1 at 2026-11-27T12:04:00Z after timeout",
            "retry 2 at 2026-11-27T12:04:00Z after timeout"
        ]
    );
}

#[tokio::test]
async fn a_lost_endpoint_deactivates_once_for_the_whole_digest() {
    let events = run_items(
        vec![
            digest_item(1, NoticeKind::New),
            digest_item(2, NoticeKind::New),
        ],
        Err(SendError::EndpointGone),
    )
    .await;
    assert_eq!(events, ["digest 1,2", "endpoint 10 gone"]);
}
