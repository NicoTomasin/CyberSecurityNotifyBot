// SPDX-License-Identifier: MIT

//! Ledger, queue, endpoints, and mutes on real SQLite (docs/architecture/delivery.md,
//! docs/architecture/deduplication.md#double-check-before-dispatch).

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{
    DeliveryPrefsStore, DeliveryStore, QueueItem, QueueRescheduleStore,
};
use cybersecurity_notify_bot_core::matching::{
    Enqueue, MatchStore, NoticeKind, Reason, Relevance, Snapshot,
};
use cybersecurity_notify_bot_core::mutes::MuteStore;
use cybersecurity_notify_bot_core::schedule::{DeliveryMode, DeliveryPrefs, QuietHours};
use cybersecurity_notify_bot_core::subscribers::SubscriberId;
use cybersecurity_notify_bot_model::SeverityLevel;
use cybersecurity_notify_bot_storage::{Database, OpenOptions};
use rusqlite::Connection;

fn setup() -> (Database, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let options = OpenOptions {
        path: dir.path().join("db.sqlite3"),
        backup_dir: dir.path().join("backups"),
        now: "2026-11-27T12:00:00Z".parse().unwrap(),
        readers: 2,
    };
    let db = Database::open(&options).unwrap().0;
    let conn = Connection::open(dir.path().join("db.sqlite3")).unwrap();
    conn.execute_batch(
        "INSERT INTO subscribers (id, kind, role, created_at) VALUES (1, 'person', 'admin', 'x');
         INSERT INTO endpoints (id, subscriber_id, platform, address, kind, is_primary, created_at)
           VALUES (10, 1, 'test', 'a', 'private', 1, 'x');
         INSERT INTO stories (id, kind, title, title_priority, severity_level, first_seen_at, updated_at, backfill)
           VALUES (1, 'vulnerability', 't', 2, 'high', 'x', 'x', 0);
         INSERT INTO notification_queue (id, subscriber_id, story_id, kind, reason, due_at, created_at)
           VALUES (5, 1, 1, 'new', '{}', '2026-11-27T12:00:00.000000Z', 'x');",
    )
    .unwrap();
    (db, dir)
}

fn count(dir: &tempfile::TempDir, sql: &str) -> i64 {
    Connection::open(dir.path().join("db.sqlite3"))
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

fn item() -> QueueItem {
    QueueItem {
        id: 5,
        subscriber: SubscriberId(1),
        story: StoryId(1),
        kind: NoticeKind::New,
        reason: Reason {
            relevance: Relevance::ExactVersion,
            entries: Vec::new(),
            entities: Vec::new(),
        },
        attempts: 0,
        digest: false,
    }
}

const SNAPSHOT: Snapshot = Snapshot {
    severity: SeverityLevel::High,
    exploited: false,
    exploit_available: false,
    fix_available: false,
};

#[tokio::test]
async fn completing_writes_the_ledger_once_and_removes_the_queue_item() {
    let (db, dir) = setup();
    let now = "2026-11-27T12:01:00Z".parse().unwrap();
    assert!(db.complete(&item(), SNAPSHOT, 10, now).await.unwrap());
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 1);
    assert_eq!(count(&dir, "SELECT count(*) FROM notification_queue"), 0);
    // A second completion of a `new` item (a retry after a crash) does not duplicate the ledger.
    assert!(!db.complete(&item(), SNAPSHOT, 10, now).await.unwrap());
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 1);
}

#[tokio::test]
async fn completing_a_digest_writes_one_ledger_row_per_story_and_clears_them_together() {
    // delivery.md#queue-and-dispatcher: a digest is one message; the ledger gets one row per story.
    let (db, dir) = setup();
    Connection::open(dir.path().join("db.sqlite3"))
        .unwrap()
        .execute_batch(
            "INSERT INTO stories (id, kind, title, title_priority, severity_level, first_seen_at, updated_at, backfill)
               VALUES (2, 'vulnerability', 'u', 2, 'high', 'x', 'x', 0);
             INSERT INTO notification_queue (id, subscriber_id, story_id, kind, reason, due_at, created_at, digest)
               VALUES (6, 1, 2, 'new', '{}', '2026-11-27T12:00:00.000000Z', 'x', 1);",
        )
        .unwrap();
    let first = item();
    let second = QueueItem {
        id: 6,
        story: StoryId(2),
        digest: true,
        ..item()
    };
    let now = "2026-11-27T12:01:00Z".parse().unwrap();
    let both = [(first.clone(), SNAPSHOT), (second, SNAPSHOT)];
    assert_eq!(db.complete_digest(&both, 10, now).await.unwrap(), 2);
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 2);
    assert_eq!(
        count(
            &dir,
            "SELECT count(*) FROM delivery_attempts WHERE status = 'sent'"
        ),
        2
    );
    assert_eq!(count(&dir, "SELECT count(*) FROM notification_queue"), 0);
    // Completing it again (a retry after a crash) records nothing twice.
    assert_eq!(db.complete_digest(&both, 10, now).await.unwrap(), 0);
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 2);
    // An update of a story the digest already recorded is recorded as its own row.
    let update = QueueItem {
        kind: NoticeKind::Update,
        ..first
    };
    assert_eq!(
        db.complete_digest(&[(update, SNAPSHOT)], 10, now)
            .await
            .unwrap(),
        1
    );
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 3);
}

#[tokio::test]
async fn losing_the_last_endpoint_deactivates_the_subscriber_and_drops_its_queue() {
    // subscribers.md#subscribers-and-endpoints.
    let (db, dir) = setup();
    db.endpoint_gone(10).await.unwrap();
    assert_eq!(count(&dir, "SELECT active FROM endpoints WHERE id = 10"), 0);
    assert_eq!(
        count(&dir, "SELECT active FROM subscribers WHERE id = 1"),
        0
    );
    assert_eq!(count(&dir, "SELECT count(*) FROM notification_queue"), 0);
    // Its configuration is kept.
    assert_eq!(count(&dir, "SELECT count(*) FROM subscribers"), 1);
}

#[tokio::test]
async fn expired_mutes_are_not_listed() {
    let (db, _dir) = setup();
    let now = "2026-11-27T12:00:00Z".parse().unwrap();
    let later = "2026-11-28T12:00:00Z".parse().unwrap();
    db.add_mute(SubscriberId(1), "story", "1", Some(later), now)
        .await
        .unwrap();
    db.add_mute(SubscriberId(1), "entity", "tech:node", None, now)
        .await
        .unwrap();
    assert_eq!(db.mutes(SubscriberId(1), now).await.unwrap().len(), 2);
    let after = "2026-11-29T00:00:00Z".parse().unwrap();
    let left = db.mutes(SubscriberId(1), after).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].value, "tech:node");
}

#[tokio::test]
async fn completing_a_scan_records_each_story_once_and_clears_the_pending_entries() {
    use cybersecurity_notify_bot_core::inventory::ParsedComponent;
    use cybersecurity_notify_bot_core::scan::ScanStore;
    let (db, dir) = setup();
    let now = "2026-11-27T12:01:00Z".parse().unwrap();
    let entry = ParsedComponent {
        purl: "pkg:npm/lodash".to_string(),
        version: Some("4.17.20".to_string()),
    };
    db.add_pending_scans(SubscriberId(1), vec![entry.clone()], now)
        .await
        .unwrap();
    // The story was delivered as a notification between the scan and its completion.
    assert!(db.complete(&item(), SNAPSHOT, 10, now).await.unwrap());
    db.complete_scan(
        SubscriberId(1),
        vec![entry],
        vec![(StoryId(1), SNAPSHOT, item().reason)],
        now,
    )
    .await
    .unwrap();
    assert_eq!(count(&dir, "SELECT count(*) FROM deliveries"), 1);
    assert_eq!(count(&dir, "SELECT count(*) FROM pending_scans"), 0);
}

#[tokio::test]
async fn the_history_reads_deliveries_back_with_their_reason() {
    use cybersecurity_notify_bot_core::history::{DeliveryKind, HistoryStore};
    use cybersecurity_notify_bot_core::inventory::ParsedComponent;
    use cybersecurity_notify_bot_core::scan::ScanStore;
    let (db, dir) = setup();
    let now: jiff::Timestamp = "2026-11-27T12:01:00Z".parse().unwrap();
    assert_eq!(db.last_alert(SubscriberId(1)).await.unwrap(), None);
    db.complete(&item(), SNAPSHOT, 10, now).await.unwrap();
    let (page, total) = db.deliveries(SubscriberId(1), 10, 0).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].kind, DeliveryKind::New);
    assert_eq!(page[0].story.title, "t");
    assert_eq!(page[0].reason, Some(item().reason));
    assert_eq!(page[0].sent_at, now);
    assert_eq!(db.last_alert(SubscriberId(1)).await.unwrap(), Some(now));
    let one = db.delivery(SubscriberId(1), page[0].id).await.unwrap();
    assert_eq!(one.map(|d| d.id), Some(page[0].id));
    // Another subscriber cannot read it.
    assert!(
        db.delivery(SubscriberId(2), page[0].id)
            .await
            .unwrap()
            .is_none()
    );
    // Only the last initial scan is returned, with its reasons.
    let entry = ParsedComponent {
        purl: "pkg:npm/lodash".to_string(),
        version: Some("4.17.20".to_string()),
    };
    db.add_pending_scans(SubscriberId(1), vec![entry.clone()], now)
        .await
        .unwrap();
    Connection::open(dir.path().join("db.sqlite3"))
        .unwrap()
        .execute_batch(
            "INSERT INTO stories (id, kind, title, title_priority, severity_level, first_seen_at, updated_at, backfill)
               VALUES (2, 'vulnerability', 'scanned', 2, 'high', 'x', 'x', 0);",
        )
        .unwrap();
    db.complete_scan(
        SubscriberId(1),
        vec![entry],
        vec![(StoryId(2), SNAPSHOT, item().reason)],
        now,
    )
    .await
    .unwrap();
    let scan = db.last_scan(SubscriberId(1)).await.unwrap();
    assert_eq!(scan.len(), 1);
    assert_eq!(scan[0].story.title, "scanned");
    assert_eq!(scan[0].kind, DeliveryKind::Scan);
    assert_eq!(scan[0].reason, Some(item().reason));
    // Scan rows do not count as alerts.
    assert_eq!(db.last_alert(SubscriberId(1)).await.unwrap(), Some(now));
}

#[tokio::test]
async fn delivery_preferences_default_then_round_trip_and_reset() {
    let (db, _dir) = setup();
    let alice = SubscriberId(1);
    assert_eq!(db.prefs(alice).await.unwrap(), DeliveryPrefs::default());

    db.set_mode(alice, SeverityLevel::Medium, DeliveryMode::Daily(9, 5))
        .await
        .unwrap();
    db.set_mode(alice, SeverityLevel::Low, DeliveryMode::Off)
        .await
        .unwrap();
    db.set_mode(alice, SeverityLevel::High, DeliveryMode::Hourly)
        .await
        .unwrap();
    let quiet = QuietHours {
        from: (23, 0),
        to: (8, 30),
        except: vec![SeverityLevel::Critical, SeverityLevel::High],
    };
    db.set_quiet(alice, Some(quiet.clone())).await.unwrap();

    let prefs = db.prefs(alice).await.unwrap();
    assert_eq!(prefs.mode(SeverityLevel::Critical), DeliveryMode::Instant);
    assert_eq!(prefs.mode(SeverityLevel::High), DeliveryMode::Hourly);
    assert_eq!(prefs.mode(SeverityLevel::Medium), DeliveryMode::Daily(9, 5));
    assert_eq!(prefs.mode(SeverityLevel::Low), DeliveryMode::Off);
    assert_eq!(prefs.mode(SeverityLevel::Unknown), DeliveryMode::Instant);
    assert_eq!(prefs.quiet, Some(quiet));

    // Another subscriber is unaffected.
    assert_eq!(
        db.prefs(SubscriberId(2)).await.unwrap(),
        DeliveryPrefs::default()
    );

    db.set_quiet(alice, None).await.unwrap();
    assert_eq!(db.prefs(alice).await.unwrap().quiet, None);
    assert_eq!(
        db.prefs(alice).await.unwrap().mode(SeverityLevel::Low),
        DeliveryMode::Off
    );

    db.reset(alice).await.unwrap();
    assert_eq!(db.prefs(alice).await.unwrap(), DeliveryPrefs::default());
}

#[tokio::test]
async fn enqueueing_again_keeps_the_earlier_due_time_and_its_digest_flag() {
    let (db, dir) = setup();
    Connection::open(dir.path().join("db.sqlite3"))
        .unwrap()
        .execute("DELETE FROM notification_queue", [])
        .unwrap();
    let story = |due: &str, digest: bool| Enqueue {
        subscriber: SubscriberId(1),
        kind: NoticeKind::New,
        reason: item().reason,
        due_at: due.parse().unwrap(),
        digest,
    };
    let queued = |sql: &str| -> (String, bool) {
        Connection::open(dir.path().join("db.sqlite3"))
            .unwrap()
            .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
    };
    let sql = "SELECT due_at, digest FROM notification_queue WHERE subscriber_id = 1";
    let now = "2026-12-02T12:00:00Z".parse().unwrap();
    let enqueue = |due: &str, digest: bool| db.enqueue(StoryId(1), vec![story(due, digest)], now);

    enqueue("2026-12-03T09:00:00Z", true).await.unwrap();
    assert_eq!(queued(sql), ("2026-12-03T09:00:00.000000Z".into(), true));
    // A later slot does not postpone the item or change its flag.
    enqueue("2026-12-04T09:00:00Z", false).await.unwrap();
    assert_eq!(queued(sql), ("2026-12-03T09:00:00.000000Z".into(), true));
    // An earlier one moves it and brings its flag.
    enqueue("2026-12-02T12:00:00Z", false).await.unwrap();
    assert_eq!(queued(sql), ("2026-12-02T12:00:00.000000Z".into(), false));
    assert_eq!(
        count(
            &dir,
            "SELECT count(*) FROM notification_queue WHERE subscriber_id = 1"
        ),
        1
    );
}

#[tokio::test]
async fn rescheduling_moves_or_removes_only_the_subscribers_queued_items_in_one_go() {
    // delivery.md#per-severity-modes-and-quiet-hours: a change recomputes every queued item of the
    // subscriber from the story's current severity; `off` removes it; others are untouched.
    let (db, dir) = setup();
    let conn = Connection::open(dir.path().join("db.sqlite3")).unwrap();
    conn.execute_batch(
        "UPDATE stories SET updated_at = '2026-12-02T10:00:00.000000Z' WHERE id = 1;
         UPDATE notification_queue SET due_at = '2026-12-02T10:30:00.000000Z' WHERE id = 5;
         INSERT INTO stories (id, kind, title, title_priority, severity_level, first_seen_at, updated_at, backfill)
           VALUES (2, 'vulnerability', 'u', 2, 'low', 'x', '2026-12-02T10:00:00.000000Z', 0);
         INSERT INTO notification_queue (id, subscriber_id, story_id, kind, reason, due_at, created_at)
           VALUES (6, 1, 2, 'new', '{}', '2026-12-02T10:30:00.000000Z', 'x');
         INSERT INTO subscribers (id, kind, role, created_at) VALUES (2, 'person', 'member', 'x');
         INSERT INTO notification_queue (id, subscriber_id, story_id, kind, reason, due_at, created_at)
           VALUES (7, 2, 1, 'new', '{}', '2026-12-02T10:30:00.000000Z', 'x');",
    )
    .unwrap();
    let now = "2026-12-02T10:30:00Z".parse().unwrap();
    let alice = SubscriberId(1);
    // Nothing differs from the defaults: nothing moves.
    assert_eq!(db.reschedule_queue(alice, now).await.unwrap(), 0);

    db.set_mode(alice, SeverityLevel::High, DeliveryMode::Daily(9, 0))
        .await
        .unwrap();
    db.set_mode(alice, SeverityLevel::Low, DeliveryMode::Off)
        .await
        .unwrap();
    assert_eq!(db.reschedule_queue(alice, now).await.unwrap(), 2);
    let queue = |id: i64| -> Option<(String, bool)> {
        conn.query_row(
            "SELECT due_at, digest FROM notification_queue WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    };
    assert_eq!(queue(5), Some(("2026-12-03T09:00:00.000000Z".into(), true)));
    assert_eq!(queue(6), None);
    // The other subscriber's item is untouched.
    assert_eq!(
        queue(7),
        Some(("2026-12-02T10:30:00.000000Z".into(), false))
    );

    // Back to the defaults: the item is due now again, as a message of its own.
    db.reset(alice).await.unwrap();
    assert_eq!(db.reschedule_queue(alice, now).await.unwrap(), 1);
    assert_eq!(
        queue(5),
        Some(("2026-12-02T10:30:00.000000Z".into(), false))
    );
}
