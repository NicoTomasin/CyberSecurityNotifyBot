// SPDX-License-Identifier: MIT

//! Initial scans after uploads, end to end over real SQLite with real OSV records normalized by
//! the OSV source (docs/architecture/inventory.md#upload-flow,
//! docs/architecture/inventory.md#initial-scan-before-the-first-synchronization).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::Instance;
use cybersecurity_notify_bot_conversation::render_plain;
use cybersecurity_notify_bot_core::delivery::{Notice, Outbox};
use cybersecurity_notify_bot_core::ports::SendError;
use cybersecurity_notify_bot_core::scan::{Mirror, ScanReport, ScanStore, Scanner};
use cybersecurity_notify_bot_core::sources::{
    BACKFILL_DONE, BoxFuture, SourceState, SourceStateStore,
};
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
use cybersecurity_notify_bot_storage::Database;

/// Records reports instead of sending them.
struct Captured {
    reports: Mutex<Vec<ScanReport>>,
    result: Result<(), SendError>,
}

impl Captured {
    fn new(result: Result<(), SendError>) -> Arc<Self> {
        Arc::new(Self {
            reports: Mutex::new(Vec::new()),
            result,
        })
    }
    fn take(&self) -> Vec<ScanReport> {
        std::mem::take(&mut *self.reports.lock().unwrap())
    }
}

impl Outbox for Captured {
    fn deliver<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        _: &'a Notice,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move { self.result.clone() })
    }

    fn deliver_digest<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        _: &'a [Notice],
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async { Ok(()) })
    }

    fn deliver_report<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        report: &'a ScanReport,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async move {
            self.reports.lock().unwrap().push(report.clone());
            self.result.clone()
        })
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

fn osv_mirror() -> Vec<Mirror> {
    vec![Mirror {
        source: "osv".to_string(),
        ecosystems: vec!["npm".to_string()],
    }]
}

async fn finish_first_sync(database: &Database) {
    let mut state = SourceState::new();
    state.insert(BACKFILL_DONE.to_string(), "true".to_string());
    database.save_source_state("osv", &state).await.unwrap();
}

fn scanner(instance: &Instance, outbox: Arc<Captured>, mirrors: Vec<Mirror>) -> Scanner<Database> {
    Scanner::new(
        instance.database.clone(),
        outbox,
        mirrors.into(),
        instance.clock.clone(),
    )
}

fn titles(report: &ScanReport) -> Vec<String> {
    report
        .stories
        .iter()
        .map(|(s, _)| s.title.clone())
        .collect()
}

#[tokio::test]
async fn the_scan_waits_for_the_first_synchronization_and_then_reports_once() {
    let instance = Instance::with_mirrors(osv_mirror()).paired().await;
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), osv_mirror());

    let reply = instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert!(reply.contains("still synchronizing"), "{reply}");
    assert_eq!(scanner.run_once().await.unwrap(), 0);
    let pending = instance.database.pending_scans().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1.len(), 8);

    finish_first_sync(&instance.database).await;
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    let reports = outbox.take();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].entries, 8);
    // Most severe first; the advisory fixed before 1.14.9 is not reported.
    assert_eq!(
        titles(&reports[0]),
        [
            "form-data uses unsafe random function in form-data for choosing boundary",
            "Follow Redirects improperly handles URLs in the url.parse() function",
        ]
    );
    for language in ["en", "es"] {
        let text = render_plain(
            &instance
                .conversation
                .render_scan_report(&reports[0], language),
        );
        insta::assert_snapshot!(format!("scan_report_{language}"), text);
    }
    assert!(instance.database.pending_scans().await.unwrap().is_empty());

    // The reported stories are in the ledger: a second upload reports nothing new, at once.
    let reply = instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert!(!reply.contains("still synchronizing"), "{reply}");
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    let reports = outbox.take();
    assert!(reports[0].stories.is_empty());
    let none = render_plain(&instance.conversation.render_scan_report(&reports[0], "en"));
    assert_eq!(
        none,
        "🔎 Initial scan of 8 entries: no known issues that were not already reported to you."
    );
    let now = *instance.clock.0.lock().unwrap();
    let hits = instance
        .database
        .scan_input(SubscriberId(1), vec!["pkg:npm/form-data".to_string()], now)
        .await
        .unwrap();
    assert!(hits.iter().all(|h| h.candidate.delivered.is_some()));
}

#[tokio::test]
async fn a_manual_entry_gets_an_initial_scan() {
    // inventory.md#manual-entries: an entry added by hand is scanned like an upload.
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .send("alice", "/inventory add form-data 4.0.0")
        .await
        .unwrap();
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    let report = outbox.take().remove(0);
    assert_eq!(report.entries, 1);
    assert_eq!(report.stories.len(), 1, "{:?}", report.stories);
    // Scanned once: nothing is pending anymore.
    assert_eq!(scanner.run_once().await.unwrap(), 0);
}

#[tokio::test]
async fn without_a_mirror_in_its_first_synchronization_the_scan_is_immediate() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    let reply = instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert!(!reply.contains("still synchronizing"), "{reply}");
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    assert_eq!(outbox.take()[0].stories.len(), 2);
}

#[tokio::test]
async fn a_failed_send_keeps_the_scan_pending() {
    let instance = Instance::with_admin().await;
    let outbox = Captured::new(Err(SendError::Temporary("timeout".to_string())));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert_eq!(scanner.run_once().await.unwrap(), 0);
    assert_eq!(instance.database.pending_scans().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_lost_endpoint_deactivates_the_subscriber_and_its_pending_scans() {
    let instance = Instance::with_admin().await;
    let outbox = Captured::new(Err(SendError::EndpointGone));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert_eq!(scanner.run_once().await.unwrap(), 0);
    assert!(instance.database.pending_scans().await.unwrap().is_empty());
}

#[tokio::test]
async fn exploited_stories_are_marked_in_the_report() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    scanner.run_once().await.unwrap();
    let mut report = outbox.take().remove(0);
    report.stories[1].0.exploited = true;
    let text = render_plain(&instance.conversation.render_scan_report(&report, "en"));
    assert!(
        text.contains("🟡 🔥 Follow Redirects improperly handles URLs"),
        "{text}"
    );
    assert!(text.contains("🔴 form-data"), "{text}");
    assert!(text.ends_with("[📋 Full report] /report"), "{text}");
}

#[tokio::test]
async fn report_ignores_the_ledger_and_previews_notifications() {
    // platforms.md#command-set: `/report` shows everything currently known to affect the
    // inventory, applies rules and mutes, and records nothing.
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    // The initial scan records both stories in the ledger.
    scanner.run_once().await.unwrap();
    let report = instance.send("alice", "/report").await.unwrap();
    assert!(
        report.starts_with(
            "📋 Report · 8 inventory entries checked\n\
             2 known issues affect your inventory:\n\
             🔴 1 critical · 🟡 1 medium\n\
             1. 🔴 form-data uses unsafe random function"
        ),
        "{report}"
    );
    assert!(report.contains("2. 🟡 Follow Redirects"), "{report}");
    assert!(report.contains("Data: "), "{report}");
    assert!(report.contains("(1)  (2)"), "a button per story: {report}");
    // Running it again gives the same report: nothing was recorded.
    assert_eq!(instance.send("alice", "/report").await.unwrap(), report);

    // A mute holds a story back, and the report says so.
    let follow = instance
        .database
        .scan_input(
            SubscriberId(1),
            vec!["pkg:npm/follow-redirects".to_string()],
            jiff::Timestamp::now(),
        )
        .await
        .unwrap()[0]
        .view
        .id
        .0;
    instance
        .send("alice", &format!("/mutes add story {follow}"))
        .await
        .unwrap();
    // A muted story shows its title, not a number.
    let mutes = instance.send("alice", "/mutes").await.unwrap();
    assert!(mutes.contains("• “"), "{mutes}");
    assert!(
        mutes.contains("Follow Redirects improperly handles"),
        "{mutes}"
    );
    let report = instance.send("alice", "/report").await.unwrap();
    assert!(
        report.contains("One known issue affects your inventory:"),
        "{report}"
    );
    assert!(
        report.contains(
            "One more affects your inventory but is held back by your filter, rules, or mutes."
        ),
        "{report}"
    );
    assert!(
        report.contains("[🙈 Held back (1)] /report held"),
        "{report}"
    );
    // The held-back story is listed with the reason, and can be previewed too.
    let held = instance.send("alice", "/report held").await.unwrap();
    assert!(held.starts_with("🙈 Held back · one issue\n1. "), "{held}");
    assert!(held.contains("follow-redirects"), "{held}");
    assert!(held.contains(" · muted"), "{held}");
    assert!(held.contains("(1)"), "number buttons preview: {held}");
    assert!(
        instance
            .send("alice", &format!("/report show {follow}"))
            .await
            .unwrap()
            .starts_with("👁 Preview from /report:"),
    );
    // A filter that holds the critical issue back says so.
    instance.send("alice", "/mutes remove 1").await.unwrap();
    instance
        .send("alice", "/rules severity critical")
        .await
        .unwrap();
    let held = instance.send("alice", "/report held").await.unwrap();
    assert!(held.contains(" · below your filter"), "{held}");
    instance.send("alice", "/rules severity off").await.unwrap();

    // The preview is the notification as it would be sent.
    let form_data = instance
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
    let preview = instance
        .send("alice", &format!("/report show {form_data}"))
        .await
        .unwrap();
    assert!(
        preview.starts_with("👁 Preview from /report:\n🔴 CRITICAL · Vulnerability\n"),
        "{preview}"
    );
    assert!(
        preview.contains("📦 In your inventory: form-data 4.0.0 → update to 4.0.4."),
        "{preview}"
    );
    assert!(
        instance
            .send("alice", "/report show 999999")
            .await
            .unwrap()
            .starts_with("That story is no longer available.")
    );
}

#[tokio::test]
async fn history_lists_what_was_sent_and_the_last_initial_scan() {
    // platforms.md#command-set: /history, /history scan, /history show.
    let instance = Instance::with_admin().await;
    let empty = instance.send("alice", "/history").await.unwrap();
    assert!(
        empty.starts_with("🕘 What you received · 0 alerts\nNothing yet."),
        "{empty}"
    );
    assert!(
        instance
            .send("alice", "/history scan")
            .await
            .unwrap()
            .starts_with("No initial scan has reported anything to you yet.")
    );
    assert!(
        instance
            .send("alice", "/start")
            .await
            .unwrap()
            .contains("\nNo alerts yet.\n")
    );
    instance.backfill_osv_fixtures().await;
    let outbox = Captured::new(Ok(()));
    let scanner = scanner(&instance, outbox.clone(), Vec::new());
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    assert_eq!(scanner.run_once().await.unwrap(), 1);

    let history = instance.send("alice", "/history").await.unwrap();
    assert!(
        history.starts_with("🕘 What you received · 2 alerts\n1. "),
        "{history}"
    );
    assert!(history.contains(" · initial scan"), "{history}");
    assert!(history.contains("form-data 4.0.0 → 4.0.4"), "{history}");
    assert!(
        history.contains("[🔎 Last initial scan] /history scan"),
        "{history}"
    );

    let scan = instance.send("alice", "/history scan").await.unwrap();
    assert!(
        scan.starts_with("🔎 Your last initial scan, sent "),
        "{scan}"
    );
    assert!(scan.contains(" · 2 issues"), "{scan}");

    // Each entry opens as the alert, with when it was sent (number buttons carry the ledger ID).
    let id = {
        use cybersecurity_notify_bot_core::history::HistoryStore;
        instance
            .database
            .deliveries(SubscriberId(1), 1, 0)
            .await
            .unwrap()
            .0[0]
            .id
    };
    assert!(history.contains("(1)"), "{history}");
    let shown = instance
        .send("alice", &format!("/history show {id}"))
        .await
        .unwrap();
    assert!(shown.starts_with("🕘 Sent "), "{shown}");
    assert!(shown.contains("📦 In your inventory:"), "{shown}");
    // Another subscriber's delivery is not visible.
    assert!(
        instance
            .send("alice", "/history show 999999")
            .await
            .unwrap()
            .starts_with("That story is no longer available.")
    );
}
