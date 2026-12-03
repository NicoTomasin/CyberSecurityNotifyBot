// SPDX-License-Identifier: MIT

//! Uploads of lock files of other ecosystems, end to end over real SQLite with real OSV records
//! normalized by the OSV source: the exact version of a locked package is matched against the
//! mirrored record, and the initial scan waits for that ecosystem's mirror
//! (docs/architecture/inventory.md#supported-files,
//! docs/architecture/matching-and-rules.md#version-evaluation).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::Instance;
use cybersecurity_notify_bot_core::delivery::{Notice, Outbox};
use cybersecurity_notify_bot_core::matching::Relevance;
use cybersecurity_notify_bot_core::ports::SendError;
use cybersecurity_notify_bot_core::scan::{Mirror, ScanReport, ScanStore, Scanner};
use cybersecurity_notify_bot_core::sources::{
    BACKFILL_DONE, BoxFuture, SourceState, SourceStateStore,
};
use cybersecurity_notify_bot_core::subscribers::EndpointRef;
use cybersecurity_notify_bot_storage::Database;

/// Records reports instead of sending them.
#[derive(Default)]
struct Captured(Mutex<Vec<ScanReport>>);

impl Outbox for Captured {
    fn deliver<'a>(
        &'a self,
        _: &'a EndpointRef,
        _: &'a str,
        _: &'a Notice,
    ) -> BoxFuture<'a, Result<(), SendError>> {
        Box::pin(async { Ok(()) })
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
            self.0.lock().unwrap().push(report.clone());
            Ok(())
        })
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

fn mirror(source: &str, ecosystem: &str) -> Vec<Mirror> {
    vec![Mirror {
        source: source.to_string(),
        ecosystems: vec![ecosystem.to_string()],
    }]
}

fn make_scanner(
    instance: &Instance,
    outbox: &Arc<Captured>,
    mirrors: Vec<Mirror>,
) -> Scanner<Database> {
    Scanner::new(
        instance.database.clone(),
        outbox.clone(),
        mirrors.into(),
        instance.clock.clone(),
    )
}

async fn finish_first_sync(database: &Database, source: &str) {
    let mut state = SourceState::new();
    state.insert(BACKFILL_DONE.to_string(), "true".to_string());
    database.save_source_state(source, &state).await.unwrap();
}

/// Pins `time` 0.1.43 (affected by RUSTSEC-2020-0071, fixed in 0.2.23) and `serde` 1.0.0 (not
/// affected). Synthetic; the advisory is a real OSV record.
const CARGO_LOCK: &str = r#"version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "time"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

fn poetry_lock(requests: &str) -> Vec<u8> {
    format!(
        "[[package]]\nname = \"requests\"\nversion = \"{requests}\"\n\n\
         [[package]]\nname = \"idna\"\nversion = \"3.4\"\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn a_cargo_lock_matches_a_mirrored_osv_record_at_the_exact_version() {
    let mirrors = mirror("osv-crates-io", "cargo");
    let instance = Instance::with_mirrors(mirrors.clone()).paired().await;
    instance
        .backfill_osv_record("osv-crates-io", "GHSA-wcg3-cvx6-7396")
        .await;
    let outbox = Arc::new(Captured::default());
    let scanner = make_scanner(&instance, &outbox, mirrors);

    // The scan waits for the crates.io mirror's first synchronization.
    let reply = instance
        .upload("alice", "Cargo.lock", CARGO_LOCK.as_bytes().to_vec())
        .await
        .unwrap();
    assert!(reply.contains("still synchronizing"), "{reply}");
    assert_eq!(scanner.run_once().await.unwrap(), 0);
    assert_eq!(instance.database.pending_scans().await.unwrap().len(), 1);

    finish_first_sync(&instance.database, "osv-crates-io").await;
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    let report = outbox.0.lock().unwrap().remove(0);
    assert_eq!(report.entries, 2);
    assert_eq!(report.stories.len(), 1, "{:?}", report.stories);
    let (_, reason) = &report.stories[0];
    assert_eq!(reason.relevance, Relevance::ExactVersion);
    assert_eq!(reason.entries[0].component, "pkg:cargo/time");
    assert_eq!(reason.entries[0].version.as_deref(), Some("0.1.43"));
}

#[tokio::test]
async fn a_poetry_lock_matches_at_the_exact_version_and_a_fixed_version_does_not() {
    let instance = Instance::with_admin().await;
    instance
        .backfill_osv_record("osv-pypi", "GHSA-j8r2-6x86-q33q")
        .await;
    let outbox = Arc::new(Captured::default());
    let scanner = make_scanner(&instance, &outbox, Vec::new());

    instance
        .upload("alice", "poetry.lock", poetry_lock("2.30.0"))
        .await
        .unwrap();
    assert_eq!(scanner.run_once().await.unwrap(), 1);
    let report = outbox.0.lock().unwrap().remove(0);
    assert_eq!(report.stories.len(), 1, "{:?}", report.stories);
    assert_eq!(report.stories[0].1.relevance, Relevance::ExactVersion);

    // 2.31.0 is the fixed version: the same record reports nothing for it.
    let instance = Instance::with_admin().await;
    instance
        .backfill_osv_record("osv-pypi", "GHSA-j8r2-6x86-q33q")
        .await;
    let outbox = Arc::new(Captured::default());
    let second = make_scanner(&instance, &outbox, Vec::new());
    instance
        .upload("alice", "poetry.lock", poetry_lock("2.31.0"))
        .await
        .unwrap();
    assert_eq!(second.run_once().await.unwrap(), 1);
    let report = outbox.0.lock().unwrap().remove(0);
    assert!(report.stories.is_empty(), "{:?}", report.stories);
}
