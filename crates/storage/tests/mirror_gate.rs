// SPDX-License-Identifier: MIT

//! The mirror gate on real SQLite: a mirror runs only when some inventory has a component of its
//! ecosystem (docs/architecture/inventory.md#inventory-stays-local).

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::inventory::{InventoryStore, ParsedComponent};
use cybersecurity_notify_bot_core::mirror_gate::{InventoryGate, MirrorGate};
use cybersecurity_notify_bot_core::sources::SourceInfo;
use cybersecurity_notify_bot_core::subscribers::SubscriberId;
use cybersecurity_notify_bot_storage::{Database, OpenOptions};
use jiff::SignedDuration;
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
        "INSERT INTO subscribers (id, kind, role, created_at) VALUES (1, 'person', 'admin', 'x')",
    )
    .unwrap();
    (db, dir)
}

fn mirror(id: &str, purl_type: &str) -> SourceInfo {
    SourceInfo {
        id: id.to_string(),
        name: id.to_string(),
        interval: SignedDuration::from_hours(1),
        mirror: true,
        ecosystems: vec![purl_type.to_string()],
        default_enabled: true,
        structured: true,
        hosts: Vec::new(),
        secret: None,
        rate: None,
    }
}

async fn add(db: &Database, purl: &str) {
    let entry = ParsedComponent {
        purl: purl.to_string(),
        version: Some("1.0.0".to_string()),
    };
    db.merge_inventory(
        SubscriberId(1),
        vec![entry],
        "2026-11-27T12:00:00Z".parse().unwrap(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn an_ecosystem_is_present_only_with_a_component_of_its_purl_type() {
    let (db, _dir) = setup();
    assert!(!db.inventory_has_ecosystem("pypi").await.unwrap());
    add(&db, "pkg:npm/pypi").await;
    // The name `pypi` and a type that merely starts the same do not count.
    add(&db, "pkg:pypix/other").await;
    assert!(!db.inventory_has_ecosystem("pypi").await.unwrap());
    assert!(db.inventory_has_ecosystem("npm").await.unwrap());
    add(&db, "pkg:pypi/django").await;
    assert!(db.inventory_has_ecosystem("pypi").await.unwrap());
    assert!(!db.inventory_has_ecosystem("cargo").await.unwrap());
    db.clear_inventory(SubscriberId(1)).await.unwrap();
    assert!(!db.inventory_has_ecosystem("pypi").await.unwrap());
}

#[tokio::test]
async fn the_check_uses_the_component_index() {
    let (_db, dir) = setup();
    let conn = Connection::open(dir.path().join("db.sqlite3")).unwrap();
    let mut statement = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT EXISTS (SELECT 1 FROM inventory_entries \
             WHERE component >= 'pkg:pypi/' AND component < 'pkg:pypi0')",
        )
        .unwrap();
    let steps: Vec<String> = statement
        .query_map([], |r| r.get::<_, String>(3))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let plan = steps.join("; ");
    assert!(plan.contains("SEARCH inventory_entries USING"), "{plan}");
    assert!(plan.contains("inventory_component"), "{plan}");
}

#[tokio::test]
async fn a_mirror_opens_when_the_first_entry_of_its_ecosystem_arrives_and_npm_always_runs() {
    let (db, _dir) = setup();
    let gate = InventoryGate::new(db.clone());
    let npm = mirror("osv", "npm");
    let pypi = mirror("osv-pypi", "pypi");
    let maven = mirror("osv-maven", "maven");
    // The instance supports npm uploads: its mirror runs from the first start.
    assert!(gate.is_open(&npm).await.unwrap());
    assert!(!gate.is_open(&pypi).await.unwrap());
    add(&db, "pkg:pypi/django").await;
    // Re-evaluated on every call: the PyPI mirror opens, Maven stays closed.
    assert!(gate.is_open(&pypi).await.unwrap());
    assert!(!gate.is_open(&maven).await.unwrap());
}

#[tokio::test]
async fn sources_that_are_not_mirrors_are_never_held_back() {
    let (db, _dir) = setup();
    let gate = InventoryGate::new(db);
    let mut feed = mirror("cisa-kev", "pypi");
    feed.mirror = false;
    feed.ecosystems.clear();
    assert!(gate.is_open(&feed).await.unwrap());
}
