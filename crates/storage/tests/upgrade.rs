// SPDX-License-Identifier: MIT

//! Upgrade from the latest release's schema (docs/engineering/migrations.md#testing-migrations):
//! a committed SQL dump of a 0.5.0 database is migrated to the current schema and its data must
//! survive.

// Test helpers outside `#[test]` functions may unwrap too.
#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_storage::{Database, MIGRATIONS, OpenOptions};
use rusqlite::Connection;

/// The database of the latest release, with synthetic data only.
const RELEASE_DUMP: &str = include_str!("fixtures/upgrade-v0.5.0.sql");
/// Schema version of that release.
const RELEASE_VERSION: u32 = 4;

#[test]
fn a_database_of_the_latest_release_upgrades_and_keeps_its_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cybersecurity-notify-bot.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch(RELEASE_DUMP)
        .unwrap();

    let options = OpenOptions {
        path: path.clone(),
        backup_dir: dir.path().join("backups"),
        now: "2026-12-02T12:00:00Z".parse().unwrap(),
        readers: 1,
    };
    let (database, report) = Database::open(&options).unwrap();
    let latest = MIGRATIONS.iter().map(|m| m.version).max().unwrap();
    assert_eq!(report.from_version, RELEASE_VERSION);
    assert_eq!(report.to_version, latest);
    assert!(report.backup.is_some_and(|backup| backup.exists()));
    database.close();

    let conn = Connection::open(&path).unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    assert_eq!(count("SELECT count(*) FROM subscribers"), 1);
    assert_eq!(count("SELECT count(*) FROM endpoints"), 1);
    assert_eq!(count("SELECT count(*) FROM invites"), 1);
    for entity in ["tech:node", "vendor:fortinet", "org:adobe.com"] {
        assert_eq!(
            count(&format!(
                "SELECT count(*) FROM watches WHERE entity_id = '{entity}'"
            )),
            1,
            "{entity}"
        );
    }
    assert_eq!(
        count(
            "SELECT count(*) FROM inventory_entries \
             WHERE component IN ('pkg:npm/lodash', 'pkg:npm/express')"
        ),
        2
    );
    assert_eq!(count("SELECT count(*) FROM stories"), 2);
    assert_eq!(count("SELECT count(*) FROM deliveries"), 2);
    assert_eq!(
        count("SELECT count(*) FROM mutes WHERE scope = 'story' AND value = '2'"),
        1
    );
    // The custom rule set (the news kind switched off) is untouched.
    assert_eq!(count("SELECT count(*) FROM rules"), 10);
    assert_eq!(
        count("SELECT count(*) FROM rules WHERE action = 'ignore'"),
        1
    );
    let language: String = conn
        .query_row("SELECT language FROM subscribers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(language, "es");
    // Tables added after the release exist and start empty.
    assert_eq!(count("SELECT count(*) FROM epss_scores"), 0);
    assert_eq!(count("SELECT count(*) FROM delivery_prefs"), 0);
    assert_eq!(
        count("SELECT count(*) FROM notification_queue WHERE digest = 1"),
        0
    );
}
