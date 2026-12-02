// SPDX-License-Identifier: MIT

//! Watches of vendors, products, organizations, and technologies on real SQLite: a vendor
//! advisory reaches a vendor watcher, a CPE-only story reaches a vendor watcher through the
//! taxonomy, a news item reaches a technology watcher through keyword tagging, and a breach
//! reaches an organization watcher (docs/architecture/matching-and-rules.md#relevance,
//! docs/architecture/taxonomy.md#tagging).

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::matching::Matcher;
use cybersecurity_notify_bot_core::ports::Clock;
use cybersecurity_notify_bot_core::taxonomy::Taxonomy;
use cybersecurity_notify_bot_storage::{Database, OpenOptions};
use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;

struct TestClock(Mutex<Timestamp>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

fn taxonomy() -> Taxonomy {
    let file = |path: &str, text: &str| (path.to_string(), text.to_string());
    Taxonomy::load(&[
        file(
            "vendors/fortinet.toml",
            "id = \"vendor:fortinet\"\nname = \"Fortinet\"\nkeywords = [\"fortinet\"]\n\
             [mappings]\ncpe = [\"cpe:2.3:*:fortinet\"]\n",
        ),
        file(
            "products/fortinet/fortios.toml",
            "id = \"product:fortinet/fortios\"\nname = \"FortiOS\"\nparent = \"vendor:fortinet\"\n\
             [mappings]\ncpe = [\"cpe:2.3:o:fortinet:fortios\"]\n",
        ),
        file(
            "technologies/wordpress.toml",
            "id = \"tech:wordpress\"\nname = \"WordPress\"\nkeywords = [\"wordpress core\"]\n",
        ),
    ])
    .unwrap()
}

/// A Fortinet PSIRT advisory as the source tags it: by vendor.
const PSIRT: &str = r#"{"schema_version":"1","source":"fortinet-psirt","source_item_id":"FG-IR-26-001",
"title":"FortiWeb - Authentication bypass in the management interface","kind":"vulnerability",
"entities":{"vendors":["vendor:fortinet"]},"severity":{"level":"high"}}"#;

/// An NVD-style record that only knows the CPE of the affected product.
const CPE_ONLY: &str = r#"{"schema_version":"1","source":"nvd","source_item_id":"CVE-2026-0001",
"title":"Heap-based buffer overflow in the SSL VPN daemon","kind":"vulnerability",
"identifiers":{"cve":["CVE-2026-0001"]},
"affected":[{"component":{"cpe":"cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"},"ranges":[]}],
"severity":{"level":"high"}}"#;

/// A news item without entities; only its text mentions the technology.
const NEWS: &str = r#"{"schema_version":"1","source":"news-example","source_item_id":"n1",
"title":"WordPress core 6.9.1 ships security fixes","kind":"news"}"#;

/// A breach as the Have I Been Pwned source maps it: the domain and the title as organizations.
const BREACH: &str = r#"{"schema_version":"1","source":"hibp-breaches","source_item_id":"Adobe",
"title":"Adobe","kind":"breach","identifiers":{"other":["breach:hibp:Adobe"]},
"entities":{"organizations":["org:adobe.com","org:adobe"]},
"breach":{"organization":"org:adobe.com","records":152445165,"data_classes":["email","password-hash"]}}"#;

#[tokio::test]
async fn vendor_news_and_breach_stories_reach_the_subscribers_who_watch_them() {
    let dir = tempfile::tempdir().unwrap();
    let options = OpenOptions {
        path: dir.path().join("db.sqlite3"),
        backup_dir: dir.path().join("backups"),
        now: "2026-12-01T12:00:00Z".parse().unwrap(),
        readers: 2,
    };
    let db = Database::open(&options).unwrap().0;
    let conn = Connection::open(dir.path().join("db.sqlite3")).unwrap();
    // 1 watches the vendor, 2 the product, 3 the technology, 4 the organization by name,
    // 5 the organization by domain, 6 nothing.
    conn.execute_batch(
        "INSERT INTO subscribers (id, kind, role, created_at) VALUES
           (1, 'person', 'admin', 'x'), (2, 'person', 'member', 'x'), (3, 'person', 'member', 'x'),
           (4, 'person', 'member', 'x'), (5, 'person', 'member', 'x'), (6, 'person', 'member', 'x');
         INSERT INTO watches (subscriber_id, entity_id, origin, created_at) VALUES
           (1, 'vendor:fortinet', 'manual', 'x'),
           (2, 'product:fortinet/fortios', 'manual', 'x'),
           (3, 'tech:wordpress', 'manual', 'x'),
           (4, 'org:adobe', 'manual', 'x'),
           (5, 'org:adobe.com', 'manual', 'x');",
    )
    .unwrap();
    let clock = Arc::new(TestClock(Mutex::new(
        "2026-12-01T12:00:00Z".parse().unwrap(),
    )));
    let correlator = Correlator::new(
        db.clone(),
        Arc::new(taxonomy()),
        clock.clone(),
        SignedDuration::from_mins(5),
    );
    let events = [PSIRT, CPE_ONLY, NEWS, BREACH]
        .map(|text| cybersecurity_notify_bot_model::parse_event(text.as_bytes()).unwrap());
    correlator
        .ingest_events(true, true, events.to_vec(), false)
        .await
        .unwrap();
    *clock.0.lock().unwrap() = "2026-12-01T12:06:00Z".parse().unwrap();
    assert_eq!(Matcher::new(db.clone(), clock).run_once().await.unwrap(), 4);

    let mut stmt = conn
        .prepare(
            "SELECT q.subscriber_id, e.source_item_id, q.reason FROM notification_queue q \
             JOIN events e ON e.story_id = q.story_id ORDER BY q.subscriber_id, e.source_item_id",
        )
        .unwrap();
    let queued: Vec<(i64, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let relevance = |subscriber: i64, item: &str| -> Option<String> {
        queued
            .iter()
            .find(|(s, i, _)| *s == subscriber && i == item)
            .map(|(_, _, reason)| {
                let reason: serde_json::Value = serde_json::from_str(reason).unwrap();
                format!(
                    "{} {}",
                    reason["relevance"].as_str().unwrap(),
                    reason["entities"]
                )
            })
    };
    // A vendor PSIRT advisory reaches the vendor watcher; the product watcher gets it only
    // through the product tag, which the CPE-only story carries.
    assert_eq!(
        relevance(1, "FG-IR-26-001").as_deref(),
        Some("product [\"vendor:fortinet\"]")
    );
    assert_eq!(relevance(2, "FG-IR-26-001"), None);
    // The CPE-only story is tagged with the product and its vendor through the taxonomy.
    assert_eq!(
        relevance(1, "CVE-2026-0001").as_deref(),
        Some("product [\"vendor:fortinet\"]")
    );
    assert_eq!(
        relevance(2, "CVE-2026-0001").as_deref(),
        Some("product [\"product:fortinet/fortios\"]")
    );
    // News tagged from its text reaches the technology watcher whatever its severity.
    assert_eq!(
        relevance(3, "n1").as_deref(),
        Some("technology [\"tech:wordpress\"]")
    );
    // The breach reaches the organization watchers by name and by domain.
    assert_eq!(
        relevance(4, "Adobe").as_deref(),
        Some("organization [\"org:adobe\"]")
    );
    assert_eq!(
        relevance(5, "Adobe").as_deref(),
        Some("organization [\"org:adobe.com\"]")
    );
    // Nobody else is notified: 6 watches nothing, and each watcher gets only what they watch.
    assert_eq!(queued.iter().filter(|(s, _, _)| *s == 6).count(), 0);
    assert_eq!(queued.len(), 6, "{queued:?}");
}
