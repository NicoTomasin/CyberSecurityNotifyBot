// SPDX-License-Identifier: MIT

//! `/timezone`, `/search`, button toasts, and button colors
//! (docs/architecture/platforms.md#command-set, #conversation-layer).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_conversation::{ButtonStyle, ChatKind, Incoming, Message};
use cybersecurity_notify_bot_core::subscribers::EndpointRef;

async fn reply(instance: &Instance, text: &str) -> Message {
    instance
        .conversation
        .handle(&Incoming {
            endpoint: EndpointRef {
                platform: "test".to_string(),
                address: "alice".to_string(),
            },
            chat_kind: ChatKind::Private,
            text: text.to_string(),
            language_hint: None,
            attachment: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn times_follow_the_subscriber_time_zone() {
    let instance = Instance::with_admin().await;
    let view = instance.send("alice", "/timezone").await.unwrap();
    assert!(
        view.starts_with("🕐 Your time zone: UTC · now 2026-11-27 12:00 UTC"),
        "{view}"
    );
    let set = reply(&instance, "/timezone Madrid").await;
    assert_eq!(set.toast.as_deref(), Some("✅ Time zone: Europe/Madrid."));
    // Saved: the next command shows Madrid time (UTC+1 in November).
    let view = instance.send("alice", "/timezone").await.unwrap();
    assert!(
        view.starts_with("🕐 Your time zone: Europe/Madrid · now 2026-11-27 13:00 (Madrid)"),
        "{view}"
    );
    // Every time shown uses it, such as a mute's end.
    let muted = instance
        .send("alice", "/mutes add story 12 7d")
        .await
        .unwrap();
    assert!(muted.contains("until 2026-12-04 13:00 (Madrid)"), "{muted}");
    // Several matches are offered as buttons; nothing matching is explained.
    let choose = instance.send("alice", "/timezone america").await.unwrap();
    assert!(
        choose.starts_with("Several zones match “america”."),
        "{choose}"
    );
    assert!(choose.contains("/timezone America/"), "{choose}");
    assert!(
        instance
            .send("alice", "/timezone zzzz")
            .await
            .unwrap()
            .starts_with("No time zone matches “zzzz”.")
    );
    instance.send("alice", "/timezone utc").await.unwrap();
    assert!(
        instance
            .send("alice", "/timezone")
            .await
            .unwrap()
            .starts_with("🕐 Your time zone: UTC ·")
    );
}

#[tokio::test]
async fn search_finds_stories_and_says_whether_they_affect_you() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    let by_cve = instance
        .send("alice", "/search cve-2025-7783")
        .await
        .unwrap();
    assert!(
        by_cve.starts_with("🔎 One result for “cve-2025-7783”:\n1. 🔴 form-data uses unsafe"),
        "{by_cve}"
    );
    assert!(by_cve.contains(" · ✅ affects you"), "{by_cve}");
    assert!(by_cve.contains("(1)"), "a details button: {by_cve}");
    assert!(
        !by_cve.contains("EPSS"),
        "no score synchronized yet: {by_cve}"
    );
    // The EPSS enricher stored a score: the result line and the details show it.
    instance
        .database
        .write(|tx| {
            Ok(tx.execute(
                "UPDATE stories SET epss_score = 0.9123, epss_percentile = 0.99 WHERE id IN \
                 (SELECT story_id FROM story_identifiers WHERE value = 'CVE-2025-7783')",
                [],
            )?)
        })
        .await
        .unwrap();
    let scored = instance
        .send("alice", "/search cve-2025-7783")
        .await
        .unwrap();
    assert!(scored.contains(" · EPSS 91.2%"), "{scored}");
    let story: i64 = instance
        .database
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT story_id FROM story_identifiers WHERE value = 'CVE-2025-7783'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let details = instance
        .send("alice", &format!("details:{story}"))
        .await
        .unwrap();
    assert!(details.contains("EPSS 91.2%"), "{details}");
    let by_package = instance
        .send("alice", "/search follow-redirects")
        .await
        .unwrap();
    assert!(by_package.contains("Follow Redirects"), "{by_package}");
    let by_words = instance.send("alice", "/search boundary").await.unwrap();
    assert!(by_words.contains("form-data uses unsafe"), "{by_words}");
    // Muted: still found, marked as held back.
    instance
        .send("alice", "/mutes add component pkg:npm/form-data")
        .await
        .unwrap();
    assert!(
        instance
            .send("alice", "/search GHSA-fjxv-7rqg-78g4")
            .await
            .unwrap()
            .contains("🙈 affects you, held back by your settings")
    );
    assert!(
        instance
            .send("alice", "/search 100%_nothing")
            .await
            .unwrap()
            .starts_with("Nothing stored matches “100%_nothing”.")
    );
    assert!(
        instance
            .send("alice", "/search")
            .await
            .unwrap()
            .starts_with("Send /search <query>")
    );
}

#[tokio::test]
async fn small_actions_confirm_with_a_toast_and_destructive_buttons_are_red() {
    let instance = Instance::with_admin().await;
    let saved = reply(&instance, "/rules severity high").await;
    assert_eq!(saved.toast.as_deref(), Some("✅ Saved."));
    let watched = reply(&instance, "/watch Node.js").await;
    assert_eq!(watched.toast.as_deref(), Some("You now watch Node.js."));
    // Pages and views have no toast.
    assert_eq!(reply(&instance, "/rules").await.toast, None);
    instance
        .send("alice", "/inventory add lodash 4.17.20")
        .await
        .unwrap();
    let confirm = reply(&instance, "inv:clear").await;
    let clear = confirm
        .all_actions()
        .find(|a| a.command == "/inventory clear")
        .unwrap();
    assert_eq!(clear.style, ButtonStyle::Danger);
}

#[tokio::test]
async fn search_says_stories_of_watched_technologies_and_vendors_concern_you() {
    let instance = Instance::with_admin().await;
    instance.send("alice", "/watch wordpress").await.unwrap();
    instance.send("alice", "/watch fortinet").await.unwrap();
    // More stories than `/report` lists for watches, so the status cannot come from that list.
    instance
        .database
        .write(|tx| {
            for i in 0..8 {
                tx.execute(
                    &format!(
                        "INSERT INTO stories (id, kind, title, title_priority, severity_level, \
                         first_seen_at, updated_at, backfill) \
                         VALUES ({}, 'news', 'WordPress release {i}', 1, 'unknown', \
                         '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', 0)",
                        i + 1
                    ),
                    [],
                )?;
                tx.execute(
                    "INSERT INTO story_entities (story_id, entity_id) VALUES (?1, 'tech:wordpress')",
                    [i + 1],
                )?;
            }
            tx.execute(
                "INSERT INTO stories (id, kind, title, title_priority, severity_level, \
                 first_seen_at, updated_at, backfill) \
                 VALUES (100, 'vulnerability', 'Fortinet patches a FortiOS flaw', 1, 'high', \
                 '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', 0), \
                 (101, 'news', 'Unrelated gadget review', 1, 'unknown', \
                 '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', 0)",
                [],
            )?;
            tx.execute(
                "INSERT INTO story_entities (story_id, entity_id) VALUES \
                 (100, 'product:fortinet/fortios'), (100, 'vendor:fortinet')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let wordpress = instance.send("alice", "/search wordpress").await.unwrap();
    assert_eq!(
        wordpress.matches("👀 about what you watch").count(),
        8,
        "{wordpress}"
    );
    assert!(!wordpress.contains("does not affect"), "{wordpress}");
    let fortinet = instance.send("alice", "/search fortios").await.unwrap();
    assert!(fortinet.contains("👀 about what you watch"), "{fortinet}");
    let other = instance.send("alice", "/search gadget").await.unwrap();
    assert!(other.contains("does not affect your inventory"), "{other}");
}

#[tokio::test]
async fn report_lists_the_latest_published_stories_of_watches_and_a_short_data_line() {
    let instance = Instance::with_admin().await;
    instance.send("alice", "/watch cisco").await.unwrap();
    // Stored in this order, as when a source brings old records it modified recently: the newest
    // by publication is stored first, the old ones after it.
    instance
        .database
        .write(|tx| {
            tx.execute(
                "INSERT INTO stories (id, kind, title, title_priority, severity_level, \
                 published_at, first_seen_at, updated_at, backfill) \
                 VALUES (1, 'vulnerability', 'Cisco flaw of this week', 1, 'high', \
                 '2026-11-25T00:00:00Z', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z', 0)",
                [],
            )?;
            for i in 0..6 {
                tx.execute(
                    &format!(
                        "INSERT INTO stories (id, kind, title, title_priority, severity_level, \
                         published_at, first_seen_at, updated_at, backfill) \
                         VALUES ({}, 'vulnerability', 'Cisco flaw of 201{i}', 1, 'high', \
                         '201{i}-01-01T00:00:00Z', '2026-11-27T00:00:00Z', \
                         '2026-11-27T00:00:00Z', 0)",
                        i + 2
                    ),
                    [],
                )?;
            }
            for story in 1..=7 {
                tx.execute(
                    "INSERT INTO story_entities (story_id, entity_id) VALUES (?1, 'vendor:cisco')",
                    [story],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let report = instance.send("alice", "/report").await.unwrap();
    assert!(report.contains("Cisco flaw of this week"), "{report}");
    assert!(report.contains("Cisco flaw of 2015"), "{report}");
    assert!(
        !report.contains("Cisco flaw of 2010"),
        "oldest left out: {report}"
    );
    let data = report
        .lines()
        .find(|l| l.starts_with("Data: "))
        .unwrap_or_default();
    assert!(!data.is_empty(), "{report}");
    assert!(data.len() < 600, "the data line stays short: {data}");
}
