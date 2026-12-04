// SPDX-License-Identifier: MIT

//! Pending initial scans and their ledger rows (docs/architecture/inventory.md#upload-flow).

use std::collections::BTreeMap;

use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::inventory::ParsedComponent;
use cybersecurity_notify_bot_core::matching::{Reason, Snapshot};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::scan::{ScanHit, ScanStore};
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
use rusqlite::{params, params_from_iter};

use crate::delivery::{recipient, story_view};
use crate::matching::{candidates, story_facts};
use crate::time::to_text;
use crate::{Database, StorageError};

/// Components per `IN (...)` query, below SQLite's parameter limit.
const CHUNK: usize = 500;

fn corrupt(message: impl std::fmt::Display) -> StorageError {
    StorageError::Corrupt(message.to_string())
}

/// The story as a hit for `subscriber`, or `None` when the story is gone or the subscriber is not
/// a candidate of it.
fn scan_hit(
    conn: &rusqlite::Connection,
    story: i64,
    subscriber: SubscriberId,
    now: &str,
) -> Result<Option<ScanHit>, StorageError> {
    let (Some(view), Some(facts)) = (story_view(conn, story)?, story_facts(conn, story)?) else {
        return Ok(None);
    };
    let Some(candidate) = candidates(conn, story, &facts, now)?
        .into_iter()
        .find(|c| c.subscriber == subscriber)
    else {
        return Ok(None);
    };
    Ok(Some(ScanHit {
        view,
        facts,
        candidate,
    }))
}

impl ScanStore for Database {
    async fn add_pending_scans(
        &self,
        subscriber: SubscriberId,
        entries: Vec<ParsedComponent>,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        Ok(self
            .write(move |tx| {
                let now = to_text(now);
                let mut stmt = tx.prepare(
                    "INSERT OR IGNORE INTO pending_scans (subscriber_id, component, version, created_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for entry in &entries {
                    stmt.execute(params![
                        subscriber.0,
                        entry.purl,
                        entry.version.as_deref().unwrap_or(""),
                        now
                    ])?;
                }
                Ok(())
            })
            .await?)
    }

    async fn pending_scans(&self) -> Result<Vec<(SubscriberId, Vec<ParsedComponent>)>, StoreError> {
        Ok(self
            .read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT p.subscriber_id, p.component, p.version FROM pending_scans p \
                     JOIN subscribers s ON s.id = p.subscriber_id WHERE s.active = 1 \
                     ORDER BY p.subscriber_id, p.component, p.version",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                let mut grouped: BTreeMap<i64, Vec<ParsedComponent>> = BTreeMap::new();
                for row in rows {
                    let (subscriber, purl, version) = row?;
                    grouped
                        .entry(subscriber)
                        .or_default()
                        .push(ParsedComponent {
                            purl,
                            version: (!version.is_empty()).then_some(version),
                        });
                }
                Ok(grouped
                    .into_iter()
                    .map(|(s, entries)| (SubscriberId(s), entries))
                    .collect())
            })
            .await?)
    }

    async fn scan_input(
        &self,
        subscriber: SubscriberId,
        components: Vec<String>,
        now: jiff::Timestamp,
    ) -> Result<Vec<ScanHit>, StoreError> {
        let now = to_text(now);
        Ok(self
            .read(move |conn| {
                let mut stories = Vec::new();
                for chunk in components.chunks(CHUNK) {
                    let sql = format!(
                        "SELECT DISTINCT story_id FROM story_affected WHERE component IN ({})",
                        vec!["?"; chunk.len()].join(", ")
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    let rows = stmt.query_map(params_from_iter(chunk), |r| r.get::<_, i64>(0))?;
                    for row in rows {
                        stories.push(row?);
                    }
                }
                stories.sort_unstable();
                stories.dedup();
                let mut hits = Vec::new();
                for story in stories {
                    hits.extend(scan_hit(conn, story, subscriber, &now)?);
                }
                Ok(hits)
            })
            .await?)
    }

    async fn watch_input(
        &self,
        subscriber: SubscriberId,
        limit: usize,
        now: jiff::Timestamp,
    ) -> Result<Vec<ScanHit>, StoreError> {
        let now = to_text(now);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        Ok(self
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    // Newest by publication: a source can bring an old record late (the NVD
                    // sends every CVE modified recently), and it is not news.
                    "SELECT s.id FROM stories s JOIN (SELECT DISTINCT e.story_id \
                     FROM story_entities e JOIN watches w ON w.entity_id = e.entity_id \
                     WHERE w.subscriber_id = ?1) m ON m.story_id = s.id \
                     ORDER BY COALESCE(s.published_at, s.first_seen_at) DESC, s.id DESC \
                     LIMIT ?2",
                )?;
                let stories: Vec<i64> = stmt
                    .query_map(params![subscriber.0, limit], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut hits = Vec::new();
                for story in stories {
                    hits.extend(scan_hit(conn, story, subscriber, &now)?);
                }
                Ok(hits)
            })
            .await?)
    }

    async fn story_input(
        &self,
        subscriber: SubscriberId,
        stories: Vec<StoryId>,
        now: jiff::Timestamp,
    ) -> Result<Vec<ScanHit>, StoreError> {
        let now = to_text(now);
        Ok(self
            .read(move |conn| {
                let mut hits = Vec::new();
                for story in stories {
                    hits.extend(scan_hit(conn, story.0, subscriber, &now)?);
                }
                Ok(hits)
            })
            .await?)
    }

    async fn scan_recipient(
        &self,
        subscriber: SubscriberId,
    ) -> Result<(Option<(i64, EndpointRef)>, String), StoreError> {
        Ok(self.read(move |conn| recipient(conn, subscriber.0)).await?)
    }

    async fn complete_scan(
        &self,
        subscriber: SubscriberId,
        entries: Vec<ParsedComponent>,
        reported: Vec<(StoryId, Snapshot, Reason)>,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        Ok(self
            .write(move |tx| {
                let now = to_text(now);
                for (story, snapshot, reason) in &reported {
                    let delivered: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM deliveries WHERE subscriber_id = ?1 AND story_id = ?2)",
                        params![subscriber.0, story.0],
                        |r| r.get(0),
                    )?;
                    if delivered {
                        continue;
                    }
                    let snapshot = serde_json::to_string(snapshot).map_err(corrupt)?;
                    let reason = serde_json::to_string(reason).map_err(corrupt)?;
                    tx.execute(
                        "INSERT INTO deliveries (subscriber_id, story_id, kind, snapshot, sent_at, reason) \
                         VALUES (?1, ?2, 'scan', ?3, ?4, ?5)",
                        params![subscriber.0, story.0, snapshot, now, reason],
                    )?;
                }
                let mut stmt = tx.prepare(
                    "DELETE FROM pending_scans WHERE subscriber_id = ?1 AND component = ?2 AND version = ?3",
                )?;
                for entry in &entries {
                    stmt.execute(params![
                        subscriber.0,
                        entry.purl,
                        entry.version.as_deref().unwrap_or("")
                    ])?;
                }
                Ok(())
            })
            .await?)
    }
}
