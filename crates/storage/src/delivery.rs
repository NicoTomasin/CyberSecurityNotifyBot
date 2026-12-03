// SPDX-License-Identifier: MIT

//! The queue, the delivery ledger, delivery attempts, and endpoint deactivation.

use cybersecurity_notify_bot_core::correlation::StoryId;
use cybersecurity_notify_bot_core::delivery::{
    DeliveryPrefsStore, DeliveryStore, Prepared, QueueItem, QueueRescheduleStore, StoryView,
};
use cybersecurity_notify_bot_core::matching::{NoticeKind, Reason, Snapshot};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::schedule::{
    DeliveryMode, DeliveryPrefs, LEVELS, QueuedStory, QuietHours, Reschedule, format_time_of_day,
    parse_time_of_day, plan_reschedule,
};
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberId};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};
use rusqlite::{Connection, OptionalExtension, params};

use crate::time::{from_text, to_text};
use crate::{Database, StorageError};

fn corrupt(message: impl std::fmt::Display) -> StorageError {
    StorageError::Corrupt(message.to_string())
}

/// The preferences of a subscriber; the defaults when it has no row.
pub(crate) fn read_prefs(
    conn: &Connection,
    subscriber: i64,
) -> Result<DeliveryPrefs, StorageError> {
    type Row = ([String; 5], Option<String>, Option<String>, String);
    let row: Option<Row> = conn
        .query_row(
            "SELECT mode_critical, mode_high, mode_medium, mode_low, mode_unknown, \
             quiet_from, quiet_to, quiet_except FROM delivery_prefs WHERE subscriber_id = ?1",
            [subscriber],
            |r| {
                Ok((
                    [r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?],
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    let Some((modes, from, to, except)) = row else {
        return Ok(DeliveryPrefs::default());
    };
    let mut prefs = DeliveryPrefs::default();
    for (level, mode) in LEVELS.into_iter().zip(&modes) {
        prefs.set_mode(level, mode.parse::<DeliveryMode>().map_err(corrupt)?);
    }
    if let (Some(from), Some(to)) = (from, to) {
        let names: Vec<String> = serde_json::from_str(&except).map_err(corrupt)?;
        prefs.quiet = Some(QuietHours {
            from: parse_time_of_day(&from).map_err(corrupt)?,
            to: parse_time_of_day(&to).map_err(corrupt)?,
            except: names
                .iter()
                .map(|n| SeverityLevel::parse(n).ok_or_else(|| corrupt(n)))
                .collect::<Result<_, _>>()?,
        });
    }
    Ok(prefs)
}

fn mode_column(level: SeverityLevel) -> &'static str {
    match level {
        SeverityLevel::Critical => "mode_critical",
        SeverityLevel::High => "mode_high",
        SeverityLevel::Medium => "mode_medium",
        SeverityLevel::Low => "mode_low",
        SeverityLevel::Unknown => "mode_unknown",
    }
}

impl DeliveryPrefsStore for Database {
    async fn prefs(&self, subscriber: SubscriberId) -> Result<DeliveryPrefs, StoreError> {
        Ok(self
            .read(move |conn| read_prefs(conn, subscriber.0))
            .await?)
    }

    async fn set_mode(
        &self,
        subscriber: SubscriberId,
        severity: SeverityLevel,
        mode: DeliveryMode,
    ) -> Result<(), StoreError> {
        let column = mode_column(severity);
        Ok(self
            .write(move |tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO delivery_prefs (subscriber_id) VALUES (?1)",
                    [subscriber.0],
                )?;
                // `column` is one of a fixed set of names, never user input.
                tx.execute(
                    &format!("UPDATE delivery_prefs SET {column} = ?2 WHERE subscriber_id = ?1"),
                    params![subscriber.0, mode.to_string()],
                )?;
                Ok(())
            })
            .await?)
    }

    async fn set_quiet(
        &self,
        subscriber: SubscriberId,
        quiet: Option<QuietHours>,
    ) -> Result<(), StoreError> {
        Ok(self
            .write(move |tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO delivery_prefs (subscriber_id) VALUES (?1)",
                    [subscriber.0],
                )?;
                let (from, to, except) = match &quiet {
                    Some(q) => {
                        let names: Vec<&str> = q.except.iter().map(|l| l.as_str()).collect();
                        (
                            Some(format_time_of_day(q.from.0, q.from.1)),
                            Some(format_time_of_day(q.to.0, q.to.1)),
                            serde_json::to_string(&names).map_err(corrupt)?,
                        )
                    }
                    None => (None, None, "[]".to_string()),
                };
                tx.execute(
                    "UPDATE delivery_prefs SET quiet_from = ?2, quiet_to = ?3, quiet_except = ?4 \
                     WHERE subscriber_id = ?1",
                    params![subscriber.0, from, to, except],
                )?;
                Ok(())
            })
            .await?)
    }

    async fn reset(&self, subscriber: SubscriberId) -> Result<(), StoreError> {
        Ok(self
            .write(move |tx| {
                tx.execute(
                    "DELETE FROM delivery_prefs WHERE subscriber_id = ?1",
                    [subscriber.0],
                )?;
                Ok(())
            })
            .await?)
    }
}

impl QueueRescheduleStore for Database {
    async fn reschedule_queue(
        &self,
        subscriber: SubscriberId,
        now: jiff::Timestamp,
    ) -> Result<usize, StoreError> {
        Ok(self
            .write(move |tx| {
                let prefs = read_prefs(tx, subscriber.0)?;
                let timezone: String = tx.query_row(
                    "SELECT timezone FROM subscribers WHERE id = ?1",
                    [subscriber.0],
                    |r| r.get(0),
                )?;
                let zone = jiff::tz::TimeZone::get(&timezone).unwrap_or(jiff::tz::TimeZone::UTC);
                let mut stmt = tx.prepare(
                    "SELECT q.id, s.severity_level, s.exploited, s.eligible_at, s.updated_at, \
                     q.due_at, q.digest FROM notification_queue q \
                     JOIN stories s ON s.id = q.story_id WHERE q.subscriber_id = ?1",
                )?;
                let rows = stmt.query_map([subscriber.0], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, bool>(6)?,
                    ))
                })?;
                let mut items = Vec::new();
                for row in rows {
                    let (id, level, exploited, eligible, updated, due, digest) = row?;
                    items.push(QueuedStory {
                        id,
                        severity: SeverityLevel::parse(&level)
                            .ok_or_else(|| corrupt(format!("level {level}")))?,
                        exploited,
                        eligible_at: from_text(eligible.as_deref().unwrap_or(&updated))?,
                        due_at: from_text(&due)?,
                        digest,
                    });
                }
                drop(stmt);
                let plan = plan_reschedule(&prefs, &items, now, &zone);
                for change in &plan {
                    match change {
                        Reschedule::Delete(id) => {
                            tx.execute("DELETE FROM notification_queue WHERE id = ?1", [id])?;
                        }
                        Reschedule::Move { id, due_at, digest } => {
                            tx.execute(
                                "UPDATE notification_queue SET due_at = ?2, digest = ?3 \
                                 WHERE id = ?1",
                                params![id, to_text(*due_at), digest],
                            )?;
                        }
                    }
                }
                Ok(plan.len())
            })
            .await?)
    }
}

/// Inside a transaction: the double check against the ledger, the ledger row, the attempt, and
/// the removal of the queue item. Returns whether a ledger row was written.
fn complete_item(
    tx: &rusqlite::Transaction<'_>,
    item: &QueueItem,
    snapshot: Snapshot,
    endpoint: i64,
    now: jiff::Timestamp,
) -> Result<bool, StorageError> {
    let now = to_text(now);
    // The double check inside the transaction: a `new` story already in the ledger is not
    // recorded twice.
    let delivered: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM deliveries WHERE subscriber_id = ?1 AND story_id = ?2)",
        params![item.subscriber.0, item.story.0],
        |r| r.get(0),
    )?;
    let record = !(item.kind == NoticeKind::New && delivered);
    if record {
        let snapshot = serde_json::to_string(&snapshot).map_err(corrupt)?;
        let reason = serde_json::to_string(&item.reason).map_err(corrupt)?;
        tx.execute(
            "INSERT INTO deliveries (subscriber_id, story_id, kind, snapshot, sent_at, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                item.subscriber.0,
                item.story.0,
                item.kind.as_str(),
                snapshot,
                now,
                reason
            ],
        )?;
    }
    tx.execute(
        "INSERT INTO delivery_attempts (queue_item_id, endpoint_id, attempt, status, at) \
         VALUES (?1, ?2, ?3, 'sent', ?4)",
        params![item.id, endpoint, item.attempts + 1, now],
    )?;
    tx.execute("DELETE FROM notification_queue WHERE id = ?1", [item.id])?;
    Ok(record)
}

impl DeliveryStore for Database {
    async fn due_items(
        &self,
        now: jiff::Timestamp,
        limit: usize,
    ) -> Result<Vec<QueueItem>, StoreError> {
        let now = to_text(now);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        Ok(self
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT q.id, q.subscriber_id, q.story_id, q.kind, q.reason, q.attempts, q.digest \
                     FROM notification_queue q JOIN subscribers s ON s.id = q.subscriber_id \
                     WHERE q.due_at <= ?1 AND s.active = 1 ORDER BY q.due_at, q.id LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![now, limit], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, u32>(5)?,
                        r.get::<_, bool>(6)?,
                    ))
                })?;
                let mut items = Vec::new();
                for row in rows {
                    let (id, subscriber, story, kind, reason, attempts, digest) = row?;
                    items.push(QueueItem {
                        id,
                        subscriber: SubscriberId(subscriber),
                        story: StoryId(story),
                        kind: if kind == "update" {
                            NoticeKind::Update
                        } else {
                            NoticeKind::New
                        },
                        reason: serde_json::from_str::<Reason>(&reason).map_err(corrupt)?,
                        attempts,
                        digest,
                    });
                }
                Ok(items)
            })
            .await?)
    }

    async fn prepare(&self, item: &QueueItem) -> Result<Option<Prepared>, StoreError> {
        let (story, subscriber) = (item.story.0, item.subscriber.0);
        Ok(self
            .read(move |conn| {
                let Some(view) = story_view(conn, story)? else {
                    return Ok(None);
                };
                let delivered = last_snapshot(conn, subscriber, story)?;
                let (endpoint, language) = recipient(conn, subscriber)?;
                Ok(Some(Prepared {
                    story: view,
                    delivered,
                    endpoint,
                    language,
                }))
            })
            .await?)
    }

    async fn complete(
        &self,
        item: &QueueItem,
        snapshot: Snapshot,
        endpoint: i64,
        now: jiff::Timestamp,
    ) -> Result<bool, StoreError> {
        let item = item.clone();
        Ok(self
            .write(move |tx| complete_item(tx, &item, snapshot, endpoint, now))
            .await?)
    }

    async fn complete_digest(
        &self,
        items: &[(QueueItem, Snapshot)],
        endpoint: i64,
        now: jiff::Timestamp,
    ) -> Result<usize, StoreError> {
        let items = items.to_vec();
        Ok(self
            .write(move |tx| {
                let mut recorded = 0;
                for (item, snapshot) in &items {
                    if complete_item(tx, item, *snapshot, endpoint, now)? {
                        recorded += 1;
                    }
                }
                Ok(recorded)
            })
            .await?)
    }

    async fn retry_later(
        &self,
        item: &QueueItem,
        endpoint: i64,
        error: &str,
        retry_at: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        let (id, attempt, error) = (item.id, item.attempts + 1, error.to_string());
        Ok(self
            .write(move |tx| {
                tx.execute(
                    "UPDATE notification_queue SET attempts = ?2, due_at = ?3 WHERE id = ?1",
                    params![id, attempt, to_text(retry_at)],
                )?;
                tx.execute(
                    "INSERT INTO delivery_attempts (queue_item_id, endpoint_id, attempt, status, error, at) \
                     VALUES (?1, ?2, ?3, 'failed', ?4, ?5)",
                    params![id, endpoint, attempt, error, to_text(now)],
                )?;
                Ok(())
            })
            .await?)
    }

    async fn drop_item(&self, item: &QueueItem) -> Result<(), StoreError> {
        let id = item.id;
        Ok(self
            .write(move |tx| {
                tx.execute("DELETE FROM notification_queue WHERE id = ?1", [id])?;
                Ok(())
            })
            .await?)
    }

    async fn endpoint_gone(&self, endpoint: i64) -> Result<(), StoreError> {
        Ok(self
            .write(move |tx| deactivate_endpoint(tx, endpoint))
            .await?)
    }
}

impl cybersecurity_notify_bot_core::mutes::MuteStore for Database {
    async fn add_mute(
        &self,
        subscriber: SubscriberId,
        scope: &str,
        value: &str,
        until: Option<jiff::Timestamp>,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        let (scope, value) = (scope.to_string(), value.to_string());
        Ok(self
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO mutes (subscriber_id, scope, value, until, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (subscriber_id, scope, value) \
                     DO UPDATE SET until = excluded.until",
                    params![subscriber.0, scope, value, until.map(to_text), to_text(now)],
                )?;
                Ok(())
            })
            .await?)
    }

    async fn mutes(
        &self,
        subscriber: SubscriberId,
        now: jiff::Timestamp,
    ) -> Result<Vec<cybersecurity_notify_bot_core::mutes::MuteEntry>, StoreError> {
        let now = to_text(now);
        Ok(self
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, scope, value, until FROM mutes WHERE subscriber_id = ?1 \
                     AND (until IS NULL OR until > ?2) ORDER BY id",
                )?;
                let rows = stmt.query_map(params![subscriber.0, now], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ))
                })?;
                let mut list = Vec::new();
                for row in rows {
                    let (id, scope, value, until) = row?;
                    list.push(cybersecurity_notify_bot_core::mutes::MuteEntry {
                        id,
                        scope,
                        value,
                        until: until.as_deref().map(crate::time::from_text).transpose()?,
                    });
                }
                Ok(list)
            })
            .await?)
    }

    async fn remove_mute(&self, subscriber: SubscriberId, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .write(move |tx| {
                Ok(tx.execute(
                    "DELETE FROM mutes WHERE subscriber_id = ?1 AND id = ?2",
                    params![subscriber.0, id],
                )? > 0)
            })
            .await?)
    }
}

impl cybersecurity_notify_bot_core::delivery::DetailsStore for Database {
    async fn story_details(
        &self,
        story: StoryId,
    ) -> Result<Option<cybersecurity_notify_bot_core::delivery::StoryDetails>, StoreError> {
        Ok(self
            .read(move |conn| {
                let id: i64 = conn
                    .query_row(
                        "SELECT into_story_id FROM story_merges WHERE from_story_id = ?1",
                        [story.0],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or(story.0);
                let Some(title) = conn
                    .query_row("SELECT title FROM stories WHERE id = ?1", [id], |r| r.get::<_, String>(0))
                    .optional()?
                else {
                    return Ok(None);
                };
                let strings = |sql: &str| -> Result<Vec<String>, StorageError> {
                    let mut stmt = conn.prepare(sql)?;
                    let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
                    Ok(rows.collect::<Result<_, _>>()?)
                };
                let mut stmt = conn
                    .prepare("SELECT component, fixed FROM story_affected WHERE story_id = ?1 ORDER BY component")?;
                let affected = stmt
                    .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .map(|row| {
                        let (component, fixed) = row?;
                        let fixed: Vec<String> = serde_json::from_str(&fixed).map_err(corrupt)?;
                        Ok((component, fixed))
                    })
                    .collect::<Result<Vec<_>, StorageError>>()?;
                let Some(view) = story_view(conn, id)? else {
                    return Ok(None);
                };
                Ok(Some(cybersecurity_notify_bot_core::delivery::StoryDetails {
                    title,
                    view,
                    identifiers: strings(
                        "SELECT kind || ':' || value FROM story_identifiers \
                         WHERE story_id = ?1 AND kind != 'url' ORDER BY kind, value",
                    )?,
                    sources: strings("SELECT DISTINCT source FROM events WHERE story_id = ?1 ORDER BY source")?,
                    affected,
                    related: strings(
                        "SELECT s.title FROM story_relations r JOIN stories s ON s.id = r.related_story_id \
                         WHERE r.story_id = ?1 ORDER BY s.id",
                    )?,
                }))
            })
            .await?)
    }
}

/// A story as shown in notifications and reports.
pub(crate) fn story_view(conn: &Connection, story: i64) -> Result<Option<StoryView>, StorageError> {
    let row = conn
        .query_row(
            "SELECT kind, title, url, severity_level, exploited, exploit_available, \
             fix_available, cvss_version, cvss_score, epss_score, summary \
             FROM stories WHERE id = ?1",
            [story],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, bool>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<f64>>(8)?,
                    r.get::<_, Option<f64>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, title, url, level, exploited, exploit_available, fix, cv, cs, epss, summary)) =
        row
    else {
        return Ok(None);
    };
    let mut stmt = conn
        .prepare("SELECT entity_id FROM story_entities WHERE story_id = ?1 ORDER BY entity_id")?;
    let entities: Vec<String> = stmt
        .query_map([story], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let sources: i64 = conn.query_row(
        "SELECT count(DISTINCT source) FROM events WHERE story_id = ?1",
        [story],
        |r| r.get(0),
    )?;
    Ok(Some(StoryView {
        id: StoryId(story),
        kind: EventKind::parse(&kind).ok_or_else(|| corrupt(&kind))?,
        title,
        url,
        severity: SeverityLevel::parse(&level).ok_or_else(|| corrupt(&level))?,
        exploited,
        exploit_available,
        fix_available: fix,
        cvss: cv.zip(cs),
        epss,
        summary,
        entities,
        sources: usize::try_from(sources).unwrap_or(0),
    }))
}

/// The last snapshot delivered to a subscriber for a story.
fn last_snapshot(
    conn: &Connection,
    subscriber: i64,
    story: i64,
) -> Result<Option<Snapshot>, StorageError> {
    let delivered: Option<String> = conn
        .query_row(
            "SELECT snapshot FROM deliveries WHERE subscriber_id = ?1 AND story_id = ?2 \
             ORDER BY id DESC LIMIT 1",
            params![subscriber, story],
            |r| r.get(0),
        )
        .optional()?;
    delivered
        .map(|s| serde_json::from_str::<Snapshot>(&s))
        .transpose()
        .map_err(corrupt)
}

/// The endpoint notifications go to (the primary active one, else the oldest active one) and the
/// subscriber's language.
pub(crate) fn recipient(
    conn: &Connection,
    subscriber: i64,
) -> Result<(Option<(i64, EndpointRef)>, String), StorageError> {
    let endpoint = conn
        .query_row(
            "SELECT id, platform, address FROM endpoints \
             WHERE subscriber_id = ?1 AND active = 1 ORDER BY is_primary DESC, id LIMIT 1",
            [subscriber],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    EndpointRef {
                        platform: r.get(1)?,
                        address: r.get(2)?,
                    },
                ))
            },
        )
        .optional()?;
    let language: String = conn.query_row(
        "SELECT language FROM subscribers WHERE id = ?1",
        [subscriber],
        |r| r.get(0),
    )?;
    Ok((endpoint, language))
}

/// Deactivates an endpoint; a subscriber left without active endpoints is deactivated and its
/// queue dropped (docs/architecture/subscribers.md#subscribers-and-endpoints).
pub(crate) fn deactivate_endpoint(conn: &Connection, endpoint: i64) -> Result<(), StorageError> {
    conn.execute("UPDATE endpoints SET active = 0 WHERE id = ?1", [endpoint])?;
    let subscriber: i64 = conn.query_row(
        "SELECT subscriber_id FROM endpoints WHERE id = ?1",
        [endpoint],
        |r| r.get(0),
    )?;
    let active: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM endpoints WHERE subscriber_id = ?1 AND active = 1)",
        [subscriber],
        |r| r.get(0),
    )?;
    if !active {
        conn.execute(
            "UPDATE subscribers SET active = 0 WHERE id = ?1",
            [subscriber],
        )?;
        conn.execute(
            "DELETE FROM notification_queue WHERE subscriber_id = ?1",
            [subscriber],
        )?;
    }
    Ok(())
}
