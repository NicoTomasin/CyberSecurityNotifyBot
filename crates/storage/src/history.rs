// SPDX-License-Identifier: MIT

//! The delivery ledger read back for `/history` (docs/architecture/data-model.md#delivery-ledger).

use cybersecurity_notify_bot_core::history::{Delivery, DeliveryKind, HistoryStore};
use cybersecurity_notify_bot_core::matching::Reason;
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::SubscriberId;
use rusqlite::{Connection, OptionalExtension, params};

use crate::delivery::story_view;
use crate::time::from_text;
use crate::{Database, StorageError};

fn corrupt(message: impl std::fmt::Display) -> StorageError {
    StorageError::Corrupt(message.to_string())
}

/// A ledger row: `(id, story_id, kind, sent_at, reason)`.
type Row = (i64, i64, String, String, Option<String>);

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
}

/// The rows as deliveries, skipping stories that no longer exist.
fn deliveries(conn: &Connection, rows: Vec<Row>) -> Result<Vec<Delivery>, StorageError> {
    let mut out = Vec::with_capacity(rows.len());
    for (id, story, kind, sent_at, reason) in rows {
        let Some(view) = story_view(conn, story)? else {
            continue;
        };
        let kind = DeliveryKind::parse(&kind).ok_or_else(|| corrupt(format!("kind {kind}")))?;
        // A reason that no longer parses (an older format) is shown as unknown, not an error.
        let reason = reason.and_then(|text| serde_json::from_str::<Reason>(&text).ok());
        out.push(Delivery {
            id,
            story: view,
            kind,
            sent_at: from_text(&sent_at)?,
            reason,
        });
    }
    Ok(out)
}

const COLUMNS: &str = "SELECT d.id, d.story_id, d.kind, d.sent_at, d.reason FROM deliveries d \
                       JOIN stories s ON s.id = d.story_id";

impl HistoryStore for Database {
    async fn deliveries(
        &self,
        subscriber: SubscriberId,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<Delivery>, usize), StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset = i64::try_from(offset).unwrap_or(i64::MAX);
        Ok(self
            .read(move |conn| {
                let total: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM deliveries d JOIN stories s ON s.id = d.story_id \
                     WHERE d.subscriber_id = ?1",
                    [subscriber.0],
                    |r| r.get(0),
                )?;
                let mut stmt = conn.prepare(&format!(
                    "{COLUMNS} WHERE d.subscriber_id = ?1 ORDER BY d.sent_at DESC, d.id DESC \
                     LIMIT ?2 OFFSET ?3"
                ))?;
                let rows = stmt
                    .query_map(params![subscriber.0, limit, offset], row)?
                    .collect::<Result<Vec<_>, _>>()?;
                let total = usize::try_from(total).unwrap_or_default();
                Ok((deliveries(conn, rows)?, total))
            })
            .await?)
    }

    async fn delivery(
        &self,
        subscriber: SubscriberId,
        id: i64,
    ) -> Result<Option<Delivery>, StoreError> {
        Ok(self
            .read(move |conn| {
                let found = conn
                    .query_row(
                        &format!("{COLUMNS} WHERE d.subscriber_id = ?1 AND d.id = ?2"),
                        params![subscriber.0, id],
                        row,
                    )
                    .optional()?;
                Ok(deliveries(conn, found.into_iter().collect())?
                    .into_iter()
                    .next())
            })
            .await?)
    }

    async fn last_scan(&self, subscriber: SubscriberId) -> Result<Vec<Delivery>, StoreError> {
        Ok(self
            .read(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "{COLUMNS} WHERE d.subscriber_id = ?1 AND d.kind = 'scan' AND d.sent_at = \
                     (SELECT MAX(sent_at) FROM deliveries WHERE subscriber_id = ?1 AND kind = 'scan') \
                     ORDER BY d.id"
                ))?;
                let rows = stmt
                    .query_map([subscriber.0], row)?
                    .collect::<Result<Vec<_>, _>>()?;
                deliveries(conn, rows)
            })
            .await?)
    }

    async fn last_alert(
        &self,
        subscriber: SubscriberId,
    ) -> Result<Option<jiff::Timestamp>, StoreError> {
        Ok(self
            .read(move |conn| {
                let last: Option<String> = conn.query_row(
                    "SELECT MAX(sent_at) FROM deliveries \
                     WHERE subscriber_id = ?1 AND kind IN ('new', 'update')",
                    [subscriber.0],
                    |r| r.get(0),
                )?;
                last.as_deref().map(from_text).transpose()
            })
            .await?)
    }
}
