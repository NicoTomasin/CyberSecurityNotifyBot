// SPDX-License-Identifier: MIT

//! Story search for `/search` (docs/architecture/platforms.md#command-set).

use cybersecurity_notify_bot_core::delivery::StoryView;
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::search::SearchStore;
use rusqlite::params;

use crate::Database;
use crate::delivery::story_view;

/// `text` with LIKE wildcards escaped by `\`.
fn like_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl SearchStore for Database {
    async fn search_stories(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<StoryView>, StoreError> {
        let query = query.trim().to_string();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        Ok(self
            .read(move |conn| {
                let name = query.to_lowercase();
                // An npm name, scoped or not, and the same name in any ecosystem.
                let npm = cybersecurity_notify_bot_model::npm_purl(&name);
                let any_ecosystem = format!("pkg:%/{}", like_escape(&name));
                let title = format!("%{}%", like_escape(&query));
                let mut stmt = conn.prepare(
                    "SELECT s.id, EXISTS (SELECT 1 FROM story_identifiers i \
                       WHERE i.story_id = s.id AND upper(i.value) = upper(?1)) AS by_id \
                     FROM stories s \
                     WHERE s.compacted = 0 AND ( \
                       s.id IN (SELECT story_id FROM story_identifiers WHERE upper(value) = upper(?1)) \
                       OR s.id IN (SELECT story_id FROM story_affected \
                                   WHERE component = ?2 OR component LIKE ?3 ESCAPE '\\') \
                       OR s.title LIKE ?4 ESCAPE '\\') \
                     ORDER BY by_id DESC, s.updated_at DESC, s.id DESC LIMIT ?5",
                )?;
                let ids = stmt
                    .query_map(params![query, npm, any_ecosystem, title, limit], |r| {
                        r.get::<_, i64>(0)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut views = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(view) = story_view(conn, id)? {
                        views.push(view);
                    }
                }
                Ok(views)
            })
            .await?)
    }
}
