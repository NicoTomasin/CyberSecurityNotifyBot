// SPDX-License-Identifier: MIT

//! Enrichment data: the EPSS table the `first-epss` enricher synchronizes, and the pass that
//! applies it to stories (docs/architecture/plugins.md#enrichers).

use cybersecurity_notify_bot_core::enrichers::{EnrichmentStore, EpssScore, REMATCH_DELTA};
use cybersecurity_notify_bot_core::ports::StoreError;

use crate::Database;

impl EnrichmentStore for Database {
    async fn store_epss(&self, batch: Vec<EpssScore>) -> Result<usize, StoreError> {
        Ok(self
            .write(move |tx| {
                // Unchanged rows are not rewritten: most of the dataset moves little per day.
                let mut stmt = tx.prepare(
                    "INSERT INTO epss_scores (cve, score, percentile) VALUES (?1, ?2, ?3) \
                     ON CONFLICT (cve) DO UPDATE SET score = excluded.score, \
                     percentile = excluded.percentile \
                     WHERE score IS NOT excluded.score OR percentile IS NOT excluded.percentile",
                )?;
                let mut changed = 0;
                for row in &batch {
                    changed +=
                        stmt.execute(rusqlite::params![row.cve, row.score, row.percentile])?;
                }
                Ok(changed)
            })
            .await?)
    }

    async fn apply_epss(&self) -> Result<usize, StoreError> {
        Ok(self
            .write(|tx| {
                // A story with several CVEs takes the highest score. Only stories whose value
                // changed are written; those whose score moved by REMATCH_DELTA or more (or had
                // none) go back to the matcher, unless they are backfilled.
                Ok(tx.execute(
                    "WITH best AS ( \
                         SELECT i.story_id AS id, e.score AS score, e.percentile AS percentile, \
                                ROW_NUMBER() OVER (PARTITION BY i.story_id \
                                                   ORDER BY e.score DESC, e.cve) AS rank \
                         FROM story_identifiers i JOIN epss_scores e ON e.cve = upper(i.value) \
                         WHERE i.kind = 'cve') \
                     UPDATE stories SET epss_score = best.score, \
                         epss_percentile = best.percentile, \
                         needs_match = CASE WHEN stories.backfill = 0 AND ( \
                             stories.epss_score IS NULL \
                             OR abs(stories.epss_score - best.score) >= ?1) \
                             THEN 1 ELSE stories.needs_match END \
                     FROM best \
                     WHERE stories.id = best.id AND best.rank = 1 AND stories.compacted = 0 \
                       AND (stories.epss_score IS NOT best.score \
                            OR stories.epss_percentile IS NOT best.percentile)",
                    [REMATCH_DELTA],
                )?)
            })
            .await?)
    }
}
