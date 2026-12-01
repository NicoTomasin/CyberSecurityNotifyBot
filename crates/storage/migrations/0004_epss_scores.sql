-- SPDX-License-Identifier: MIT
-- The latest EPSS score and percentile per CVE, synchronized daily by the `first-epss` enricher
-- (docs/architecture/plugins.md#enrichers). Local state the enricher answers from; it mirrors an
-- external dataset and can be dropped and re-synchronized.

CREATE TABLE epss_scores (
    cve TEXT PRIMARY KEY,
    score REAL NOT NULL,
    percentile REAL NOT NULL
) STRICT, WITHOUT ROWID;
