-- SPDX-License-Identifier: MIT
-- Why each delivery was relevant, for /history (docs/architecture/data-model.md#delivery-ledger).

-- JSON, as in notification_queue.reason; NULL for rows written before this migration.
ALTER TABLE deliveries ADD COLUMN reason TEXT;

CREATE INDEX deliveries_subscriber_sent ON deliveries (subscriber_id, sent_at);
