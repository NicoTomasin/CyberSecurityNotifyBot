-- SPDX-License-Identifier: MIT
-- Delivery modes per severity and quiet hours (docs/architecture/delivery.md#per-severity-modes-and-quiet-hours).

-- One row per subscriber that changed the defaults; a subscriber without a row receives every
-- notification as soon as it is eligible. Modes are `instant`, `hourly`, `daily@HH:MM`, or `off`.
CREATE TABLE delivery_prefs (
    subscriber_id INTEGER PRIMARY KEY REFERENCES subscribers (id) ON DELETE CASCADE,
    mode_critical TEXT NOT NULL DEFAULT 'instant',
    mode_high TEXT NOT NULL DEFAULT 'instant',
    mode_medium TEXT NOT NULL DEFAULT 'instant',
    mode_low TEXT NOT NULL DEFAULT 'instant',
    mode_unknown TEXT NOT NULL DEFAULT 'instant',
    -- Quiet window as HH:MM in the subscriber's timezone; both NULL when there are no quiet hours.
    quiet_from TEXT,
    quiet_to TEXT,
    -- JSON list of severity levels that ignore the quiet hours.
    quiet_except TEXT NOT NULL DEFAULT '[]',
    CHECK ((quiet_from IS NULL) = (quiet_to IS NULL))
) STRICT;

-- 1 when the item is sent in a digest instead of as a message of its own.
ALTER TABLE notification_queue ADD COLUMN digest INTEGER NOT NULL DEFAULT 0 CHECK (digest IN (0, 1));
