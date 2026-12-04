# Delivery

Stories that pass a subscriber's rules are queued with a due time computed from that subscriber's
delivery preferences, then sent either one by one or grouped into hourly or daily digests, to the
endpoints selected by routing. Delivery is always preceded by the double check described in
[deduplication.md](deduplication.md).

## Delivery modes

> Status: `Decided`

Subscribers MUST be able to choose how they receive notifications:

- `instant`: one message per story, as soon as it is eligible.
- `hourly`: a digest every hour.
- `daily@HH:MM`: a digest once a day at a subscriber-chosen time.

## Per-severity modes and quiet hours

> Status: `Decided`

- The mode is configured **per severity level** (`critical`, `high`, `medium`, `low`, `unknown`).
  Each level has one mode: `instant`, `hourly`, `daily@HH:MM`, or `off`. `off` discards the level
  entirely: nothing is queued for it.
- The default is `instant` for every level and no quiet hours, so a subscriber who never configured
  delivery receives every notification as soon as it is eligible.
- Times are interpreted in the subscriber's timezone ([subscribers.md](subscribers.md)).
  `hourly` digests are sent at the top of the hour; `daily@HH:MM` digests at that local time, which
  follows daylight saving changes.
- Quiet hours are a window `from`-`to` (`HH:MM`, in the subscriber's timezone) that MAY wrap
  midnight, with an `except` list of severity levels. During quiet hours, non-excepted items are
  postponed until the window ends; excepted levels are unaffected.
- Stories flagged `exploited` are delivered with the `critical` mode (and are excepted from quiet
  hours when `critical` is) regardless of their level.
- Update notices follow the mode of their story's severity.

## Routing and update-notice triggers

> Status: `Proposed`

- Each level can be **routed** to a set of the subscriber's endpoints; the default is the primary
  endpoint. Stories flagged `exploited` use the `critical` routing.
- Each kind of update notice can be switched on or off.

  ```toml
  [delivery]
  timezone = "UTC"
  quiet_hours = { from = "23:00", to = "08:00", except = ["critical"] }

  [delivery.severity]
  critical = { mode = "instant", endpoints = ["primary", "work-email"] }
  high     = { mode = "hourly" }
  medium   = { mode = "daily@09:00" }
  low      = { mode = "off" }
  unknown  = { mode = "daily@09:00" }

  [delivery.updates]
  severity_increase = true
  exploited = true
  exploit_available = true
  fix_available = true
  outage_resolved = false
  breach_expanded = true
  ```

- Endpoints are referenced by their label (see [subscribers.md](subscribers.md)).

## Queue and dispatcher

> Status: `Decided`

- When a story passes the rules for a subscriber, a queue item `(subscriber, story, kind, due_at,
  digest)` is created, unless the mode of its severity is `off`. `due_at` is the next slot of the
  mode at or after the story's `eligible_at` (grace window), moved to the end of the quiet window
  when it falls inside one. `digest` is true for `hourly` and `daily` items.
- If a queued, unsent story escalates, its queue item is re-evaluated: it keeps the earlier of the
  old and new `due_at` and the `digest` flag that belongs to it; it is not duplicated.
- When a subscriber changes its delivery preferences, its queued items are rescheduled to match.
- The dispatcher runs every minute and takes due items. Items that are not digest items are sent
  one message per story. Digest items of a subscriber that are due together are sent as one digest
  message; a digest with no stories left after the double check is never sent. A digest groups its
  stories by severity (most severe first), then by kind, with one line per story (see
  [Message content](#message-content)).

## Dispatcher, ledger, and retries

> Status: `Proposed`

- The dispatcher groups due items per subscriber, runs the double check, renders, sends to every
  routed endpoint, and writes the delivery ledger.
- The ledger is per subscriber; each send to an endpoint is a delivery attempt. Failed attempts are
  retried with backoff per endpoint without re-sending to endpoints that already succeeded. The
  backoff starts at one minute and doubles with each failed attempt, up to one hour. When the
  platform reports that the endpoint is gone, the endpoint is deactivated (see
  [subscribers.md](subscribers.md#subscribers-and-endpoints)) instead of retried.

## Message content

> Status: `Proposed`

Every single-story message includes: severity (with `exploited` and `exploit available` badges),
kind, title, relevance reason (e.g. "you watch PHP", "in your inventory: lodash 4.17.20"),
canonical link, and the number of sources reporting it. The severity line starts with a colored
badge that is the same in every language (🔴 critical, 🟠 high, 🟡 medium, 🟢 low, ⚪ unrated), the
title has its own line, and components are shown by readable name (`@scope/name`, not the
percent-encoded purl). Kind-specific content:

| Kind | Additional content |
|---|---|
| `vulnerability`, `exploit`, `malicious-package` | Matched inventory components with their versions and fixed versions; when each matched entry was last seen in an upload, if long ago; CVSS and EPSS when known. |
| `breach` | Organization, disclosure date, record count, exposed data classes; for `identity` relevance, which watched identity is affected. |
| `attack` | Organization, status, impact. |
| `outage` | Service, status, impact, start time (and resolution time for update notices). |
| `release`, `bug`, `news` | Affected entities and summary. |

A digest (see [Queue and dispatcher](#queue-and-dispatcher)) starts with its number of stories, then
lists them under a heading per severity and, within it, per kind. Each story takes one line: its
title linked to the canonical link, and what makes it relevant (the matched inventory entries or
the watched entities); an update notice is marked as an update. On platforms with buttons, the
first eight stories carry a Details button (see [Inline actions](#inline-actions)). Messages exceeding a platform's size limit are split between blocks, and a single block longer than the limit between words (limits are platform capabilities, see
[platforms.md](platforms.md)).

## Localization (i18n)

> Status: `Decided` (bot messages are localized) / `Proposed` (details)

- All user-facing text (notifications, digests, command replies, buttons, web panel) MUST go
  through the i18n layer. Hard-coded user-facing strings are not allowed.
- Code, logs, docs, and plugin identifiers stay in English.
- Translations use Fluent, in contributable files under `locales/<lang>/`. English is the reference
  locale. Missing keys fall back to English.
- Each subscriber has a language. Default for persons: the platform's reported client language
  when a matching locale exists, otherwise English. Default for teams: English. It can be changed
  with `/language`.
- In translated texts, commands with arguments are written between backticks (`` `/watch <name>` ``);
  the conversation layer shows them as code (see [platforms.md](platforms.md#conversation-layer)).
  Each command has a detailed help text (`help-<command>`) and MAY have localized aliases
  (`alias-<command>`, comma-separated) that are used to suggest it.
- Content coming from sources (titles, summaries) is shown as published, not translated.
- Report files (`/report file`) use the same texts, without emoji. The PDF uses the standard PDF
  fonts (Helvetica) with WinAnsi encoding, so no font file is embedded; characters outside it are
  replaced. A locale whose report texts do not fit WinAnsi (a non-Latin script) needs an embedded
  font first, and a test fails until then.

## Inline actions

> Status: `Proposed`

On platforms with buttons, messages carry actions:

- **Mute story**: no further notices for this story.
- **Mute entity / component**: creates a mute, optionally time-limited.
- **I no longer use this version**: removes the matched entry from the inventory (see
  [inventory.md](inventory.md)).
- **Details**: shows the severity with CVSS and EPSS, every identifier (linked to its public record
  where one exists: GitHub advisories for GHSA, cve.org for CVE), the sources by name, the affected
  packages by readable name with their fixed versions, and related stories.

Mute actions map to `/mutes add` and "I no longer use this version" maps to `/inventory remove`.
On platforms without buttons, the message lists those equivalent commands, and, when the web panel
is enabled, a link to the story in the panel. **Details** has no command equivalent and is offered
only as a button.

The reply to a mute offers its duration and its reversal as buttons: **For 7 days**, **For 30
days** (or **Forever** once limited), and **Undo** (`/mutes remove`). `/mutes` lists each mute with
a remove button.
