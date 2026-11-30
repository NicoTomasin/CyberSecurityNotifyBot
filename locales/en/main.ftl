# SPDX-License-Identifier: AGPL-3.0-or-later
# English: the reference locale (docs/architecture/delivery.md#localization-i18n).

language-name = English

## Command descriptions shown by /help

command-start = Join this instance with a code
command-help = List the commands you can use
command-about = License, version, and source code
command-upload = How to send a manifest or lock file
command-inventory = Browse, add, or remove inventory entries
command-report = Check now everything known to affect you
command-watch = Watch a technology
command-unwatch = Stop watching something
command-watching = See and change what you watch
command-rules = Show your rules and set a minimum severity
command-language = Show or change the bot language
command-invite = Create an invite code for a person (admins)
command-subscribers = List subscribers (admins)
command-remove = Remove a subscriber and their data (admins)

## Buttons

button-upload = 📤 Upload a file
button-inventory = 📦 Inventory
button-report = 📋 Report
button-watching = 👀 Watching
button-rules = ⚙️ Rules
button-mutes = 🔕 Mutes
button-full-report = 📋 Full report
button-done = ✓ Done
button-cancel = Cancel
button-remove-entries = ✕ Remove entries
button-clear = 🗑 Clear all
button-clear-confirm = 🗑 Yes, clear everything
button-undo = ↩ Undo
button-mute-7d = For 7 days
button-mute-30d = For 30 days
button-mute-forever = Forever
button-severity-off = Off
button-rules-reset = ↺ Reset to defaults
button-watch-more = ➕ Watch more
button-browse-catalog = 📚 Browse the catalog

## /start

start-admin = You are now the admin of this instance.
start-member = Welcome! You joined this instance.
start-already-registered = You are already registered. Send /help to see the commands.
onboarding =
    What this bot stores about you: your chat ID on this platform, your language, what you watch, and the inventory you upload or add, reduced to component names and versions. Uploaded files are never stored, and the inventory is not grouped by project.
    The operator of this instance can read that data. Start by sending a lock file, or send /help.

## /help

help-header = Commands you can use:
help-line = /{ $command } — { $description }

## /about

about-version = Version: { $version }
about-license = License: { $license }
about-source = Source code: { $url }

## /upload and uploads

upload-prompt = Send one of these files in this chat: { $files }. It is read once and never stored; only component names and versions are kept.
upload-choose-header = 📦 { $total } packages found
upload-choose-body = { $direct ->
    [one] One of them is a direct dependency of your project; the rest are dependencies of dependencies.
   *[other] { $direct } of them are direct dependencies of your project; the rest are dependencies of dependencies.
} Vulnerabilities often hide in the latter, so adding all of them is recommended. What do you want to add?
upload-choose-all = ✓ All { $total } (recommended)
upload-choose-direct = Direct only ({ $direct })
upload-choose-cancel = Cancel
upload-cancelled = Upload cancelled; nothing was added.
upload-expired = That upload is no longer waiting; nothing was added. Send the file again.
upload-done = ✅ Inventory updated: { $added } new, { $refreshed } already known.
upload-technologies = Technologies detected, now watched: { $technologies }.
upload-scan-soon = Checking them against known vulnerabilities; the report follows shortly.
upload-unsupported = I cannot read { $file }. Supported files: { $files }.
upload-too-large = The file is larger than { $limit } MB.
upload-too-many = The file lists more than { $limit } components.
upload-timeout = Reading the file took too long. Try a smaller file.
upload-malformed = { $file } could not be read; it does not look like a valid file of its kind.
upload-bun-binary = Bun’s binary lockfile (bun.lockb) is not supported. Bun 1.2 and later write the text lockfile bun.lock; with older versions run “bun install --save-text-lockfile”. Then send bun.lock.

## /inventory

inventory-empty = Your inventory is empty. Send a lock file or use /inventory add <purl> <version>.
inventory-header = 📦 { $count ->
    [one] Inventory · one entry
   *[other] Inventory · { $count } entries
}
inventory-no-version = (no version)
inventory-more = …and { $count } more.
inventory-usage = Find entries with /inventory find <name>. Add with /inventory add <purl> [version].
inventory-edit-hint = Tap an entry to remove it.
inventory-find-header = { $count ->
    [one] One entry matches “{ $query }”. Tap it to remove it:
   *[other] { $count } entries match “{ $query }”. Tap one to remove it:
}
inventory-find-none = No entry matches “{ $query }”.
inventory-removed-entry = Removed { $entry }.
inventory-entry-gone = That entry was already removed.
inventory-clear-confirm = Remove all { $count } entries from your inventory? You will stop getting alerts about them until you upload your files again.
inventory-added = Added { $component } { $version }.
inventory-invalid = “{ $component }” is not a package URL such as pkg:npm/lodash.
inventory-removed = { $count ->
    [0] Nothing matched; no entry was removed.
    [one] Removed one entry.
   *[other] Removed { $count } entries.
}
inventory-cleared = Your inventory was cleared ({ $count } entries removed).

## /report

report-header = 📋 Report · { $entries ->
    [one] one inventory entry checked
   *[other] { $entries } inventory entries checked
}
report-none = No known vulnerability affects your inventory with your current rules.
report-count = { $count ->
    [one] One known issue affects your inventory:
   *[other] { $count } known issues affect your inventory:
}
report-held-back = { $count ->
    [one] One more is held back by your rules, minimum severity, or mutes.
   *[other] { $count } more are held back by your rules, minimum severity, or mutes.
}
report-watched = Latest for what you watch:
report-sources = Data: { $sources }
report-source-ok = ✅ { $name } ({ $time })
report-source-syncing = ⏳ { $name } (first synchronization)
report-source-failing = ⚠️ { $name } (failing; see /status)
report-hint = Tap a number to see that notification as it would be sent. This report ignores what you were already sent and records nothing.
report-hint-empty = This report ignores what you were already sent and records nothing.
report-usage = Use /report, /report page <number>, or /report show <story>.
report-preview = 👁 Preview from /report:
count-critical = { $count } critical
count-high = { $count } high
count-medium = { $count } medium
count-low = { $count } low
count-unknown = { $count } unrated

## /watch, /unwatch, /watching

watch-added = You now watch { $name }.
watch-already = You already watch { $name }.
watch-usage = Tap a technology to watch it, or send /watch <name>, for example /watch Node.js.
watch-all = You already watch everything in the catalog.
watch-unknown = “{ $query }” is not in the catalog.
watch-unknown-suggest = “{ $query }” is not in the catalog. Did you mean:
unwatch-removed = You no longer watch { $name }.
unwatch-not-watched = You do not watch { $name }.
watching-none = You do not watch anything yet.
watching-header = 👀 { $count ->
    [one] You watch one thing:
   *[other] You watch { $count } things:
}
watching-line = { $name }{ $origin ->
    [derived] {" "}· from your uploads
   *[manual] {""}
}
watching-hint = Tap ✕ to stop watching something.

## /rules

rules-header = ⚙️ Your rules, in order; the first that matches decides:
rules-header-default = ⚙️ Your rules (the defaults), in order; the first that matches decides:
rule-notify = Notify when { $conditions }.
rule-notify-min = Notify when { $conditions }, if { $level } or higher.
rule-ignore = Ignore when { $conditions }.
rules-min-severity = Minimum severity: { $level }. Exploited vulnerabilities are always notified.
rules-min-severity-none = No minimum severity is set.
rules-usage = Choose a minimum severity below, or use /rules severity <level> and /rules reset.
rules-severity-set = Minimum severity set to { $level }. Exploited vulnerabilities are still notified.
rules-severity-off = Minimum severity removed.
rules-severity-invalid = “{ $level }” is not a level. Use critical, high, medium, low, or off.
rules-reset = Your rules were reset to the defaults.
level-critical = critical
level-high = high
level-medium = medium
level-low = low
level-unknown = unrated
cond-exploited = it is known to be exploited
cond-exploit-available = a public exploit exists
cond-kind = it is reported as { $kinds }
cond-entity = it concerns { $name }
cond-component = it affects { $name }
cond-source = it comes from { $sources }
cond-epss = its EPSS is at least { $epss }
cond-any = anything happens
cond-and = {" "}and{" "}
cond-or = {" "}or{" "}
relevance-identity = a watched identity appears
relevance-exact-version = a version in your inventory is affected
relevance-component = a package in your inventory may be affected (version unknown)
relevance-product = it affects a product you watch
relevance-organization = it concerns an organization you watch
relevance-technology = it concerns a technology you watch

## /language

language-current = Current language: { $language }. Available: { $available }.
language-usage = Tap a language, or use /language <code>, for example /language es.
language-changed = Language changed to { $language }.
language-unknown = “{ $code }” is not an available language. Available: { $available }.

## /invite

invite-created = Invite code: { $code }
invite-instructions = The person sends /start { $code } to this bot in a private chat. The code works once and expires on { $expires }.

## /subscribers

subscribers-header = { $count ->
    [one] One subscriber:
   *[other] { $count } subscribers:
}
subscribers-line = #{ $id } · { $role } · { $language } · since { $since }{ $active ->
    [no] {" "}· inactive
   *[yes] {""}
}
role-admin = admin
role-member = member

## /remove

remove-usage = Usage: /remove <subscriber number>, as listed by /subscribers.
remove-done = Subscriber #{ $id } and their data were removed.
remove-not-found = There is no subscriber #{ $id }.
remove-self = You cannot remove yourself.

## Errors

error-permission-denied = Only admins can use /{ $command }.
error-unknown-command = Unknown command. Send /help to see the commands.
error-internal = Something went wrong. Please try again later.

## Notifications

severity-critical = CRITICAL
severity-high = HIGH
severity-medium = MEDIUM
severity-low = LOW
severity-unknown = UNKNOWN SEVERITY
kind-vulnerability = Vulnerability
kind-exploit = Exploit
kind-malicious-package = Malicious package
kind-release = Security release
kind-bug = Critical bug
kind-breach = Breach
kind-attack = Attack
kind-outage = Outage
kind-news = News
notice-header = { $badge } { $severity } · { $kind }
notice-update-header = 🔄 Update · { $badge } { $severity } · { $kind }
notice-exploited = 🔥 Known to be exploited.
notice-exploit-available = 💣 A public exploit is available.
change-severity = Severity raised to { $severity }.
change-exploited = It is now known to be exploited.
change-exploit-available = A public exploit is now available.
change-fix-available = A fix is now available.
reason-version-fixed = 📦 In your inventory: { $component } { $version } → update to { $fixed }.
reason-version = 📦 In your inventory: { $component } { $version } (no fix yet).
reason-component = 📦 In your inventory: { $component } (version unknown).
reason-watch = 👀 You watch { $name }.
field-cvss = CVSS
field-epss = EPSS
notice-sources = { $count ->
    [one] Reported by one source
   *[other] Reported by { $count } sources
}
notice-link = Advisory
action-mute-story = 🔕 Mute this
action-mute-component = 🔕 Mute { $component }
action-no-longer-used = ✕ I don’t use { $component } { $version }
action-mute-entity = 🔕 Mute { $name }

## /mutes

command-mutes = See, add, and remove mutes
mutes-none = You have no mutes.
mutes-header = 🔕 Your mutes (tap one to remove it):
mutes-line = { $mute }
mutes-line-until = { $mute } until { $until }
mutes-usage = Use /mutes add story <id>, entity <id>, component <purl>, or version <purl@version>, with an optional duration such as 7d; /mutes remove <number>.
mutes-added = 🔕 Muted { $mute }.
mutes-added-until = 🔕 Muted { $mute } until { $until }.
mutes-invalid = That mute is not valid.
mutes-removed = Mute #{ $id } removed.
mutes-not-found = There is no mute #{ $id }.
mute-scope-story = story #{ $value }
mute-scope-entity = { $value }
mute-scope-component = { $value } (every version)
mute-scope-version = { $value }
action-details = ℹ️ Details
details-gone = That story is no longer available.
details-identifiers = Identifiers: { $ids }
details-sources = Sources: { $sources }
details-affected = Affected: { $component } (fixed in { $fixed })
details-affected-unfixed = Affected: { $component } (no fix yet)
details-related = Related: { $title }

## Initial scan

upload-scan-deferred = Vulnerability data is still synchronizing for the first time. The initial scan report will follow when it completes.
scan-none = 🔎 Initial scan of { $entries ->
    [one] one entry
   *[other] { $entries } entries
}: no known issues that were not already reported to you.
scan-header = 🔎 Initial scan of { $entries ->
    [one] one entry
   *[other] { $entries } entries
}: { $count ->
    [one] one known issue not reported to you before
   *[other] { $count } known issues not reported to you before
}
scan-more = …and { $count } more in the full report.
scan-entry-fixed = { $component } { $version } → { $fixed }
scan-entry = { $component } { $version } (no fix yet)
scan-entry-unknown = { $component } (version unknown)

## /status

command-status = Source health and instance counters
status-header = Instance status
status-version = Version { $version }, with the content embedded in the binary.
status-stats = Subscribers: { $subscribers } · Stories: { $stories } · Events: { $events } · Queued notifications: { $queued } · Pending scans: { $scans }
status-sources = Sources:
status-never = never
status-source-disabled = { $name }: disabled
status-source-first-sync = { $name }: first synchronization pending or in progress
status-source-healthy = { $name }: last success { $success } · { $items } items
status-source-failing = { $name }: { $failures } failed runs in a row, last at { $failed }: { $error } · last success { $success } · { $items } items
alert-source-failing = Source { $name } failed { $failures } times in a row. Last error: { $error }. It keeps retrying with backoff; send /status for details.
