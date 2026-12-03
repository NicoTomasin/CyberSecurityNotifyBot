# SPDX-License-Identifier: MIT
# English: the reference locale (docs/architecture/delivery.md#localization-i18n).

language-name = English

## Command descriptions shown by /help

command-start = Join this instance with a code, or open the main menu
command-help = What each command does and how to use it
command-about = Version, license, and source code
command-upload = Send a lock file or package.json to fill your inventory
command-inventory = The packages checked for you: browse, find, add, remove
command-report = What affects you right now, and how to fix it
command-watch = Get news about a technology, vendor, or company, such as Node.js or Cisco
command-unwatch = Stop getting news about something you watch
command-watching = What you get news about
command-rules = Choose which alerts reach you (minimum severity)
command-delivery = Choose when each severity reaches you: right away, as a digest, or never
command-language = Change the bot language
command-invite = Invite a person to this instance (admins)
command-subscribers = Who uses this instance (admins)
command-remove = Remove a person and their data (admins)

## Buttons

button-upload = 📤 Upload a file
button-inventory = 📦 Inventory
button-report = 📋 Report
button-watching = 👀 Watching
button-rules = 🔔 Alerts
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
button-delivery-instant = right away
button-delivery-hourly = hourly
button-delivery-daily = daily 09:00
button-delivery-off = off
button-delivery-quiet-on = 🌙 Quiet 23:00-08:00 (except critical)
button-delivery-quiet-off = 🌙 Remove quiet hours
button-rules-reset = ↺ Back to the defaults
button-watch-more = ➕ Watch more
button-browse-catalog = 📚 Browse the catalog
button-help = ❓ Help
button-menu = 🏠 Menu
button-run = ▶ /{ $command }
button-all-commands = ◀ All commands

## /start

start-admin = You are now the admin of this instance.
start-member = Welcome! You joined this instance.
start-home = Tap a button, or send /help to see every command.
onboarding =
    What this bot stores about you: your chat ID on this platform, your language, what you watch, and the inventory you upload or add, reduced to component names and versions. Uploaded files are never stored, and the inventory is not grouped by project.
    The operator of this instance can read that data. Start by sending a lock file, or send /help.

## /help

help-header = ❓ Help
help-intro = Tap a command below to learn how to use it, or send `/help <command>`.
help-line = /{ $command } — { $description }
help-group-stack = 📦 Your inventory
help-group-alerts = 🔔 Alerts
help-group-watching = 👀 Watching
help-group-bot = ⚙️ This bot
help-group-admin = 🛡 Admins
help-unknown-topic = There is no command called “{ $topic }”.
help-detail-header = ℹ️ /{ $command } — { $description }

# Detailed help per command (`help-<command>`). Each line is a paragraph; commands with arguments
# go between backticks so they are shown as code.
help-help =
    /help lists the commands by topic. Tap one, or send `/help <command>`, to read how it works.
    You can also send a word such as `/help alerts`; the closest command is shown.
help-about =
    Shows the running version, the license (MIT), and where to get the source code of this instance.
help-upload =
    Send a file in this chat to fill your inventory: package.json, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, bun.lock, requirements.txt, poetry.lock, Pipfile.lock, uv.lock, Cargo.lock, go.mod, go.sum, Gemfile.lock, composer.lock, pom.xml, gradle.lockfile, or packages.lock.json.
    The file is read once and never stored; only package names and versions are kept.
    Lock files list the packages you install directly and the ones they pull in; the bot asks whether to add all of them (recommended) or only the direct ones.
    A few minutes later you get a first report with the known vulnerabilities that affect those versions. After that, new ones arrive as alerts.
help-inventory =
    Your inventory is the list of packages and versions the bot checks for you. It fills up when you send a file, and nothing is removed automatically.
    /inventory shows it page by page; “✕ Remove entries” turns each entry into a remove button.
    “🔎 Find” and `/inventory find <name>` find entries, for example `/inventory find lodash`; the results have pages and their own remove mode.
    “➕ Add” and `/inventory add <package> <version>` add one by hand, for example `/inventory add lodash 4.17.21` or `/inventory add @babel/core@7.24.0`. The new entry is checked right away, like a file.
    `/inventory remove <package>` removes every version of a package; `/inventory clear` empties the inventory after asking.
    Alerts also have a “✕ I don’t use …” button that removes that version.
help-report =
    /report checks right now everything known to affect you: vulnerabilities in your inventory, most severe first, and the latest news about what you watch.
    Each line says which version you have and which version fixes it. Tap a number to see that alert as it would arrive.
    It also says how many problems your filter, rules, and mutes hold back; “🙈 Held back” (`/report held`) lists them with the reason.
    “📥 PDF” and “📥 Markdown” (`/report file pdf`, `/report file md`) send the whole report as a file, to keep or share.
    The report does not mark anything as sent, so you can run it as often as you like.
help-watch =
    Watching brings you what concerns it, even without a file: security releases, vulnerabilities, and news about a technology (`/watch Node.js`) or a vendor and its products (`/watch Cisco`), and breaches, attacks, and outages at a company or service (`/watch org adobe.com`, or `/watch org Adobe`).
    /watch shows the catalog; tap one to watch it, or send `/watch <name>`. Anything that is not in the catalog can still be watched as an organization with `/watch org <name or domain>`.
    Technologies found in your files are watched automatically.
help-unwatch =
    `/unwatch <name>` stops what you get about a technology, vendor, or organization, for example `/unwatch Bun` or `/unwatch org adobe.com`. You can also tap ✕ in /watching.
help-watching =
    /watching lists what you watch, page by page. “from your files” marks the ones found in an upload.
    Tap ✕ to stop watching one, or “➕ Watch more” to open the catalog.
help-rules =
    /rules decides which alerts reach you. Every alert has a severity: 🔴 critical, 🟠 high, 🟡 medium, 🟢 low, ⚪ unrated.
    Each line says what an alert is about and from which severity it reaches you. By default: vulnerabilities known to be exploited, always; a version you use is affected, from medium; a package you use whose version is unknown, from high; news about something you watch, always; security alerts about a vendor or product you watch, from medium; about a technology you watch, from high; a breach or attack at an organization you watch, from medium; an outage there, from high.
    `/rules kind news off` turns a kind of alert off (news, breach, attack, outage, and others) and `/rules kind news on` turns it back on.
    The filter applies on top of those lines, except to exploited vulnerabilities: “All”, “🟡 Medium and up”, “🟠 High and up”, or “🔴 Critical only”. By command: `/rules severity high`, `/rules severity off`.
    After a change, the reply says how many of today’s issues would reach you. `/rules reset` goes back to the defaults.
help-delivery =
    /delivery chooses how each severity reaches you: 🔴 critical, 🟠 high, 🟡 medium, 🟢 low, ⚪ unrated. Every level is one of four modes: right away, an hourly digest, a daily digest at a time you choose, or off (nothing about that level is sent). By default every level arrives right away.
    Digests group the alerts by severity and kind in one message. Times are in your time zone (/timezone). Exploited vulnerabilities follow the critical mode, whatever their severity.
    Tap a mode, or by command: `/delivery medium daily 09:00`, `/delivery low hourly`, `/delivery high instant`, `/delivery low off`.
    Quiet hours hold back alerts until the window ends, except the levels you list: `/delivery quiet 23:00-08:00 except critical,high`. `/delivery quiet off` removes them and `/delivery reset` goes back to the defaults.
    After a change, alerts already waiting are rescheduled to match.
help-mutes =
    A mute silences alerts you do not want: one alert, a package, a version, or a technology, for 7 days, 30 days, or forever.
    Mutes are created with the 🔕 buttons on each alert, and their reply lets you choose the duration or undo.
    /mutes lists them; tap ✕ to remove one. By command: `/mutes add component pkg:npm/lodash 30d`, `/mutes remove <number>`.
help-language =
    /language shows the available languages as buttons. You can also send `/language es` or `/language en`.
    News and advisory titles stay in the language they were published in.
help-invite =
    /invite creates a code for one person. They send `/start <code>` to this bot in a private chat. The code works once and expires after seven days.
help-subscribers =
    /subscribers lists who uses this instance: number, role, language, date joined, and whether the bot can still reach them.
    Tap ✕ next to a number to remove that person and their data; the bot asks first.
help-remove =
    `/remove <number>` removes a person and all their data (inventory, watches, settings). The number is the one shown by /subscribers. You cannot remove yourself.
help-status =
    /status shows the version, counters (subscribers, stories, queued alerts, pending scans), and the health of each data source: when it last worked and why it fails, if it does.
    Admins also get an alert when a source fails several times in a row.

# Words people may type for a command, comma-separated (`alias-<command>`), used to suggest it.
alias-help = commands, menu
alias-upload = file, lockfile, send
alias-inventory = packages, dependencies, entries
alias-report = vulnerabilities, check, scan
alias-watch = follow, subscribe
alias-unwatch = unfollow, unsubscribe
alias-watching = watches, technologies, following
alias-rules = alerts, severity, filter, settings
alias-delivery = digest, schedule, quiet, hours, hourly, daily, instant
alias-mutes = mute, silence, unmute
alias-language = lang
alias-about = version, license, source
alias-invite = code
alias-subscribers = users, members
alias-status = health, sources

## Plain text

plain-text-hint = I answer commands and files. Tap a button below, send a lock file, or send /help.
plain-text-suggest = “{ $text }” is not a command. Did you mean:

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
upload-bun-binary = Bun’s binary lockfile (bun.lockb) is not supported. Bun 1.2 and later write the text lockfile bun.lock; with older versions run `bun install --save-text-lockfile`. Then send bun.lock.

## /inventory

inventory-empty = Your inventory is empty. Send a lock file or package.json here, or tap ➕ Add to type a package.
inventory-header = 📦 { $count ->
    [one] Inventory · one entry
   *[other] Inventory · { $count } entries
}
inventory-no-version = (no version)
inventory-more = …and { $count } more.
inventory-usage = Tap 🔎 Find to search or ➕ Add to add a package; `/help inventory` explains the rest.
inventory-edit-hint = Tap an entry to remove it.
inventory-find-header = { $count ->
    [one] One entry matches “{ $query }”:
   *[other] { $count } entries match “{ $query }”:
}
inventory-find-none = No entry matches “{ $query }”.
inventory-removed-entry = Removed { $entry }.
inventory-entry-gone = That entry was already removed.
inventory-clear-confirm = Remove all { $count } entries from your inventory? You will stop getting alerts about them until you upload your files again.
inventory-added = Added { $component } { $version }. I’ll check it now and tell you if a known vulnerability affects it.
inventory-invalid = I could not read “{ $component }” as a package. Write its name and version, for example `lodash 4.17.21` or `@babel/core@7.24.0`.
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
    [one] One more affects your inventory but is held back by your filter, rules, or mutes.
   *[other] { $count } more affect your inventory but are held back by your filter, rules, or mutes.
}
report-watched = Latest for what you watch:
report-sources = Data: { $sources }
report-sources-current = ✅ { $count ->
    [one] 1 source current
   *[other] { $count } sources current
  } (oldest update { $time })
report-sources-syncing = ⏳ first synchronization: { $names }
report-sources-failing = ⚠️ failing: { $names }
report-sources-more = and { $count } more
report-hint = Tap a number to see that alert as it would arrive. Running the report does not mark anything as sent.
report-hint-empty = Running the report does not mark anything as sent.
report-usage = Send /report to check what affects you; `/help report` explains the rest.
report-preview = 👁 Preview from /report:
count-critical = { $count } critical
count-high = { $count } high
count-medium = { $count } medium
count-low = { $count } low
count-unknown = { $count } unrated

## /watch, /unwatch, /watching

watch-added = You now watch { $name }.
watch-already = You already watch { $name }.
watch-usage = Tap one to watch it, or send `/watch <name>`, for example `/watch Node.js` or `/watch Cisco`. For a company or service, send `/watch org <name or domain>`.
watch-all = You already watch everything in the catalog.
watch-unknown = “{ $query }” is not in the catalog. If it is a company or service, send `/watch org <name or domain>`.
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

rules-header = 🔔 Which alerts reach you (your own rules; the first line that fits decides):
rules-header-default = 🔔 Which alerts reach you:
rules-usage = Choose a filter with the buttons below. `/help rules` explains how this works.
rules-severity-set = ✅ Saved.
rules-severity-off = ✅ Saved: no minimum severity.
rules-severity-invalid = “{ $level }” is not a level. Use critical, high, medium, low, or off, for example `/rules severity high`.
rules-reset = ✅ Back to the default settings.
rules-kind-on = ✅ { $kind } alerts are on.
rules-kind-off = ✅ { $kind } alerts are off.
rules-kind-invalid = “{ $kind }” is not a kind of alert. Use news, breach, attack, outage, vulnerability, exploit, malicious-package, release, or bug, for example `/rules kind news off`.
button-kind-on = ✓ { $kind }
button-kind-off = ✗ { $kind }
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
language-usage = Tap a language, or send `/language <code>`, for example `/language es`.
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

remove-usage = Send `/remove <number>`, with the number shown by /subscribers.
remove-done = Subscriber #{ $id } and their data were removed.
remove-not-found = There is no subscriber #{ $id }.
remove-self = You cannot remove yourself.

## Errors

error-permission-denied = Only admins can use /{ $command }.
error-unknown-command = There is no command /{ $command }. Send /help to see them all.
error-unknown-command-suggest = There is no command /{ $command }. Did you mean:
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
digest-header = Digest: { $count ->
    [one] one story
   *[other] { $count } stories
}
digest-severity = { $badge } { $severity } ({ $count })
digest-update-mark = 🔄 Update
digest-hint = Tap a number to see that story in detail.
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
reason-organization = 🏢 It concerns { $name }, an organization you watch.
field-cvss = CVSS
field-epss = EPSS
notice-sources = { $count ->
    [one] Reported by one source
   *[other] Reported by { $count } sources
}
notice-link = Advisory
notice-link-report = Report
action-mute-story = 🔕 Mute this
action-mute-component = 🔕 Mute { $component }
action-no-longer-used = ✕ I don’t use { $component } { $version }
action-mute-entity = 🔕 Mute { $name }

## /mutes

command-mutes = Alerts you silenced, and how to undo them
mutes-none = You have not muted anything. To mute, tap 🔕 on an alert: you can mute that alert, a package, or a technology, for 7 days, 30 days, or forever.
mutes-header = 🔕 Your mutes (tap one to remove it):
mutes-line = { $mute }
mutes-line-until = { $mute } until { $until }
mutes-usage = Tap ✕ to unmute. Mutes are created with the 🔕 buttons on alerts; `/help mutes` lists the commands.
mutes-added = 🔕 Muted { $mute }.
mutes-added-until = 🔕 Muted { $mute } until { $until }.
mutes-invalid = That mute is not valid.
mutes-removed = Mute #{ $id } removed.
mutes-not-found = There is no mute #{ $id }.
mute-scope-story = “{ $value }”
mute-scope-entity = { $value }
mute-scope-component = { $value } (every version)
mute-scope-version = { $value }
action-details = ℹ️ Details
details-gone = That story is no longer available.
details-identifiers = Identifiers:{" "}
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

command-status = Source health and instance counters (admins)
status-header = Instance status
status-version = Version { $version }, with the content embedded in the binary.
status-stats = Subscribers: { $subscribers } · Stories: { $stories } · Events: { $events } · Queued notifications: { $queued } · Pending scans: { $scans }
status-sources = Sources:
status-never = never
status-source-disabled = { $name }: disabled
status-source-missing-secret = { $name }: not running, missing secret { $secret }
status-source-first-sync = { $name }: first synchronization pending or in progress
status-source-healthy = { $name }: last success { $success } · { $items } items
status-source-failing = { $name }: { $failures } failed runs in a row, last at { $failed }: { $error } · last success { $success } · { $items } items
alert-source-failing = Source { $name } failed { $failures } times in a row. Last error: { $error }. It keeps retrying with backoff; send /status for details.

## Home (/start from a subscriber)

home-header = 🏠 Your summary
home-summary = 📦 { $entries ->
    [one] one package
   *[other] { $entries } packages
} · 👀 { $watches ->
    [one] one watch
   *[other] { $watches } watches
} · 🔕 { $mutes ->
    [0] no mutes
    [one] one mute
   *[other] { $mutes } mutes
} · Filter: { $filter }

## Prompts (a typed answer)

ask-inventory-add = Send the package and its version, for example `lodash 4.17.21` or `@babel/core@7.24.0`.
ask-inventory-add-placeholder = lodash 4.17.21
ask-inventory-find = Send part of the package name you are looking for.
ask-inventory-find-placeholder = lodash
ask-watch = Send the name of what you want to watch: a technology, a vendor, or `org <name or domain>` for a company.
ask-watch-placeholder = Node.js

## Filter (minimum severity)

filter-all = all alerts
filter-critical = 🔴 critical only
filter-high = 🟠 high and up
filter-medium = 🟡 medium and up
filter-low = 🟢 low and up
button-filter-all = All
button-filter-medium = 🟡 Medium and up
button-filter-high = 🟠 High and up
button-filter-critical = 🔴 Critical only
rules-filter = Filter: { $filter }. It applies on top of the lines above, except to exploited vulnerabilities.
rules-impact = Today { $shown } of the { $total } issues known in your inventory would reach you.
rules-what-exploited = Known to be exploited
rules-what-exact-version = A version you use is affected
rules-what-component = A package you use may be affected (version unknown)
rules-what-technology = Security alerts about a technology you watch
rules-what-news = News about something you watch
rules-what-identity = A watched identity appears in a breach
rules-what-product = Security alerts about a vendor or product you watch
rules-what-organization = Something that happens to an organization you watch
rules-what-organization-incident = A breach or attack at an organization you watch
rules-what-organization-outage = An outage at an organization you watch
rules-what-custom = When { $conditions }
rules-line-always = { $what }: always
rules-line-from = { $what }: { $badge } { $level } or higher
rules-line-ignore = { $what }: never

## More buttons

button-inventory-add = ➕ Add
button-inventory-find = 🔎 Find
button-all-inventory = 📦 Whole inventory
button-watch-search = 🔎 Search
button-watch-as-org = 🏢 Watch “{ $name }” as an organization
button-report-held = 🙈 Held back ({ $count })
button-back-report = ◀ Report
button-remove-confirm = ✕ Yes, remove

## /report held

report-held-header = 🙈 Held back · { $count ->
    [one] one issue
   *[other] { $count } issues
}
report-held-none = Nothing is held back: every known issue in your inventory reaches you.
report-held-hint = These affect your inventory but do not alert you. Change the filter in /rules or remove mutes in /mutes.
held-minimum = below your filter
held-rule = not covered by your rules
held-mute = muted

## Details

details-cvss = CVSS { $version }: { $score }
details-epss = EPSS { $epss }
details-exploited = 🔥 known to be exploited

## /subscribers

subscribers-hint = Tap ✕ next to a number to remove that person.
subscribers-remove-confirm = Remove subscriber #{ $id } and all their data (inventory, watches, settings)? This cannot be undone.

mute-scope-story-id = alert #{ $value }

## /history

command-history = Alerts you received, and your last initial scan
help-history =
    /history lists what the bot sent you, newest first: alerts, update notices, and the issues of each initial scan, with the date.
    Tap a number to see that alert again; “🔎 Last initial scan” (`/history scan`) shows the report of your last upload or manual entry again.
    /report is different: it checks what affects you right now, whether it was sent or not.
alias-history = received, sent, past, alerts
history-header = 🕘 { $count ->
    [one] What you received · one alert
   *[other] What you received · { $count } alerts
}
history-empty = Nothing yet. Alerts and initial scan reports appear here once they are sent.
history-hint = Tap a number to see that alert again.
history-kind-update = update
history-kind-scan = initial scan
history-usage = Send /history to see what you received; `/help history` explains the rest.
history-scan-header = 🔎 { $count ->
    [one] Your last initial scan, sent { $time } · one issue
   *[other] Your last initial scan, sent { $time } · { $count } issues
}
history-scan-none = No initial scan has reported anything to you yet.
history-sent = 🕘 Sent { $time }:
home-last-alert = Last alert: { $time }.
home-no-alerts = No alerts yet.
button-history = 🕘 History
button-last-scan = 🔎 Last initial scan
button-back-history = ◀ History
button-download-pdf = 📥 PDF
button-download-md = 📥 Markdown
report-file-ready = 📥 Your report as { $format }.

## Report files (no emoji: the PDF uses the standard fonts)

export-title = Security report
export-generated = Generated { $time } for { $entries ->
    [one] one inventory entry
   *[other] { $entries } inventory entries
}
export-filter = Filter: { $level } or higher, except exploited vulnerabilities
export-filter-none = Filter: none
export-section-affected = Issues affecting your inventory
export-section-held = Held back by your filter, rules, or mutes
export-section-watched = Latest for what you watch
export-none = None.
export-exploited = known to be exploited
export-sources = Data: { $sources }
export-source-ok = { $name } updated { $time }
export-source-syncing = { $name } in its first synchronization
export-source-failing = { $name } failing

## Bot profile (shown before /start; description up to 512 characters, short description up to 120)

bot-description = A private security notification bot. Send it your lock files and it tells you, without noise, about vulnerabilities, exploits, and malicious packages that affect what you use. This instance is private: you join with an invite from its admin, then send /start with your code.
bot-short-description = Alerts about vulnerabilities that affect what you use. Private instance: join with an invite.
button-copy-code = 📋 Copy code

## /search

command-search = Find a vulnerability by CVE, package, or words
help-search =
    `/search <query>` finds stories the bot keeps: by identifier (`/search CVE-2021-23337`, `/search GHSA-35jh-r3h4-6jhm`), by package (`/search lodash`), or by words in the title.
    Each result says whether it affects you, is held back by your settings, concerns what you watch, or does not affect your inventory. Tap a number for the details.
    The bot only knows what its sources reported; a missing result does not mean that something is safe.
alias-search = find, lookup, cve
search-usage = Send `/search <query>`: a CVE or GHSA, a package such as `lodash`, or words from a title.
search-header = 🔎 { $count ->
    [one] One result for “{ $query }”:
   *[other] { $count } results for “{ $query }”:
}
search-none = Nothing stored matches “{ $query }”. The bot keeps what its sources reported; try a CVE, a GHSA, or a package name.
search-hint = Tap a number for the details.
search-affects = ✅ affects you
search-held = 🙈 affects you, held back by your settings
search-watched = 👀 about what you watch
search-not-affected = does not affect your inventory
button-search = 🔎 Search
button-search-again = 🔎 Search again
ask-search = Send a CVE, a GHSA, a package name, or words from a title.
ask-search-placeholder = CVE-2021-23337

## /delivery

delivery-header = 📬 When each severity reaches you (times in { $zone }):
delivery-level = { $badge } { $level }: { $mode }
delivery-mode-instant = right away
delivery-mode-hourly = an hourly digest
delivery-mode-daily = a daily digest at { $time }
delivery-mode-off = off
delivery-quiet-none = 🌙 No quiet hours.
delivery-quiet = 🌙 Quiet hours: { $from } to { $to }.
delivery-quiet-except = 🌙 Quiet hours: { $from } to { $to }, except { $except }.
delivery-usage = Tap a mode below. `/help delivery` lists the commands.
delivery-invalid = That is not a valid delivery setting. Use `/delivery <severity> instant|hourly|daily HH:MM|off`, for example `/delivery medium daily 09:00`; `/delivery quiet HH:MM-HH:MM [except critical,high]`, `/delivery quiet off`, or `/delivery reset`. The severities are critical, high, medium, low, and unknown.
delivery-saved = ✅ Saved.
delivery-rescheduled =
    { $count ->
        [one] One alert already waiting was rescheduled.
       *[other] { $count } alerts already waiting were rescheduled.
    }

## /timezone

command-timezone = Show times in your time zone
help-timezone =
    /timezone shows your time zone and the time there. Every time the bot shows you uses it: mutes, invites, history, and data freshness.
    Send `/timezone <city or zone>`, for example `/timezone Buenos Aires` or `/timezone Europe/Madrid`; when several zones match, tap yours. `/timezone UTC` goes back to UTC.
alias-timezone = time, zone, clock
timezone-current = 🕐 Your time zone: { $zone } · now { $now }
timezone-usage = Tap “🔎 Find mine” or send `/timezone <city>`, for example `/timezone Madrid`.
timezone-set = ✅ Time zone: { $zone }.
timezone-choose = Several zones match “{ $query }”. Tap yours:
timezone-unknown = No time zone matches “{ $query }”. Try a big city near you, or a zone such as `Europe/Madrid`.
button-timezone-find = 🔎 Find mine
ask-timezone = Send your city or time zone, for example Buenos Aires or Europe/Madrid.
ask-timezone-placeholder = Buenos Aires
