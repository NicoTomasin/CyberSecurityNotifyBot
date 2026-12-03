# Platforms

CyberSecurityNotifyBot talks to people through platform plugins: Telegram first, then other chat platforms
and delivery-only channels such as email and webhooks. A platform-agnostic **conversation layer**
in the core defines commands, permissions, and messages once; each platform plugin renders them
in its platform's native form and reports what it supports through capability flags.

## Requirements

> Status: `Decided`

- CyberSecurityNotifyBot supports multiple platforms; one subscriber can link endpoints on several of them
  (see [subscribers.md](subscribers.md)).
- Telegram comes first because it is free to use for bots (full order below).

## Platform plugins

> Status: `Proposed`

- Every platform plugin MUST implement **delivery**: send a rendered message (single story,
  digest, command reply) to an endpoint.
- A platform plugin MAY implement **interaction**: receive commands, button actions, and file
  uploads, and report endpoint lifecycle events (bot added to or removed from a group, user blocked
  the bot).
- Platform plugins are native (see [plugin-runtimes.md](plugin-runtimes.md)) and MUST connect
  using outbound connections only (long polling, WebSockets, or outbound HTTP), so instances need
  no inbound exposure (see [../operations/self-hosting.md](../operations/self-hosting.md)).
  Platforms that can only work with inbound webhooks are supported only through the optional HTTP
  server.

### Capabilities

> Status: `Proposed`

Each plugin declares capabilities the core uses to adapt messages:

| Capability | Examples of effect |
|---|---|
| `interactive` | Commands available; otherwise configuration happens elsewhere. |
| `buttons` | Inline actions rendered as buttons; otherwise as command hints or panel links. |
| `uploads` | Files accepted for parsing; maximum file size. |
| `groups` | Endpoint kinds `group`/`channel` available for teams. |
| `formatting` | Rich text model (HTML subset, Markdown dialect, blocks, plain text). |
| `max_message_length` | Splitting threshold for long messages and digests. |
| `threads` | Digests and update notices can reply in a thread. |

## Conversation layer

> Status: `Proposed`

- Commands are defined once in the core: name, arguments, required permission (any member,
  manager, admin), availability (private, group), and localized help texts.
- Platform plugins render commands natively: Telegram bot commands, Discord and Slack slash
  commands, Matrix and Mattermost text commands with a prefix (e.g. `!sn watch php`).
- Messages are built in a platform-neutral model (header, severity badge, fields, lists, lines
  mixing text and links, quotes of source text that may be collapsed, and actions in rows). Each
  plugin renders the model for its platform. Besides actions that send data back, an action MAY
  copy a text (an invite code); without buttons, that text is shown.
- An action has a command equivalent, or is a button only (pages, confirmations, **Details**). On
  platforms without buttons, actions are listed as their commands and button-only actions are
  omitted, so every flow stays reachable by typing commands.
- A reply to a button can be marked as replacing: platforms that can edit messages update the
  message that carried the button (pages, toggles, confirmations) instead of sending a new one.
  Replies to buttons on notifications never replace the notification.
- Long lists are paged and show a summary first (counts by severity, most severe items), never
  a truncated list. Nothing that grows with the content or with the subscriber's data (the
  catalog, watches, inventory, mutes, stories) is sent whole in one message or keyboard: it is
  paged or searched.
- Registered subscribers always get an answer. An unknown command suggests the closest commands
  the subscriber can run, by spelling and by localized aliases, as buttons; plain text that names a
  command in one word gets the same suggestion; any other plain text gets a short hint and the main
  menu. Unregistered chats still get no reply (see
  [subscribers.md](subscribers.md#joining-an-instance)).
- A message MAY carry files, sent after its text (Telegram: documents). Platforms that cannot send
  files say so in the text instead.
- A reply to a button MAY carry a short confirmation (a toast) that platforms answering button
  presses show briefly (Telegram: the `answerCallbackQuery` text); the message still says what
  happened, for platforms without toasts. Small actions use it: saving the filter, muting, watching,
  removing an entry, changing the language or the time zone.
- An action MAY carry a color hint: destructive confirmations are red, the recommended next step
  is highlighted. Platforms that cannot color buttons ignore it.
- A message MAY ask for a typed answer: a prompt with a placeholder, shown by platforms that can
  open the reply field (Telegram: `ForceReply`). The subscriber's next plain text within ten
  minutes is the answer; any command abandons the prompt. Prompts are shortcuts for commands with
  arguments (`/inventory add`, `/inventory find`, `/watch`), which stay available.
- Command hints with arguments inside replies (`/inventory find <name>`) are shown as code, so
  platforms render them copyable instead of as links that would send the command without its
  arguments; commands without arguments stay plain, so they can be tapped.
- All content from sources (titles, summaries, URLs) MUST be escaped for the target format, and only
  `http`/`https` links are rendered (see [security.md](security.md)).

## Platform order

> Status: `Decided`

1. Telegram.
2. Email and webhook.
3. Slack, Discord, and WhatsApp.

Further platforms come after these, in an order decided later.

## Operator onboarding

> Status: `Decided`

When a platform's bot API requires onboarding steps (registering a phone number, a business
account, an app in a workspace) or charges for messages, the integration is still provided: the
operator completes the onboarding with their own accounts and bears any costs. Each platform's
documentation states those steps and costs.

## Planned platforms

> Status: `Proposed`

| Platform | Mode | Connection | Notes |
|---|---|---|---|
| Telegram | interactive | Bot API long polling | Private chats and groups; 4096-character messages; uploads via the Bot API; privacy mode in groups requires uploads as replies to a bot prompt. Callback data is limited to 64 bytes: an inline action whose data does not fit is shown as its command instead of a button. Replies to navigation and toggle buttons edit the message that carried the button (`editMessageText`). Link previews are disabled. Each subscriber's chat gets a command menu in the subscriber's language and with the commands of their role (`setMyCommands` with a chat scope and no language code, so it follows `/language` rather than the client language); chats that are not subscribers see the subscriber commands in the client language. The bot's description and short description, shown before `/start`, are set per language at startup. Invites carry the deep link `https://t.me/<bot>?start=<code>` and a copy button for the code. An uploaded file gets a 👀 reaction and a typing indicator while it is parsed, and the reply is anchored to it. Source summaries are expandable block quotes; files are sent as documents; prompts use `ForceReply` with a placeholder. Button colors (`style`, Bot API 9.4) are sent as raw JSON requests, because the client library stops at Bot API 9.0; button presses are answered after the reply is ready, with its toast. |
| Email | delivery-only | SMTP (outbound) | Notifications, digests, and identity verification codes; multipart HTML and plain text. |
| Webhook | delivery-only | Outbound HTTP POST | JSON payload with the message model and story data, signed with HMAC-SHA256; for custom integrations. |
| Slack | interactive | Socket Mode WebSocket | Channels and DMs; slash commands and Block Kit; each operator creates their own Slack app. |
| Discord | interactive | Gateway WebSocket | DMs and guild channels; slash commands and buttons; managers are members with channel-management permission. |
| WhatsApp | interactive with the HTTP server, otherwise delivery-only | Official WhatsApp Business Platform (Cloud API): outbound HTTP to send; inbound webhook to receive | The operator registers their own phone number and business account with Meta and pays Meta's charges for business-initiated (template) messages. Receiving commands requires the optional HTTP server with a public HTTPS URL (see [web-panel.md](web-panel.md)); without it, WhatsApp endpoints are linked from another platform and only receive notifications. |
| Matrix | interactive | Client-server sync | Later. Rooms and direct chats; text commands; unencrypted rooms first. |
| Mattermost | interactive | WebSocket API | Later. Channels and DMs; text commands. |
| ntfy, Gotify | delivery-only | Outbound HTTP | Later. Push notifications; priority mapped from severity. |
| Signal | interactive (optional) | Through a separately run Signal REST bridge | Later. Not part of the single-container deployment; depends on an unofficial client. |

## Command set

> Status: `Proposed`

| Command | Who | Purpose |
|---|---|---|
| `/start [code]` | anyone | Pair (first admin), join with an invite, or join in open registration mode. From a subscriber, without a code: a summary (inventory entries, watches, mutes, filter, time of the last alert) and the main menu. |
| `/help [command]` | subscriber | Without an argument: the commands the subscriber can run, grouped by topic, each with a one-line description, and a button per command that opens its detailed help (navigation, button only). With a command, or a word close to one (a typo or a localized alias), that command's detailed help: what it does and how to use it, with examples. |
| `/about` | subscriber | Attribution, license, version, source link (see [../product/licensing.md](../product/licensing.md)). |
| `/link`, `/unlink` | subscriber (manager in teams) | Link and unlink endpoints (see [subscribers.md](subscribers.md)). |
| `/watch`, `/unwatch`, `/watching` | subscriber | Manage watched entities (see [taxonomy.md](taxonomy.md)): technologies, vendors, products, and organizations, each by ID, name, or alias (`/watch Node.js`, `/watch Cisco`). `/watch org <name or domain>` (or `/watch org:<id>`) watches an organization, a taxonomy one or a [free-form](taxonomy.md#free-form-organizations) one (`/watch org adobe.com`, `/watch org Adobe`); `/unwatch` takes the same forms. `/watching` lists what is watched, in pages, each with a stop button (organizations are marked 🏢); `/watch` without a name browses the catalog entries not watched yet, in pages; a name that is not in the catalog gets a few similar names as suggestions and a button to watch it as an organization. |
| `/upload` | subscriber | Prompt for a file (required in groups on some platforms); `/upload all`, `/upload direct`, and `/upload cancel` answer what to add from a parsed file (see [inventory.md](inventory.md#upload-flow)). |
| `/inventory` | subscriber | List (paged), find, add, remove, or clear inventory entries (see [inventory.md](inventory.md#entries-and-maintenance)). |
| `/identities` | subscriber | Manage watched identities (see [exposure-monitoring.md](exposure-monitoring.md)). |
| `/rules` | subscriber | View in plain words which alerts reach the subscriber, one line per rule with its threshold, leaving out rules whose relevance levels are not computed yet (see [matching-and-rules.md](matching-and-rules.md#relevance)); reset them; switch a kind of alert off and on (`/rules kind <kind> on|off`, one toggle button each for news, breaches, attacks, and outages; see [matching-and-rules.md](matching-and-rules.md#rules)); and set the filter (the [minimum severity](matching-and-rules.md#minimum-severity)), as buttons where available. After a change it says how many of the issues currently known in the inventory would reach the subscriber. |
| `/delivery` | subscriber | View and edit the delivery mode of each severity and the quiet hours (see [delivery.md](delivery.md#per-severity-modes-and-quiet-hours)). `/delivery` shows each level's mode and the quiet hours, with buttons to change them; `/delivery <severity> instant\|hourly\|daily HH:MM\|off` sets one level; `/delivery quiet HH:MM-HH:MM [except critical,high]` sets the quiet hours and `/delivery quiet off` removes them; `/delivery reset` restores the defaults (every level `instant`, no quiet hours). After a change, the subscriber's queued items are rescheduled. Routing is not editable yet. |
| `/mutes` | subscriber | List, add (optionally time-limited), and remove mutes (see [delivery.md](delivery.md#inline-actions)). |
| `/sources` | subscriber | List enabled sources; exclude one (creates an `ignore` rule). |
| `/search <query>` | subscriber | Search stored stories by identifier (CVE, GHSA, any case), by package name in any ecosystem, or by words in the title; identifier matches first, then the most recently updated, at most eight. Each result says whether it affects the subscriber, is held back by their settings, concerns what they watch, or does not affect their inventory, and opens its **Details**. |
| `/report` | subscriber | On-demand check of everything currently known to affect the subscriber: every story affecting the inventory and the newest stories (by publication date) about what the subscriber watches that pass the rules and mutes, ignoring the delivery ledger and recording nothing. It shows counts by severity, how many relevant stories the filter, rules, and mutes hold back (`/report held` lists them in pages, each with the reason: below the filter, not covered by the rules, or muted), and a one-line summary of whether the data is current (how many sources are current and their oldest update, and by name the sources still in their first synchronization or failing), then the stories in pages; each story can be previewed as the notification that would be sent. It doubles as an end-to-end check that sources, matching, and rendering work. `/report file pdf` and `/report file md` send the whole report, not paged, as a file (see [delivery.md](delivery.md#localization-i18n)). |
| `/history` | subscriber | What the subscriber received, newest first: notifications, update notices, and the stories of initial scan reports, with the date and why each was relevant; each one can be opened again as the notification. `/history scan` shows the last initial scan report again with the time it was sent. Unlike `/report`, it reads the delivery ledger. |
| `/panel` | subscriber | Get a one-time login link for the web panel, when enabled (see [web-panel.md](web-panel.md)). |
| `/timezone`, `/language` | subscriber | Set the time zone and the bot language. `/timezone <city or zone>` matches IANA zone names by city or name (`Buenos Aires`, `Europe/Madrid`) and offers the matches as buttons when there are several; every time shown to the subscriber uses the zone (mutes, invites, history, data freshness, `/status`). The zone database is compiled into the binary. |
| `/invite`, `/subscribers`, `/remove`, `/registration` | admin | Manage access (see [subscribers.md](subscribers.md)). On platforms with buttons, `/subscribers` offers a remove button for every other subscriber, which asks for confirmation before running `/remove`. |
| `/status` | admin | Source, plugin, and content health; pending approvals; instance stats. |

In groups, commands that change settings are limited to managers.
