// SPDX-License-Identifier: MIT

//! Command handling: resolves the chat, checks permissions, runs the command through core
//! services, and replies with localized messages.

use cybersecurity_notify_bot_core::app::{Core, Store};
use cybersecurity_notify_bot_core::inventory::{
    AddOutcome, InventoryEntry, MAX_COMPONENTS, MAX_UPLOAD_BYTES, UploadChoice, UploadOutcome,
    parse_manual_entry,
};
use cybersecurity_notify_bot_core::matching::{Relevance, RuleAction, RuleMatch};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::{
    EndpointRef, Joined, RemoveOutcome, Role, Subscriber, SubscriberId, Subscribers,
};
use cybersecurity_notify_bot_core::watches::{UnwatchOutcome, WatchOrigin, WatchOutcome};
use cybersecurity_notify_bot_model::{EventKind, SeverityLevel, org_id};
use fluent_bundle::FluentArgs;
use jiff::Timestamp;

use crate::commands::{self, CommandSpec, Group, Permission};
use crate::display;
use crate::i18n::{I18n, REFERENCE_LANGUAGE};
use crate::message::{Action, Block, ButtonStyle, CodeKind, GeneratedCode, Message, Span};

/// Inventory entries per page.
const INVENTORY_PAGE: usize = 15;
/// Watched entities per page of `/watching`.
const WATCH_PAGE: usize = 10;
/// The kinds of alert `/rules` offers to switch on and off.
const TOGGLE_KINDS: [EventKind; 4] = [
    EventKind::News,
    EventKind::Breach,
    EventKind::Attack,
    EventKind::Outage,
];
/// Longest organization name offered as a button (command data is limited on some platforms).
const MAX_ORG_BUTTON: usize = 30;
/// Catalog entries per page of `/watch`.
const CATALOG_PAGE: usize = 8;
/// Most suggestions for a name that is not in the catalog.
const SUGGESTIONS: usize = 6;

/// Credit line shown by `/about`; never translated (docs/product/licensing.md#about).
pub const ATTRIBUTION: &str = concat!(
    "Based on CyberSecurityNotifyBot (",
    env!("CARGO_PKG_REPOSITORY"),
    ")"
);
/// License name shown by `/about`; never translated.
pub const LICENSE: &str = "MIT";

/// Kind of chat a message comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatKind {
    /// A private chat with one person.
    Private,
    /// A group or channel.
    Group,
}

/// A message received by a platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    /// The chat it came from.
    pub endpoint: EndpointRef,
    /// Private or group chat.
    pub chat_kind: ChatKind,
    /// The text.
    pub text: String,
    /// The client language reported by the platform, if any.
    pub language_hint: Option<String>,
    /// A file sent with the message.
    pub attachment: Option<Attachment>,
}

/// A file sent with a message. It is parsed in memory and dropped
/// (docs/architecture/inventory.md#privacy).
#[derive(Clone, PartialEq, Eq)]
pub struct Attachment {
    /// File name as sent.
    pub filename: String,
    /// Content.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print file content.
        write!(f, "Attachment({} bytes)", self.bytes.len())
    }
}

/// What `/about` shows besides the fixed attribution and license.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    /// Running version.
    pub version: String,
    /// Source code link (`SOURCE_URL`).
    pub source_url: String,
}

/// A typed answer the conversation waits for after a prompt (docs/architecture/platforms.md#conversation-layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ask {
    /// A package and version for `/inventory add`.
    InventoryAdd,
    /// A name for `/inventory find`.
    InventoryFind,
    /// A technology for `/watch`.
    WatchSearch,
    /// A city or zone for `/timezone`.
    Timezone,
    /// A query for `/search`.
    Search,
}

impl Ask {
    fn parse(data: &str) -> Option<Self> {
        match data {
            "inv-add" => Some(Self::InventoryAdd),
            "inv-find" => Some(Self::InventoryFind),
            "watch" => Some(Self::WatchSearch),
            "tz" => Some(Self::Timezone),
            "search" => Some(Self::Search),
            _ => None,
        }
    }
}

/// How long a prompt waits for its answer.
const ASK_TTL: std::time::Duration = std::time::Duration::from_mins(10);

/// The conversation layer.
pub struct Conversation<S> {
    core: Core<S>,
    i18n: I18n,
    about: About,
    /// Prompts waiting for an answer, per subscriber; any command clears them.
    asks: std::sync::Mutex<std::collections::HashMap<SubscriberId, (Ask, std::time::Instant)>>,
}

impl<S: Store> Conversation<S> {
    /// Creates the conversation layer.
    pub fn new(core: Core<S>, i18n: I18n, about: About) -> Self {
        Self {
            core,
            i18n,
            about,
            asks: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The core services.
    pub fn core(&self) -> &Core<S> {
        &self.core
    }

    /// Whether `endpoint` is an admin's and the subscriber's language, for platforms that set a
    /// per-chat command menu; `None` for chats that are not registered.
    pub async fn chat_profile(&self, endpoint: &EndpointRef) -> Option<(bool, String)> {
        match self.core.subscribers.resolve(endpoint).await {
            Ok(Some(subscriber)) => Some((subscriber.role == Role::Admin, subscriber.language)),
            _ => None,
        }
    }

    /// The subscriber service.
    pub fn subscribers(&self) -> &Subscribers<S> {
        &self.core.subscribers
    }

    /// What `/about` shows besides the fixed texts.
    pub(crate) fn about_info(&self) -> &About {
        &self.about
    }

    /// The translations.
    pub fn i18n(&self) -> &I18n {
        &self.i18n
    }

    /// Handles a message and returns the reply to the same chat, if any. Messages from chats that
    /// are not registered endpoints get no reply, except `/start` with a valid code
    /// (docs/architecture/subscribers.md#joining-an-instance).
    pub async fn handle(&self, incoming: &Incoming) -> Option<Message> {
        match self.try_handle(incoming).await {
            Ok(reply) => reply,
            Err(error) => {
                tracing::error!(error = %error, "command failed");
                Some(Message::text([self.i18n.text(
                    REFERENCE_LANGUAGE,
                    "error-internal",
                    None,
                )]))
            }
        }
    }

    /// The reply to a file the platform did not download because it is larger than the upload
    /// limit (docs/architecture/inventory.md#upload-flow); `None` for unregistered chats.
    pub async fn oversized_upload(&self, endpoint: &EndpointRef) -> Option<Message> {
        match self.core.subscribers.resolve(endpoint).await {
            Ok(Some(subscriber)) => {
                let mut values = FluentArgs::new();
                values.set("limit", MAX_UPLOAD_BYTES / (1024 * 1024));
                Some(self.say(&subscriber.language, "upload-too-large", Some(&values)))
            }
            Ok(None) => None,
            Err(error) => {
                tracing::error!(error = %error, "cannot resolve the endpoint of an upload");
                Some(Message::text([self.i18n.text(
                    REFERENCE_LANGUAGE,
                    "error-internal",
                    None,
                )]))
            }
        }
    }

    async fn try_handle(&self, incoming: &Incoming) -> Result<Option<Message>, StoreError> {
        // The MVP serves persons in private chats; group chats are not registered endpoints.
        if incoming.chat_kind != ChatKind::Private {
            return Ok(None);
        }
        let resolved = self.core.subscribers.resolve(&incoming.endpoint).await?;
        if let (Some(subscriber), Some(attachment)) = (&resolved, &incoming.attachment) {
            return Ok(Some(self.upload(subscriber, attachment).await?));
        }
        // Inline action without a command equivalent (platforms with buttons only).
        if let (Some(subscriber), Some(story)) =
            (&resolved, incoming.text.trim().strip_prefix("details:"))
        {
            return Ok(Some(self.details(&subscriber.language, story).await?));
        }
        if let (Some(subscriber), Some(data)) =
            (&resolved, incoming.text.trim().strip_prefix("inv:"))
        {
            return Ok(Some(self.inventory_button(subscriber, data).await?));
        }
        if let (Some(subscriber), Some(page)) =
            (&resolved, incoming.text.trim().strip_prefix("cat:"))
        {
            let page = page.parse().unwrap_or(1);
            return Ok(Some(self.catalog_view(subscriber, page).await?));
        }
        if let (Some(subscriber), Some(ask)) = (
            &resolved,
            incoming
                .text
                .trim()
                .strip_prefix("ask:")
                .and_then(Ask::parse),
        ) {
            return Ok(Some(self.ask(subscriber, ask)));
        }
        if let (Some(subscriber), Some(id)) =
            (&resolved, incoming.text.trim().strip_prefix("sub:rm:"))
            && subscriber.role == Role::Admin
        {
            return Ok(Some(self.remove_confirm(&subscriber.language, id)));
        }
        let Some(line) = commands::parse(&incoming.text) else {
            // Registered subscribers always get an answer (platforms.md#conversation-layer).
            let text = incoming.text.trim();
            return match &resolved {
                Some(subscriber) if !text.is_empty() => match self.take_ask(subscriber.id) {
                    Some(ask) => Ok(Some(self.answer(subscriber, ask, text).await?)),
                    None => Ok(Some(self.plain_text(subscriber, text))),
                },
                _ => Ok(None),
            };
        };
        let Some(subscriber) = resolved else {
            return self.unregistered(incoming, &line).await;
        };
        // A command abandons any prompt.
        self.take_ask(subscriber.id);
        let language = subscriber.language.clone();
        let Some(spec) = commands::find(&line.name) else {
            return Ok(Some(self.unknown_command(&subscriber, &line.name)));
        };
        if spec.permission == Permission::Admin && subscriber.role != Role::Admin {
            let mut args = FluentArgs::new();
            args.set("command", spec.name);
            return Ok(Some(self.say(
                &language,
                "error-permission-denied",
                Some(&args),
            )));
        }
        let reply = match spec.name {
            "start" => self.home(&subscriber).await?,
            "help" => self.help(&subscriber, &line.args),
            "about" => self.about(&language),
            "language" => self.language(&subscriber, &line.args).await?,
            "timezone" => self.timezone(&subscriber, &line.args.join(" ")).await?,
            "search" => self.search(&subscriber, &line.args.join(" ")).await?,
            "upload" => match line.args.as_slice() {
                [choice] => self.upload_choice(&subscriber, choice).await?,
                _ => self.upload_prompt(&language),
            },
            "inventory" => self.inventory(&subscriber, &line.args).await?,
            "report" => self.report(&subscriber, &line.args).await?,
            "history" => self.history(&subscriber, &line.args).await?,
            "rules" => self.rules(&subscriber, &line.args).await?,
            "delivery" => self.delivery(&subscriber, &line.args).await?,
            "mutes" => self.mutes(&subscriber, &line.args).await?,
            "status" => self.status(&language, &subscriber.timezone).await?,
            "watch" => self.watch(&subscriber, &line.args.join(" ")).await?,
            "unwatch" => self.unwatch(&subscriber, &line.args.join(" ")).await?,
            "watching" => match line.args.as_slice() {
                ["page", page] => {
                    self.watching(&subscriber, page.parse().unwrap_or(1), None)
                        .await?
                }
                _ => self.watching(&subscriber, 1, None).await?,
            },
            "invite" => self.invite(&subscriber).await?,
            "subscribers" => self.list(&subscriber).await?,
            "remove" => self.remove(&subscriber, &line.args).await?,
            _ => self.say(&language, "error-unknown-command", None),
        };
        Ok(Some(reply))
    }

    async fn unregistered(
        &self,
        incoming: &Incoming,
        line: &commands::CommandLine<'_>,
    ) -> Result<Option<Message>, StoreError> {
        let (Some(code), "start") = (line.args.first(), line.name.as_str()) else {
            return Ok(None);
        };
        let language = incoming
            .language_hint
            .as_deref()
            .and_then(|hint| self.i18n.match_language(hint))
            .unwrap_or(REFERENCE_LANGUAGE)
            .to_string();
        match self
            .core
            .subscribers
            .join(code, &incoming.endpoint, &language)
            .await?
        {
            Joined::InvalidCode => Ok(None),
            Joined::Joined(subscriber) => {
                let greeting = match subscriber.role {
                    Role::Admin => "start-admin",
                    Role::Member => "start-member",
                };
                let mut reply = Message::text([
                    self.i18n.text(&language, greeting, None),
                    self.i18n.text(&language, "onboarding", None),
                ]);
                reply.actions = self.menu(&language);
                Ok(Some(reply))
            }
        }
    }

    pub(crate) fn say(&self, language: &str, key: &str, args: Option<&FluentArgs<'_>>) -> Message {
        Message {
            blocks: vec![self.note(language, key, args)],
            ..Message::default()
        }
    }

    /// A translated paragraph whose commands between backticks are shown as code.
    pub(crate) fn note(&self, language: &str, key: &str, args: Option<&FluentArgs<'_>>) -> Block {
        Block::Line(display::marked(&self.i18n.text(language, key, args)))
    }

    /// Whether `subscriber` may run `spec`, and so sees it in `/help` and in suggestions.
    fn allowed(spec: &CommandSpec, subscriber: &Subscriber) -> bool {
        match spec.permission {
            Permission::Anyone => false,
            Permission::Subscriber => true,
            Permission::Admin => subscriber.role == Role::Admin,
        }
    }

    /// The words people may type for `spec`, in every language (`alias-<name>`).
    fn aliases(&self, spec: &CommandSpec) -> Vec<String> {
        self.i18n
            .languages()
            .into_iter()
            .filter_map(|language| self.i18n.own_text(language, &spec.alias_key()))
            .flat_map(|text| {
                text.split(',')
                    .map(|alias| alias.trim().to_lowercase())
                    .filter(|alias| !alias.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The commands `subscriber` may run that are close to `word`, closest first; only the
    /// command itself when `word` is a name or an alias.
    fn closest(&self, subscriber: &Subscriber, word: &str) -> Vec<&'static CommandSpec> {
        let mut found: Vec<(usize, &'static CommandSpec)> = commands::COMMANDS
            .iter()
            .filter(|spec| Self::allowed(spec, subscriber))
            .filter_map(|spec| {
                commands::closeness(word, spec.name, &self.aliases(spec)).map(|c| (c, spec))
            })
            .collect();
        found.sort_by_key(|(closeness, _)| *closeness);
        if found.first().is_some_and(|(closeness, _)| *closeness == 0) {
            found.truncate(1);
        }
        found.into_iter().take(3).map(|(_, spec)| spec).collect()
    }

    /// `/name — description`, as listed by `/help` and in suggestions.
    fn command_line(&self, language: &str, spec: &CommandSpec) -> Block {
        let mut args = FluentArgs::new();
        args.set("command", spec.name);
        args.set(
            "description",
            self.i18n.text(language, spec.description, None),
        );
        Block::Item(self.i18n.text(language, "help-line", Some(&args)))
    }

    /// Suggested commands as lines and as buttons that run them.
    fn suggestions_reply(
        &self,
        language: &str,
        key: &str,
        args: &FluentArgs<'_>,
        found: &[&CommandSpec],
    ) -> Message {
        let mut blocks = vec![Block::Text(self.i18n.text(language, key, Some(args)))];
        blocks.extend(found.iter().map(|spec| self.command_line(language, spec)));
        let buttons: Vec<Action> = found
            .iter()
            .map(|spec| Action::command(format!("/{}", spec.name), format!("/{}", spec.name)))
            .collect();
        Message {
            blocks,
            actions: vec![buttons, vec![self.help_button(language)]],
            ..Message::default()
        }
    }

    fn help_button(&self, language: &str) -> Action {
        Action::command(
            self.i18n.text(language, "button-help", None),
            "/help".to_string(),
        )
    }

    /// The reply to a command that does not exist: the closest commands, if any.
    fn unknown_command(&self, subscriber: &Subscriber, name: &str) -> Message {
        let language = &subscriber.language;
        let mut args = FluentArgs::new();
        args.set("command", name.to_string());
        let found = self.closest(subscriber, name);
        if found.is_empty() {
            let mut reply = self.say(language, "error-unknown-command", Some(&args));
            reply.actions = vec![vec![self.help_button(language)]];
            return reply;
        }
        self.suggestions_reply(language, "error-unknown-command-suggest", &args, &found)
    }

    /// The reply to text that is not a command: the command it names, if it is one word close to
    /// a command, otherwise a short hint and the main menu.
    fn plain_text(&self, subscriber: &Subscriber, text: &str) -> Message {
        let language = &subscriber.language;
        let one_word = !text.contains(char::is_whitespace) && text.chars().count() <= 32;
        let found = if one_word {
            self.closest(subscriber, text)
        } else {
            Vec::new()
        };
        if !found.is_empty() {
            let mut args = FluentArgs::new();
            args.set("text", text.to_string());
            return self.suggestions_reply(language, "plain-text-suggest", &args, &found);
        }
        let mut reply = self.say(language, "plain-text-hint", None);
        reply.actions = self.menu(language);
        reply
    }

    /// `/start` from a registered subscriber: the main menu.
    /// `/start` from a subscriber: a summary of their setup and the main menu.
    async fn home(&self, subscriber: &Subscriber) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let mut values = FluentArgs::new();
        values.set(
            "entries",
            self.core.inventory.list(subscriber.id).await?.len(),
        );
        values.set(
            "watches",
            self.core.watches.list(subscriber.id).await?.len(),
        );
        values.set("mutes", self.core.mutes.list(subscriber.id).await?.len());
        let min = self.core.rules.min_severity(subscriber.id).await?;
        values.set("filter", self.filter_name(language, min));
        let mut reply = Message {
            blocks: vec![
                Block::Heading(self.i18n.text(language, "home-header", None)),
                Block::Text(self.i18n.text(language, "home-summary", Some(&values))),
                Block::Text(match self.core.history.last_alert(subscriber.id).await? {
                    Some(time) => {
                        let mut values = FluentArgs::new();
                        values.set("time", format_time(time, &subscriber.timezone));
                        self.i18n.text(language, "home-last-alert", Some(&values))
                    }
                    None => self.i18n.text(language, "home-no-alerts", None),
                }),
                self.note(language, "start-home", None),
            ],
            ..Message::default()
        };
        reply.actions = self.menu(language);
        Ok(reply)
    }

    /// A prompt for a typed answer; the answer is the next plain text (see [`Ask`]).
    fn ask(&self, subscriber: &Subscriber, ask: Ask) -> Message {
        self.asks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(subscriber.id, (ask, std::time::Instant::now()));
        let (text, placeholder) = match ask {
            Ask::InventoryAdd => ("ask-inventory-add", "ask-inventory-add-placeholder"),
            Ask::InventoryFind => ("ask-inventory-find", "ask-inventory-find-placeholder"),
            Ask::WatchSearch => ("ask-watch", "ask-watch-placeholder"),
            Ask::Timezone => ("ask-timezone", "ask-timezone-placeholder"),
            Ask::Search => ("ask-search", "ask-search-placeholder"),
        };
        let language = &subscriber.language;
        Message {
            blocks: vec![self.note(language, text, None)],
            prompt: Some(self.i18n.text(language, placeholder, None)),
            ..Message::default()
        }
    }

    /// The prompt waiting for `subscriber`'s answer, if it has not expired; it is cleared.
    fn take_ask(&self, subscriber: SubscriberId) -> Option<Ask> {
        let (ask, asked) = self
            .asks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&subscriber)?;
        (asked.elapsed() < ASK_TTL).then_some(ask)
    }

    /// Runs the command a prompt stood for, with the typed text as its argument.
    async fn answer(
        &self,
        subscriber: &Subscriber,
        ask: Ask,
        text: &str,
    ) -> Result<Message, StoreError> {
        match ask {
            Ask::InventoryAdd => {
                let mut args = vec!["add"];
                args.extend(text.split_whitespace());
                self.inventory(subscriber, &args).await
            }
            Ask::InventoryFind => self.inventory_find(subscriber, text, 1, false).await,
            Ask::WatchSearch => self.watch(subscriber, text).await,
            Ask::Timezone => self.timezone(subscriber, text).await,
            Ask::Search => self.search(subscriber, text).await,
        }
    }

    /// The minimum severity as people read it: "all alerts", "🟠 high and up".
    fn filter_name(&self, language: &str, min: Option<SeverityLevel>) -> String {
        match min {
            None => self.i18n.text(language, "filter-all", None),
            Some(level) => self
                .i18n
                .text(language, &format!("filter-{}", level.as_str()), None),
        }
    }

    /// `/help`: the summary by topic; `/help <command>`: that command's detailed help. A topic
    /// that is not a command but close to one shows the closest command.
    fn help(&self, subscriber: &Subscriber, args: &[&str]) -> Message {
        let language = &subscriber.language;
        let Some(topic) = args.first() else {
            return self.help_summary(subscriber, None);
        };
        if let Some(spec) = self.closest(subscriber, topic).first() {
            return self.help_detail(language, spec);
        }
        let mut values = FluentArgs::new();
        values.set("topic", (*topic).to_string());
        let notice = self
            .i18n
            .text(language, "help-unknown-topic", Some(&values));
        self.help_summary(subscriber, Some(notice))
    }

    fn help_summary(&self, subscriber: &Subscriber, notice: Option<String>) -> Message {
        let language = &subscriber.language;
        let mut blocks: Vec<Block> = notice.into_iter().map(Block::Text).collect();
        blocks.push(Block::Heading(self.i18n.text(
            language,
            "help-header",
            None,
        )));
        blocks.push(self.note(language, "help-intro", None));
        let mut buttons = Vec::new();
        for group in Group::LISTED {
            let specs: Vec<&CommandSpec> = commands::COMMANDS
                .iter()
                .filter(|spec| spec.group == group && Self::allowed(spec, subscriber))
                .collect();
            if specs.is_empty() {
                continue;
            }
            blocks.push(Block::Heading(self.i18n.text(
                language,
                group.heading(),
                None,
            )));
            for spec in specs {
                blocks.push(self.command_line(language, spec));
                buttons.push(Action::button(
                    format!("ℹ️ {}", spec.name),
                    format!("/help {}", spec.name),
                ));
            }
        }
        let mut actions: Vec<Vec<Action>> = buttons.chunks(3).map(<[Action]>::to_vec).collect();
        actions.push(vec![Action::command(
            self.i18n.text(language, "button-menu", None),
            "/start".to_string(),
        )]);
        Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        }
    }

    fn help_detail(&self, language: &str, spec: &CommandSpec) -> Message {
        let mut values = FluentArgs::new();
        values.set("command", spec.name);
        values.set(
            "description",
            self.i18n.text(language, spec.description, None),
        );
        let mut blocks = vec![Block::Heading(self.i18n.text(
            language,
            "help-detail-header",
            Some(&values),
        ))];
        blocks.extend(display::marked_lines(&self.i18n.text(
            language,
            &spec.help_key(),
            None,
        )));
        Message {
            blocks,
            actions: vec![vec![
                Action::command(
                    self.i18n.text(language, "button-run", Some(&values)),
                    format!("/{}", spec.name),
                ),
                Action::button(
                    self.i18n.text(language, "button-all-commands", None),
                    "/help".to_string(),
                ),
            ]],
            replace: true,
            ..Message::default()
        }
    }

    /// Shortcuts to the commands used most, as buttons.
    fn menu(&self, language: &str) -> Vec<Vec<Action>> {
        let button = |key: &str, command: &str| {
            Action::command(self.i18n.text(language, key, None), command.to_string())
        };
        vec![
            vec![
                button("button-upload", "/upload"),
                button("button-inventory", "/inventory"),
            ],
            vec![
                button("button-report", "/report"),
                button("button-watching", "/watching"),
            ],
            vec![
                button("button-rules", "/rules"),
                button("button-mutes", "/mutes"),
            ],
        ]
    }

    fn about(&self, language: &str) -> Message {
        let mut version = FluentArgs::new();
        version.set("version", self.about.version.clone());
        let mut license = FluentArgs::new();
        license.set("license", LICENSE);
        let mut source = FluentArgs::new();
        source.set("url", self.about.source_url.clone());
        Message::text([
            ATTRIBUTION.to_string(),
            self.i18n.text(language, "about-license", Some(&license)),
            self.i18n.text(language, "about-version", Some(&version)),
            self.i18n.text(language, "about-source", Some(&source)),
        ])
    }

    fn language_names(&self) -> String {
        self.i18n
            .languages()
            .into_iter()
            .map(|code| format!("{} ({code})", self.i18n.text(code, "language-name", None)))
            .collect::<Vec<_>>()
            .join(", ")
    }

    async fn language(
        &self,
        subscriber: &Subscriber,
        args: &[&str],
    ) -> Result<Message, StoreError> {
        let current = &subscriber.language;
        let available = self.language_names();
        let Some(requested) = args.first() else {
            let mut values = FluentArgs::new();
            values.set("language", self.i18n.text(current, "language-name", None));
            values.set("available", available);
            let mut reply = Message {
                blocks: vec![
                    Block::Text(self.i18n.text(current, "language-current", Some(&values))),
                    self.note(current, "language-usage", None),
                ],
                ..Message::default()
            };
            reply.actions = self.language_buttons(current);
            return Ok(reply);
        };
        let requested = requested.to_ascii_lowercase();
        if !self.i18n.languages().contains(&requested.as_str()) {
            let mut values = FluentArgs::new();
            values.set("code", requested);
            values.set("available", available);
            return Ok(self.say(current, "language-unknown", Some(&values)));
        }
        self.core
            .subscribers
            .set_language(subscriber.id, &requested)
            .await?;
        let mut values = FluentArgs::new();
        values.set(
            "language",
            self.i18n.text(&requested, "language-name", None),
        );
        let mut reply = self.say(&requested, "language-changed", Some(&values));
        reply.toast = Some(
            self.i18n
                .text(&requested, "language-changed", Some(&values)),
        );
        reply.actions = self.language_buttons(&requested);
        reply.replace = true;
        Ok(reply)
    }

    /// One button per language, three per row, so the keyboard stays usable as locales are added.
    fn language_buttons(&self, current: &str) -> Vec<Vec<Action>> {
        let buttons: Vec<Action> = self
            .i18n
            .languages()
            .into_iter()
            .map(|code| {
                let name = self.i18n.text(code, "language-name", None);
                let label = if code == current {
                    format!("✓ {name}")
                } else {
                    name
                };
                Action::command(label, format!("/language {code}"))
            })
            .collect();
        buttons.chunks(3).map(<[Action]>::to_vec).collect()
    }

    fn upload_prompt(&self, language: &str) -> Message {
        let mut values = FluentArgs::new();
        values.set("files", self.core.inventory.supported_files().join(", "));
        self.say(language, "upload-prompt", Some(&values))
    }

    async fn upload(
        &self,
        subscriber: &Subscriber,
        attachment: &Attachment,
    ) -> Result<Message, StoreError> {
        let outcome = self
            .core
            .inventory
            .upload(
                subscriber.id,
                &self.core.watches,
                &attachment.filename,
                attachment.bytes.clone(),
            )
            .await?;
        Ok(self.upload_reply(&subscriber.language, &attachment.filename, outcome))
    }

    /// `/upload all|direct|cancel`: what to add from a parsed file that waits for a choice.
    async fn upload_choice(
        &self,
        subscriber: &Subscriber,
        choice: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let choice = match choice {
            "all" => UploadChoice::All,
            "direct" => UploadChoice::Direct,
            "cancel" => UploadChoice::Cancel,
            _ => return Ok(self.upload_prompt(language)),
        };
        let outcome = self
            .core
            .inventory
            .choose(subscriber.id, &self.core.watches, choice)
            .await?;
        let mut reply = match outcome {
            Some(outcome) => self.upload_reply(language, "", outcome),
            None => self.say(language, "upload-expired", None),
        };
        reply.replace = true;
        Ok(reply)
    }

    fn upload_reply(&self, language: &str, filename: &str, outcome: UploadOutcome) -> Message {
        let mut values = FluentArgs::new();
        values.set("file", filename.to_string());
        values.set("files", self.core.inventory.supported_files().join(", "));
        let key = match outcome {
            UploadOutcome::Choose { total, direct } => {
                values.set("total", total);
                values.set("direct", direct);
                let label = |key: &str| self.i18n.text(language, key, Some(&values));
                return Message {
                    blocks: vec![
                        Block::Heading(label("upload-choose-header")),
                        Block::Text(label("upload-choose-body")),
                    ],
                    actions: vec![
                        vec![
                            Action::command(label("upload-choose-all"), "/upload all".to_string()),
                            Action::command(
                                label("upload-choose-direct"),
                                "/upload direct".to_string(),
                            ),
                        ],
                        vec![Action::command(
                            label("upload-choose-cancel"),
                            "/upload cancel".to_string(),
                        )],
                    ],
                    ..Message::default()
                };
            }
            UploadOutcome::Merged {
                counts,
                technologies,
                deferred,
                ..
            } => {
                values.set("added", counts.added);
                values.set("refreshed", counts.refreshed);
                let mut lines = vec![self.i18n.text(language, "upload-done", Some(&values))];
                if !technologies.is_empty() {
                    let names: Vec<String> = technologies
                        .iter()
                        .map(|id| {
                            self.core
                                .watches
                                .taxonomy()
                                .get(id)
                                .map_or_else(|| id.clone(), |e| e.name.clone())
                        })
                        .collect();
                    let mut tech = FluentArgs::new();
                    tech.set("technologies", names.join(", "));
                    lines.push(self.i18n.text(language, "upload-technologies", Some(&tech)));
                }
                let scan = if deferred {
                    "upload-scan-deferred"
                } else {
                    "upload-scan-soon"
                };
                lines.push(self.i18n.text(language, scan, None));
                let mut message = Message::text(lines);
                message.actions = vec![vec![Action::command(
                    self.i18n.text(language, "button-inventory", None),
                    "/inventory".to_string(),
                )]];
                return message;
            }
            UploadOutcome::Cancelled => "upload-cancelled",
            UploadOutcome::Unsupported => "upload-unsupported",
            UploadOutcome::TooLarge => {
                values.set("limit", MAX_UPLOAD_BYTES / (1024 * 1024));
                "upload-too-large"
            }
            UploadOutcome::TooManyComponents => {
                values.set("limit", MAX_COMPONENTS);
                "upload-too-many"
            }
            UploadOutcome::TimedOut => "upload-timeout",
            UploadOutcome::Malformed => "upload-malformed",
            UploadOutcome::BunBinaryLockfile => "upload-bun-binary",
        };
        self.say(language, key, Some(&values))
    }

    async fn inventory(
        &self,
        subscriber: &Subscriber,
        args: &[&str],
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let inventory = &self.core.inventory;
        let mut values = FluentArgs::new();
        let key = match args {
            [] => return self.inventory_view(subscriber, 1, false, None).await,
            ["page", page] => {
                let page = page.parse().unwrap_or(1);
                return self.inventory_view(subscriber, page, false, None).await;
            }
            ["find", query @ ..] if !query.is_empty() => {
                return self
                    .inventory_find(subscriber, &query.join(" "), 1, false)
                    .await;
            }
            ["add", entry @ ..] if !entry.is_empty() => {
                let typed = entry.join(" ");
                let Some((component, version)) = parse_manual_entry(entry) else {
                    values.set("component", typed);
                    return Ok(self.say(language, "inventory-invalid", Some(&values)));
                };
                values.set("component", display::component_name(&component));
                values.set(
                    "version",
                    version
                        .clone()
                        .unwrap_or_else(|| self.i18n.text(language, "inventory-no-version", None)),
                );
                match inventory
                    .add(subscriber.id, &component, version.as_deref())
                    .await?
                {
                    AddOutcome::Added => "inventory-added",
                    AddOutcome::InvalidComponent(_) => {
                        values.set("component", typed);
                        "inventory-invalid"
                    }
                }
            }
            ["remove", spec] => {
                values.set("count", inventory.remove(subscriber.id, spec).await?);
                "inventory-removed"
            }
            ["clear"] => {
                values.set("count", inventory.clear(subscriber.id).await?);
                let mut reply = self.say(language, "inventory-cleared", Some(&values));
                reply.replace = true;
                return Ok(reply);
            }
            _ => "inventory-usage",
        };
        Ok(self.say(language, key, Some(&values)))
    }

    /// Entries sorted by their readable name.
    async fn inventory_entries(
        &self,
        subscriber: &Subscriber,
    ) -> Result<Vec<InventoryEntry>, StoreError> {
        let mut entries = self.core.inventory.list(subscriber.id).await?;
        entries.sort_by_cached_key(|e| {
            (
                display::component_name(&e.component).to_lowercase(),
                e.version.clone(),
            )
        });
        Ok(entries)
    }

    fn entry_label(&self, language: &str, entry: &InventoryEntry) -> String {
        let version = entry
            .version
            .clone()
            .unwrap_or_else(|| self.i18n.text(language, "inventory-no-version", None));
        format!("{} {version}", display::component_name(&entry.component))
    }

    /// A page of the inventory. In edit mode every entry is a remove button.
    async fn inventory_view(
        &self,
        subscriber: &Subscriber,
        requested: usize,
        edit: bool,
        notice: Option<String>,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let entries = self.inventory_entries(subscriber).await?;
        if entries.is_empty() {
            let mut reply = self.say(language, "inventory-empty", None);
            if let Some(notice) = notice {
                reply.blocks.insert(0, Block::Text(notice));
            }
            reply.actions = vec![vec![
                Action::button(
                    self.i18n.text(language, "button-inventory-add", None),
                    "ask:inv-add".to_string(),
                ),
                Action::command(
                    self.i18n.text(language, "button-upload", None),
                    "/upload".to_string(),
                )
                .styled(ButtonStyle::Primary),
            ]];
            reply.replace = true;
            return Ok(reply);
        }
        let (current, pages, shown) = display::page(&entries, requested, INVENTORY_PAGE);
        let mut count = FluentArgs::new();
        count.set("count", entries.len());
        let mut blocks = Vec::new();
        if let Some(notice) = notice {
            blocks.push(Block::Text(notice));
        }
        blocks.push(Block::Heading(self.i18n.text(
            language,
            "inventory-header",
            Some(&count),
        )));
        let mut actions = Vec::new();
        if edit {
            blocks.push(Block::Text(self.i18n.text(
                language,
                "inventory-edit-hint",
                None,
            )));
            for entry in shown {
                let key = display::entry_key(&entry.component, entry.version.as_deref());
                actions.push(vec![Action::button(
                    format!("✕ {}", self.entry_label(language, entry)),
                    format!("inv:rm:{key}:{current}"),
                )]);
            }
        } else {
            for entry in shown {
                blocks.push(Block::Item(self.entry_label(language, entry)));
            }
            blocks.push(self.note(language, "inventory-usage", None));
        }
        let mode = if edit {
            "inv:edit:"
        } else {
            "/inventory page "
        };
        let nav = display::pager(current, pages, |p| format!("{mode}{p}"));
        if !nav.is_empty() {
            actions.push(nav);
        }
        if edit {
            actions.push(vec![Action::button(
                self.i18n.text(language, "button-done", None),
                format!("/inventory page {current}"),
            )]);
        } else {
            actions.push(vec![
                Action::button(
                    self.i18n.text(language, "button-inventory-add", None),
                    "ask:inv-add".to_string(),
                ),
                Action::button(
                    self.i18n.text(language, "button-inventory-find", None),
                    "ask:inv-find".to_string(),
                ),
            ]);
            actions.push(vec![
                Action::button(
                    self.i18n.text(language, "button-remove-entries", None),
                    format!("inv:edit:{current}"),
                ),
                Action::button(
                    self.i18n.text(language, "button-clear", None),
                    "inv:clear".to_string(),
                ),
            ]);
        }
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/inventory find <text>`: matching entries, listed once and paged; in remove mode each
    /// entry is a remove button instead (docs/architecture/platforms.md#command-set).
    pub(crate) async fn inventory_find(
        &self,
        subscriber: &Subscriber,
        query: &str,
        requested: usize,
        edit: bool,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        // Button data carries the query; Telegram limits it to 64 bytes.
        let query = truncate_bytes(query.trim(), FIND_QUERY_BYTES);
        let needle = query.to_lowercase();
        let found: Vec<InventoryEntry> = self
            .inventory_entries(subscriber)
            .await?
            .into_iter()
            .filter(|e| {
                display::component_name(&e.component)
                    .to_lowercase()
                    .contains(&needle)
            })
            .collect();
        let mut values = FluentArgs::new();
        values.set("query", query.to_string());
        values.set("count", found.len());
        if found.is_empty() {
            let mut reply = self.say(language, "inventory-find-none", Some(&values));
            reply.actions = vec![vec![Action::button(
                self.i18n.text(language, "button-inventory-find", None),
                "ask:inv-find".to_string(),
            )]];
            reply.replace = true;
            return Ok(reply);
        }
        let (current, pages, shown) = display::page(&found, requested, INVENTORY_PAGE);
        let mut blocks = vec![Block::Heading(self.i18n.text(
            language,
            "inventory-find-header",
            Some(&values),
        ))];
        let mut actions = Vec::new();
        if edit {
            blocks.push(Block::Text(self.i18n.text(
                language,
                "inventory-edit-hint",
                None,
            )));
            for entry in shown {
                let key = display::entry_key(&entry.component, entry.version.as_deref());
                actions.push(vec![Action::button(
                    format!("✕ {}", self.entry_label(language, entry)),
                    format!("inv:frm:{key}:{current}:{query}"),
                )]);
            }
        } else {
            for entry in shown {
                blocks.push(Block::Item(self.entry_label(language, entry)));
            }
        }
        let mode = u8::from(edit);
        let nav = display::pager(current, pages, |p| format!("inv:f:{p}:{mode}:{query}"));
        if !nav.is_empty() {
            actions.push(nav);
        }
        actions.push(if edit {
            vec![Action::button(
                self.i18n.text(language, "button-done", None),
                format!("inv:f:{current}:0:{query}"),
            )]
        } else {
            vec![
                Action::button(
                    self.i18n.text(language, "button-remove-entries", None),
                    format!("inv:f:{current}:1:{query}"),
                ),
                Action::button(
                    self.i18n.text(language, "button-all-inventory", None),
                    "/inventory page 1".to_string(),
                ),
            ]
        });
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// Removes the entry with button key `key`; the notice says what happened.
    async fn remove_by_key(
        &self,
        subscriber: &Subscriber,
        key: &str,
    ) -> Result<String, StoreError> {
        let language = &subscriber.language;
        let entries = self.inventory_entries(subscriber).await?;
        let entry = entries
            .iter()
            .find(|e| display::entry_key(&e.component, e.version.as_deref()) == key);
        Ok(match entry {
            Some(entry) => {
                let spec = match &entry.version {
                    Some(version) => format!("{}@{version}", entry.component),
                    None => entry.component.clone(),
                };
                self.core.inventory.remove(subscriber.id, &spec).await?;
                let mut values = FluentArgs::new();
                values.set("entry", self.entry_label(language, entry));
                self.i18n
                    .text(language, "inventory-removed-entry", Some(&values))
            }
            None => self.i18n.text(language, "inventory-entry-gone", None),
        })
    }

    /// Inventory buttons without a command equivalent: `edit:<page>`, `rm:<key>:<page>`,
    /// `clear`, and for `/inventory find` `f:<page>:<remove mode>:<query>` and
    /// `frm:<key>:<page>:<query>`.
    async fn inventory_button(
        &self,
        subscriber: &Subscriber,
        data: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        // The query comes last and may itself contain `:`.
        let parts: Vec<&str> = data.splitn(4, ':').collect();
        match parts.as_slice() {
            ["edit", page] => {
                self.inventory_view(subscriber, page.parse().unwrap_or(1), true, None)
                    .await
            }
            ["rm", key, page] => {
                let notice = self.remove_by_key(subscriber, key).await?;
                let page = page.parse::<usize>().unwrap_or(1).max(1);
                let mut reply = self
                    .inventory_view(subscriber, page, true, Some(notice.clone()))
                    .await?;
                reply.toast = Some(notice);
                Ok(reply)
            }
            ["f", page, mode, query] => {
                self.inventory_find(subscriber, query, page.parse().unwrap_or(1), *mode == "1")
                    .await
            }
            ["frm", key, page, query] => {
                let notice = self.remove_by_key(subscriber, key).await?;
                let mut reply = self
                    .inventory_find(subscriber, query, page.parse().unwrap_or(1), true)
                    .await?;
                reply.blocks.insert(0, Block::Text(notice.clone()));
                reply.toast = Some(notice);
                Ok(reply)
            }
            ["clear"] => {
                let count = self.core.inventory.list(subscriber.id).await?.len();
                let mut values = FluentArgs::new();
                values.set("count", count);
                let mut reply = self.say(language, "inventory-clear-confirm", Some(&values));
                reply.actions = vec![vec![
                    Action::command(
                        self.i18n.text(language, "button-clear-confirm", None),
                        "/inventory clear".to_string(),
                    )
                    .styled(ButtonStyle::Danger),
                    Action::button(
                        self.i18n.text(language, "button-cancel", None),
                        "/inventory page 1".to_string(),
                    ),
                ]];
                reply.replace = true;
                Ok(reply)
            }
            _ => Ok(self.say(language, "inventory-usage", None)),
        }
    }

    /// The "Details" inline action (`details:<story>`, docs/architecture/delivery.md#inline-actions):
    /// severity with CVSS and EPSS, linked identifiers, sources by name, affected packages, and
    /// related stories that are still retained.
    async fn details(&self, language: &str, story: &str) -> Result<Message, StoreError> {
        let Ok(id) = story.parse::<i64>() else {
            return Ok(self.say(language, "details-gone", None));
        };
        let database = self.core().subscribers.store();
        let Some(details) = database
            .story_details(cybersecurity_notify_bot_core::correlation::StoryId(id))
            .await?
        else {
            return Ok(self.say(language, "details-gone", None));
        };
        let view = &details.view;
        let mut blocks = vec![match &view.url {
            Some(url) => Block::Line(vec![Span::Link {
                label: details.title.clone(),
                url: url.clone(),
            }]),
            None => Block::Heading(details.title.clone()),
        }];
        let mut facts = vec![format!(
            "{} {}",
            display::severity_badge(view.severity),
            self.severity_name(language, view.severity)
        )];
        if let Some((version, score)) = &view.cvss {
            let mut values = FluentArgs::new();
            values.set("version", version.clone());
            values.set("score", format!("{score:.1}"));
            facts.push(self.i18n.text(language, "details-cvss", Some(&values)));
        }
        if let Some(epss) = view.epss {
            let mut values = FluentArgs::new();
            values.set("epss", format!("{:.1}%", epss * 100.0));
            facts.push(self.i18n.text(language, "details-epss", Some(&values)));
        }
        if view.exploited {
            facts.push(self.i18n.text(language, "details-exploited", None));
        }
        blocks.push(Block::Text(facts.join(" · ")));
        if !details.identifiers.is_empty() {
            let mut spans = vec![Span::Text(self.i18n.text(
                language,
                "details-identifiers",
                None,
            ))];
            for (i, identifier) in details.identifiers.iter().enumerate() {
                if i > 0 {
                    spans.push(Span::Text(", ".to_string()));
                }
                spans.push(display::identifier_span(identifier));
            }
            blocks.push(Block::Line(spans));
        }
        let sources: Vec<String> = details
            .sources
            .iter()
            .map(|id| {
                self.core
                    .status
                    .source_name(id)
                    .map_or_else(|| id.clone(), str::to_string)
            })
            .collect();
        let mut values = FluentArgs::new();
        values.set("sources", sources.join(", "));
        blocks.push(Block::Text(self.i18n.text(
            language,
            "details-sources",
            Some(&values),
        )));
        for (component, fixed) in details.affected {
            let mut values = FluentArgs::new();
            values.set("component", display::component_name(&component));
            let key = if fixed.is_empty() {
                "details-affected-unfixed"
            } else {
                values.set("fixed", fixed.join(", "));
                "details-affected"
            };
            blocks.push(Block::Item(self.i18n.text(language, key, Some(&values))));
        }
        for title in details.related {
            let mut values = FluentArgs::new();
            values.set("title", title);
            blocks.push(Block::Item(self.i18n.text(
                language,
                "details-related",
                Some(&values),
            )));
        }
        Ok(Message {
            blocks,
            ..Message::default()
        })
    }

    /// A mute as people read it, with the title of a muted story.
    async fn mute_text(
        &self,
        language: &str,
        scope: &str,
        value: &str,
    ) -> Result<String, StoreError> {
        if scope == "story"
            && let Ok(id) = value.parse::<i64>()
            && let Some(details) = self
                .core()
                .subscribers
                .store()
                .story_details(cybersecurity_notify_bot_core::correlation::StoryId(id))
                .await?
        {
            let mut values = FluentArgs::new();
            values.set("value", details.title);
            return Ok(self.i18n.text(language, "mute-scope-story", Some(&values)));
        }
        Ok(self.mute_label(language, scope, value))
    }

    /// A mute as people read it: decoded components, entity names.
    fn mute_label(&self, language: &str, scope: &str, value: &str) -> String {
        let mut values = FluentArgs::new();
        let shown = match scope {
            "component" => display::component_name(value),
            "component-version" => match value.rsplit_once('@') {
                Some((component, version)) => {
                    format!("{} {version}", display::component_name(component))
                }
                None => value.to_string(),
            },
            "entity" => self.entity_name(value),
            _ => value.to_string(),
        };
        values.set("value", shown);
        let key = match scope {
            "story" => "mute-scope-story-id",
            "entity" => "mute-scope-entity",
            "component-version" => "mute-scope-version",
            _ => "mute-scope-component",
        };
        self.i18n.text(language, key, Some(&values))
    }

    /// The list of mutes, each with a remove button.
    async fn mutes_view(
        &self,
        subscriber: &Subscriber,
        notice: Option<String>,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let mutes = self.core().mutes.list(subscriber.id).await?;
        let mut blocks: Vec<Block> = notice.into_iter().map(Block::Text).collect();
        if mutes.is_empty() {
            blocks.push(self.note(language, "mutes-none", None));
            return Ok(Message {
                blocks,
                replace: true,
                ..Message::default()
            });
        }
        blocks.push(Block::Heading(self.i18n.text(
            language,
            "mutes-header",
            None,
        )));
        let mut actions = Vec::new();
        for mute in mutes {
            let label = self.mute_text(language, &mute.scope, &mute.value).await?;
            let mut line = FluentArgs::new();
            line.set("mute", label.clone());
            let key = match mute.until {
                Some(until) => {
                    line.set("until", format_time(until, &subscriber.timezone));
                    "mutes-line-until"
                }
                None => "mutes-line",
            };
            blocks.push(Block::Item(self.i18n.text(language, key, Some(&line))));
            actions.push(vec![Action::command(
                format!("✕ {label}"),
                format!("/mutes remove {}", mute.id),
            )]);
        }
        blocks.push(self.note(language, "mutes-usage", None));
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    async fn mutes(&self, subscriber: &Subscriber, args: &[&str]) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let service = &self.core().mutes;
        let mut values = FluentArgs::new();
        match args {
            [] => self.mutes_view(subscriber, None).await,
            ["add", scope, value] | ["add", scope, value, _] => {
                let duration = args.get(3).copied();
                let scope = if *scope == "version" {
                    "component-version"
                } else {
                    scope
                };
                values.set("mute", self.mute_text(language, scope, value).await?);
                let key = match service.add(subscriber.id, scope, value, duration).await? {
                    Ok(None) => "mutes-added",
                    Ok(Some(until)) => {
                        values.set("until", format_time(until, &subscriber.timezone));
                        "mutes-added-until"
                    }
                    Err(_) => {
                        return Ok(Message {
                            blocks: vec![
                                Block::Text(self.i18n.text(language, "mutes-invalid", None)),
                                self.note(language, "mutes-usage", None),
                            ],
                            ..Message::default()
                        });
                    }
                };
                let mut reply = self.say(language, key, Some(&values));
                reply.toast = Some(self.i18n.text(language, key, Some(&values)));
                // Durations and undo as buttons; data that does not fit falls back to commands.
                let base = format!("/mutes add {scope} {value}");
                let mut row: Vec<Action> = [("7d", "button-mute-7d"), ("30d", "button-mute-30d")]
                    .iter()
                    .filter(|(d, _)| duration != Some(*d))
                    .map(|(d, key)| {
                        Action::command(self.i18n.text(language, key, None), format!("{base} {d}"))
                    })
                    .collect();
                if duration.is_some() {
                    row.push(Action::command(
                        self.i18n.text(language, "button-mute-forever", None),
                        base.clone(),
                    ));
                }
                if let Some(mute) = service
                    .list(subscriber.id)
                    .await?
                    .into_iter()
                    .find(|m| m.scope == scope && m.value == *value)
                {
                    row.push(Action::command(
                        self.i18n.text(language, "button-undo", None),
                        format!("/mutes remove {}", mute.id),
                    ));
                }
                reply.actions = vec![row];
                reply.replace = duration.is_some();
                Ok(reply)
            }
            ["remove", id] => {
                let Ok(id) = id.trim_start_matches('#').parse::<i64>() else {
                    return Ok(self.say(language, "mutes-usage", None));
                };
                values.set("id", id);
                let key = if service.remove(subscriber.id, id).await? {
                    "mutes-removed"
                } else {
                    "mutes-not-found"
                };
                let notice = self.i18n.text(language, key, Some(&values));
                let mut reply = self.mutes_view(subscriber, Some(notice.clone())).await?;
                reply.toast = Some(notice);
                Ok(reply)
            }
            _ => Ok(self.say(language, "mutes-usage", None)),
        }
    }

    /// `/rules`: which alerts reach the subscriber, in plain words, and the filter on top
    /// (docs/architecture/matching-and-rules.md#rules, #minimum-severity). Rules about relevance
    /// levels this build does not compute are not shown: they never match.
    async fn rules(&self, subscriber: &Subscriber, args: &[&str]) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let service = &self.core.rules;
        let saved = match args {
            [] => None,
            ["reset"] => {
                service.reset(subscriber.id).await?;
                Some(self.i18n.text(language, "rules-reset", None))
            }
            ["severity", "off"] => {
                service.set_min_severity(subscriber.id, None).await?;
                Some(self.i18n.text(language, "rules-severity-off", None))
            }
            ["severity", level] => {
                let mut values = FluentArgs::new();
                let parsed = SeverityLevel::parse(&level.to_ascii_lowercase())
                    .filter(|l| *l != SeverityLevel::Unknown);
                let Some(parsed) = parsed else {
                    values.set("level", level.to_ascii_lowercase());
                    return Ok(self.say(language, "rules-severity-invalid", Some(&values)));
                };
                service
                    .set_min_severity(subscriber.id, Some(parsed))
                    .await?;
                Some(self.i18n.text(language, "rules-severity-set", None))
            }
            ["kind", name, state] if matches!(*state, "on" | "off") => {
                let Some(kind) = EventKind::parse(&name.to_ascii_lowercase()) else {
                    let mut values = FluentArgs::new();
                    values.set("kind", name.to_ascii_lowercase());
                    return Ok(self.say(language, "rules-kind-invalid", Some(&values)));
                };
                let enabled = *state == "on";
                service.set_kind(subscriber.id, kind, enabled).await?;
                let mut values = FluentArgs::new();
                values.set("kind", self.kind_name(language, kind));
                Some(self.i18n.text(
                    language,
                    if enabled {
                        "rules-kind-on"
                    } else {
                        "rules-kind-off"
                    },
                    Some(&values),
                ))
            }
            _ => return Ok(self.say(language, "rules-usage", None)),
        };
        let mut blocks: Vec<Block> = Vec::new();
        let toast = saved.clone();
        if let Some(saved) = saved {
            blocks.push(Block::Text(saved));
            // What the change means today, from the current report.
            let report = self.core.reports.report(subscriber.id).await?;
            let total = report.stories.len() + report.held.len();
            if total > 0 {
                let mut values = FluentArgs::new();
                values.set("shown", report.stories.len());
                values.set("total", total);
                blocks.push(Block::Text(self.i18n.text(
                    language,
                    "rules-impact",
                    Some(&values),
                )));
            }
        }
        let (rules, defaults) = service.effective(subscriber.id).await?;
        let header = if defaults {
            "rules-header-default"
        } else {
            "rules-header"
        };
        blocks.push(Block::Heading(self.i18n.text(language, header, None)));
        for rule in rules.iter().filter(|r| {
            r.conditions.relevance.is_empty()
                || r.conditions.relevance.iter().any(|l| l.is_computed())
        }) {
            blocks.push(Block::Item(self.rule_line(language, rule)));
        }
        let min = service.min_severity(subscriber.id).await?;
        let mut values = FluentArgs::new();
        values.set("filter", self.filter_name(language, min));
        blocks.push(Block::Text(self.i18n.text(
            language,
            "rules-filter",
            Some(&values),
        )));
        blocks.push(self.note(language, "rules-usage", None));
        let filter_button = |level: Option<SeverityLevel>, key: &str| {
            let name = self.i18n.text(language, key, None);
            let label = if min == level {
                format!("✓ {name}")
            } else {
                name
            };
            let arg = level.map_or("off", SeverityLevel::as_str);
            Action::command(label, format!("/rules severity {arg}"))
        };
        // One toggle per kind of alert that is not about a package: news, breaches, attacks,
        // and outages.
        let kind_buttons: Vec<Action> = TOGGLE_KINDS
            .iter()
            .map(|kind| {
                let off = cybersecurity_notify_bot_core::rules::kind_is_off(&rules, *kind);
                let mut args = FluentArgs::new();
                args.set("kind", self.kind_name(language, *kind));
                Action::command(
                    self.i18n.text(
                        language,
                        if off {
                            "button-kind-off"
                        } else {
                            "button-kind-on"
                        },
                        Some(&args),
                    ),
                    format!(
                        "/rules kind {} {}",
                        kind.as_str(),
                        if off { "on" } else { "off" }
                    ),
                )
            })
            .collect();
        let mut actions = vec![
            vec![
                filter_button(None, "button-filter-all"),
                filter_button(Some(SeverityLevel::Medium), "button-filter-medium"),
            ],
            vec![
                filter_button(Some(SeverityLevel::High), "button-filter-high"),
                filter_button(Some(SeverityLevel::Critical), "button-filter-critical"),
            ],
        ];
        actions.extend(kind_buttons.chunks(2).map(<[Action]>::to_vec));
        if !defaults {
            actions.push(vec![Action::command(
                self.i18n.text(language, "button-rules-reset", None),
                "/rules reset".to_string(),
            )]);
        }
        Ok(Message {
            blocks,
            actions,
            replace: true,
            toast,
            ..Message::default()
        })
    }

    /// One rule as a line: what it is about, then when it alerts.
    fn rule_line(
        &self,
        language: &str,
        rule: &cybersecurity_notify_bot_core::matching::Rule,
    ) -> String {
        let conditions = &rule.conditions;
        let simple_relevance = conditions.relevance.len() == 1
            && RuleMatch {
                relevance: Vec::new(),
                ..conditions.clone()
            } == RuleMatch::default();
        let only_exploited = *conditions
            == RuleMatch {
                exploited: Some(true),
                ..RuleMatch::default()
            };
        let about_news = *conditions
            == RuleMatch {
                relevance: vec![Relevance::Product, Relevance::Technology],
                kind: vec![EventKind::News],
                ..RuleMatch::default()
            };
        let org_rule = |kinds: &[EventKind]| {
            *conditions
                == RuleMatch {
                    relevance: vec![Relevance::Organization],
                    kind: kinds.to_vec(),
                    ..RuleMatch::default()
                }
        };
        let what = if only_exploited {
            self.i18n.text(language, "rules-what-exploited", None)
        } else if org_rule(&[EventKind::Breach, EventKind::Attack]) {
            self.i18n
                .text(language, "rules-what-organization-incident", None)
        } else if org_rule(&[EventKind::Outage]) {
            self.i18n
                .text(language, "rules-what-organization-outage", None)
        } else if about_news {
            self.i18n.text(language, "rules-what-news", None)
        } else if simple_relevance {
            self.i18n.text(
                language,
                &format!("rules-what-{}", conditions.relevance[0].as_str()),
                None,
            )
        } else {
            let mut values = FluentArgs::new();
            values.set("conditions", self.rule_conditions(language, conditions));
            self.i18n.text(language, "rules-what-custom", Some(&values))
        };
        let mut values = FluentArgs::new();
        values.set("what", what);
        let key = match (rule.action, rule.min_severity) {
            (RuleAction::Ignore, _) => "rules-line-ignore",
            (RuleAction::Notify, None) => "rules-line-always",
            (RuleAction::Notify, Some(level)) => {
                values.set("badge", display::severity_badge(level));
                values.set("level", self.severity_name(language, level));
                "rules-line-from"
            }
        };
        self.i18n.text(language, key, Some(&values))
    }

    /// A kind of alert's localized name (`News`).
    fn kind_name(&self, language: &str, kind: EventKind) -> String {
        self.i18n
            .text(language, &format!("kind-{}", kind.as_str()), None)
    }

    /// A severity level's localized name in running text (`high`).
    fn severity_name(&self, language: &str, level: SeverityLevel) -> String {
        self.i18n
            .text(language, &format!("level-{}", level.as_str()), None)
    }

    /// A rule's conditions in words.
    fn rule_conditions(&self, language: &str, conditions: &RuleMatch) -> String {
        let text = |key: &str, args: Option<&FluentArgs<'_>>| self.i18n.text(language, key, args);
        let mut parts = Vec::new();
        if conditions.exploited == Some(true) {
            parts.push(text("cond-exploited", None));
        }
        if conditions.exploit_available == Some(true) {
            parts.push(text("cond-exploit-available", None));
        }
        if !conditions.relevance.is_empty() {
            let levels: Vec<String> = conditions
                .relevance
                .iter()
                .map(|r| text(&format!("relevance-{}", r.as_str()), None))
                .collect();
            parts.push(levels.join(text("cond-or", None).as_str()));
        }
        if !conditions.kind.is_empty() {
            let kinds: Vec<String> = conditions
                .kind
                .iter()
                .map(|k| text(&format!("kind-{}", k.as_str()), None).to_lowercase())
                .collect();
            let mut args = FluentArgs::new();
            args.set("kinds", kinds.join(text("cond-or", None).as_str()));
            parts.push(text("cond-kind", Some(&args)));
        }
        if let Some(entity) = &conditions.entity {
            let mut args = FluentArgs::new();
            args.set("name", self.mute_label(language, "entity", entity));
            parts.push(text("cond-entity", Some(&args)));
        }
        if let Some(component) = &conditions.component {
            let mut args = FluentArgs::new();
            args.set("name", display::component_name(component));
            parts.push(text("cond-component", Some(&args)));
        }
        if !conditions.source.is_empty() {
            let mut args = FluentArgs::new();
            args.set("sources", conditions.source.join(", "));
            parts.push(text("cond-source", Some(&args)));
        }
        if let Some(min) = conditions.min_epss {
            let mut args = FluentArgs::new();
            args.set("epss", format!("{:.0}%", min * 100.0));
            parts.push(text("cond-epss", Some(&args)));
        }
        if parts.is_empty() {
            return text("cond-any", None);
        }
        parts.join(text("cond-and", None).as_str())
    }

    /// Catalog entries whose name or an alias contains `query`, for "did you mean" buttons.
    fn suggestions(&self, query: &str) -> Vec<Action> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        self.core
            .watches
            .taxonomy()
            .entities()
            .filter(|e| {
                e.name.to_lowercase().contains(&needle)
                    || e.aliases.iter().any(|a| a.to_lowercase().contains(&needle))
                    || needle.contains(&e.name.to_lowercase())
            })
            .take(SUGGESTIONS)
            .map(|e| Action::command(format!("➕ {}", e.name), format!("/watch {}", e.id)))
            .collect()
    }

    /// The reply to a name that is not in the catalog: similar names as buttons, never the whole
    /// catalog, which grows with every technology, product, and organization added.
    fn watch_unknown(&self, language: &str, query: &str) -> Message {
        let mut values = FluentArgs::new();
        values.set("query", query.to_string());
        let found = self.suggestions(query);
        let key = if found.is_empty() {
            "watch-unknown"
        } else {
            "watch-unknown-suggest"
        };
        let mut reply = self.say(language, key, Some(&values));
        reply.actions = found.chunks(2).map(<[Action]>::to_vec).collect();
        // Anything else can be watched as an organization: offered as a button for short names.
        let name = query
            .trim()
            .strip_prefix("org ")
            .unwrap_or(query.trim())
            .trim();
        if org_id(name).is_some() && name.chars().count() <= MAX_ORG_BUTTON {
            let mut args = FluentArgs::new();
            args.set("name", name.to_string());
            reply.actions.push(vec![Action::command(
                self.i18n.text(language, "button-watch-as-org", Some(&args)),
                format!("/watch org {name}"),
            )]);
        }
        reply.actions.push(vec![Action::command(
            self.i18n.text(language, "button-browse-catalog", None),
            "/watch".to_string(),
        )]);
        reply
    }

    async fn watch(&self, subscriber: &Subscriber, query: &str) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        if query.is_empty() {
            return self.catalog_view(subscriber, 1).await;
        }
        let mut values = FluentArgs::new();
        let key = match self.core.watches.watch(subscriber.id, query).await? {
            WatchOutcome::Added(entity) => {
                values.set("name", entity.name);
                "watch-added"
            }
            WatchOutcome::AlreadyWatched(entity) => {
                values.set("name", entity.name);
                "watch-already"
            }
            WatchOutcome::Unknown => return Ok(self.watch_unknown(language, query)),
        };
        let notice = self.i18n.text(language, key, Some(&values));
        let mut reply = self.watching(subscriber, 1, Some(notice.clone())).await?;
        reply.toast = Some(notice);
        Ok(reply)
    }

    async fn unwatch(&self, subscriber: &Subscriber, query: &str) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        if query.is_empty() {
            return self.watching(subscriber, 1, None).await;
        }
        let mut values = FluentArgs::new();
        let key = match self.core.watches.unwatch(subscriber.id, query).await? {
            UnwatchOutcome::Removed(entity) => {
                values.set("name", entity.name);
                "unwatch-removed"
            }
            UnwatchOutcome::NotWatched(entity) => {
                values.set("name", entity.name);
                "unwatch-not-watched"
            }
            UnwatchOutcome::Unknown => return Ok(self.watch_unknown(language, query)),
        };
        let notice = self.i18n.text(language, key, Some(&values));
        let mut reply = self.watching(subscriber, 1, Some(notice.clone())).await?;
        reply.toast = Some(notice);
        Ok(reply)
    }

    /// What the subscriber watches, one page at a time, each with a stop button.
    async fn watching(
        &self,
        subscriber: &Subscriber,
        requested: usize,
        notice: Option<String>,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let watches = self.core.watches.list(subscriber.id).await?;
        let mut blocks: Vec<Block> = notice.into_iter().map(Block::Text).collect();
        let mut actions = Vec::new();
        if watches.is_empty() {
            blocks.push(Block::Text(self.i18n.text(language, "watching-none", None)));
        } else {
            let (current, pages, shown) = display::page(&watches, requested, WATCH_PAGE);
            let mut count = FluentArgs::new();
            count.set("count", watches.len());
            blocks.push(Block::Heading(self.i18n.text(
                language,
                "watching-header",
                Some(&count),
            )));
            let mut stops = Vec::new();
            for (id, name, origin) in shown {
                let mut values = FluentArgs::new();
                values.set("name", name.clone());
                values.set(
                    "origin",
                    match origin {
                        WatchOrigin::Manual => "manual",
                        WatchOrigin::Derived => "derived",
                    },
                );
                let line = self.i18n.text(language, "watching-line", Some(&values));
                blocks.push(Block::Item(if id.starts_with("org:") {
                    format!("🏢 {line}")
                } else {
                    line
                }));
                stops.push(Action::command(
                    format!("✕ {name}"),
                    format!("/unwatch {id}"),
                ));
            }
            actions.extend(stops.chunks(2).map(<[Action]>::to_vec));
            let nav = display::pager(current, pages, |p| format!("/watching page {p}"));
            if !nav.is_empty() {
                actions.push(nav);
            }
            blocks.push(Block::Text(self.i18n.text(language, "watching-hint", None)));
        }
        actions.push(vec![Action::command(
            self.i18n.text(language, "button-watch-more", None),
            "/watch".to_string(),
        )]);
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    /// `/watch` without a name: the catalog entries not watched yet, one page at a time.
    async fn catalog_view(
        &self,
        subscriber: &Subscriber,
        requested: usize,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let watched: Vec<String> = self
            .core
            .watches
            .list(subscriber.id)
            .await?
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        let mut available: Vec<_> = self
            .core
            .watches
            .taxonomy()
            .entities()
            .filter(|e| !watched.contains(&e.id))
            .collect();
        available.sort_by_cached_key(|e| e.name.to_lowercase());
        let mut blocks = vec![self.note(language, "watch-usage", None)];
        if available.is_empty() {
            blocks.push(Block::Text(self.i18n.text(language, "watch-all", None)));
            return Ok(Message {
                blocks,
                replace: true,
                ..Message::default()
            });
        }
        let (current, pages, shown) = display::page(&available, requested, CATALOG_PAGE);
        let buttons: Vec<Action> = shown
            .iter()
            .map(|e| Action::command(format!("➕ {}", e.name), format!("/watch {}", e.id)))
            .collect();
        let mut actions: Vec<Vec<Action>> = buttons.chunks(2).map(<[Action]>::to_vec).collect();
        let nav = display::pager(current, pages, |p| format!("cat:{p}"));
        if !nav.is_empty() {
            actions.push(nav);
        }
        actions.push(vec![Action::button(
            self.i18n.text(language, "button-watch-search", None),
            "ask:watch".to_string(),
        )]);
        Ok(Message {
            blocks,
            actions,
            replace: true,
            ..Message::default()
        })
    }

    async fn invite(&self, admin: &Subscriber) -> Result<Message, StoreError> {
        let (code, expires) = self.core.subscribers.create_invite(admin.id).await?;
        let language = &admin.language;
        let mut values = FluentArgs::new();
        values.set("code", code.clone());
        values.set("expires", format_time(expires, &admin.timezone));
        let mut message = Message::text([
            self.i18n.text(language, "invite-created", Some(&values)),
            self.i18n
                .text(language, "invite-instructions", Some(&values)),
        ]);
        message.actions = vec![vec![Action::copy(
            self.i18n.text(language, "button-copy-code", None),
            code.clone(),
        )]];
        message.generated_code = Some(GeneratedCode {
            kind: CodeKind::Invite,
            value: code,
        });
        Ok(message)
    }

    /// `/subscribers`: every subscriber, and a remove button for each one but the admin.
    async fn list(&self, admin: &Subscriber) -> Result<Message, StoreError> {
        let language = &admin.language;
        let all = self.core.subscribers.list().await?;
        let mut count = FluentArgs::new();
        count.set("count", all.len());
        let mut blocks = vec![Block::Heading(self.i18n.text(
            language,
            "subscribers-header",
            Some(&count),
        ))];
        let mut buttons = Vec::new();
        for summary in all {
            let s = &summary.subscriber;
            let role_key = match s.role {
                Role::Admin => "role-admin",
                Role::Member => "role-member",
            };
            let mut values = FluentArgs::new();
            values.set("id", s.id.0);
            values.set("role", self.i18n.text(language, role_key, None));
            values.set("language", s.language.clone());
            values.set("since", s.created_at.strftime("%Y-%m-%d").to_string());
            values.set("active", if summary.active { "yes" } else { "no" });
            blocks.push(Block::Item(self.i18n.text(
                language,
                "subscribers-line",
                Some(&values),
            )));
            if s.id != admin.id {
                buttons.push(Action::button(
                    format!("✕ #{}", s.id.0),
                    format!("sub:rm:{}", s.id.0),
                ));
            }
        }
        if !buttons.is_empty() {
            blocks.push(Block::Text(self.i18n.text(
                language,
                "subscribers-hint",
                None,
            )));
        }
        Ok(Message {
            blocks,
            actions: buttons.chunks(4).map(<[Action]>::to_vec).collect(),
            replace: true,
            ..Message::default()
        })
    }

    /// Asks before removing subscriber `id` with a button.
    fn remove_confirm(&self, language: &str, id: &str) -> Message {
        let Ok(id) = id.parse::<i64>() else {
            return self.say(language, "remove-usage", None);
        };
        let mut values = FluentArgs::new();
        values.set("id", id);
        let mut reply = self.say(language, "subscribers-remove-confirm", Some(&values));
        reply.actions = vec![vec![
            Action::command(
                self.i18n.text(language, "button-remove-confirm", None),
                format!("/remove {id}"),
            )
            .styled(ButtonStyle::Danger),
            Action::button(
                self.i18n.text(language, "button-cancel", None),
                "/subscribers".to_string(),
            ),
        ]];
        reply.replace = true;
        reply
    }

    async fn remove(&self, admin: &Subscriber, args: &[&str]) -> Result<Message, StoreError> {
        let language = &admin.language;
        let Some(id) = args
            .first()
            .map(|a| a.trim_start_matches('#'))
            .and_then(|a| a.parse::<i64>().ok())
        else {
            return Ok(self.say(language, "remove-usage", None));
        };
        let mut values = FluentArgs::new();
        values.set("id", id);
        let key = match self
            .core
            .subscribers
            .remove(admin.id, SubscriberId(id))
            .await?
        {
            RemoveOutcome::Removed => "remove-done",
            RemoveOutcome::NotFound => "remove-not-found",
            RemoveOutcome::IsSelf => "remove-self",
        };
        Ok(self.say(language, key, Some(&values)))
    }
}

/// A time as a subscriber reads it, in their time zone (`/timezone`): `2026-11-30 20:03 UTC`, or
/// `2026-11-30 17:03 (Buenos Aires)` for another zone.
pub(crate) fn format_time(timestamp: Timestamp, timezone: &str) -> String {
    match zone(timezone) {
        Some(tz) => format!(
            "{} ({})",
            timestamp.to_zoned(tz).strftime("%Y-%m-%d %H:%M"),
            zone_label(timezone)
        ),
        None => timestamp.strftime("%Y-%m-%d %H:%M UTC").to_string(),
    }
}

/// A date in the subscriber's time zone.
pub(crate) fn format_date(timestamp: Timestamp, timezone: &str) -> String {
    match zone(timezone) {
        Some(tz) => timestamp.to_zoned(tz).strftime("%Y-%m-%d").to_string(),
        None => timestamp.strftime("%Y-%m-%d").to_string(),
    }
}

/// The IANA zone `name`, unless it is UTC or unknown.
fn zone(name: &str) -> Option<jiff::tz::TimeZone> {
    if name.eq_ignore_ascii_case("UTC") {
        return None;
    }
    jiff::tz::TimeZone::get(name).ok()
}

/// `America/Argentina/Buenos_Aires` as `Buenos Aires`.
pub(crate) fn zone_label(name: &str) -> String {
    name.rsplit('/').next().unwrap_or(name).replace('_', " ")
}

/// Most bytes of a query carried in button data (Telegram allows 64 bytes in all).
const FIND_QUERY_BYTES: usize = 32;

/// `text` cut to at most `max` bytes, at a character boundary.
fn truncate_bytes(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
