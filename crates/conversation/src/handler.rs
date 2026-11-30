// SPDX-License-Identifier: MIT

//! Command handling: resolves the chat, checks permissions, runs the command through core
//! services, and replies with localized messages.

use cybersecurity_notify_bot_core::app::{Core, Store};
use cybersecurity_notify_bot_core::inventory::{
    AddOutcome, InventoryEntry, MAX_COMPONENTS, MAX_UPLOAD_BYTES, UploadChoice, UploadOutcome,
};
use cybersecurity_notify_bot_core::matching::{RuleAction, RuleMatch};
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::{
    EndpointRef, Joined, RemoveOutcome, Role, Subscriber, SubscriberId, Subscribers,
};
use cybersecurity_notify_bot_core::watches::{UnwatchOutcome, WatchOrigin, WatchOutcome};
use cybersecurity_notify_bot_model::SeverityLevel;
use fluent_bundle::FluentArgs;
use jiff::Timestamp;

use crate::commands::{self, CommandSpec, Group, Permission};
use crate::display;
use crate::i18n::{I18n, REFERENCE_LANGUAGE};
use crate::message::{Action, Block, CodeKind, GeneratedCode, Message};

/// Inventory entries per page.
const INVENTORY_PAGE: usize = 15;
/// Watched entities per page of `/watching`.
const WATCH_PAGE: usize = 10;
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

/// The conversation layer.
pub struct Conversation<S> {
    core: Core<S>,
    i18n: I18n,
    about: About,
}

impl<S: Store> Conversation<S> {
    /// Creates the conversation layer.
    pub fn new(core: Core<S>, i18n: I18n, about: About) -> Self {
        Self { core, i18n, about }
    }

    /// The core services.
    pub fn core(&self) -> &Core<S> {
        &self.core
    }

    /// Whether `endpoint` belongs to an admin, for platforms that show admins more commands.
    pub async fn is_admin(&self, endpoint: &EndpointRef) -> bool {
        matches!(
            self.core.subscribers.resolve(endpoint).await,
            Ok(Some(subscriber)) if subscriber.role == Role::Admin
        )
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
        let Some(line) = commands::parse(&incoming.text) else {
            // Registered subscribers always get an answer (platforms.md#conversation-layer).
            let text = incoming.text.trim();
            return Ok(match &resolved {
                Some(subscriber) if !text.is_empty() => Some(self.plain_text(subscriber, text)),
                _ => None,
            });
        };
        let Some(subscriber) = resolved else {
            return self.unregistered(incoming, &line).await;
        };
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
            "start" => self.home(&language),
            "help" => self.help(&subscriber, &line.args),
            "about" => self.about(&language),
            "language" => self.language(&subscriber, &line.args).await?,
            "upload" => match line.args.as_slice() {
                [choice] => self.upload_choice(&subscriber, choice).await?,
                _ => self.upload_prompt(&language),
            },
            "inventory" => self.inventory(&subscriber, &line.args).await?,
            "report" => self.report(&subscriber, &line.args).await?,
            "rules" => self.rules(&subscriber, &line.args).await?,
            "mutes" => self.mutes(&subscriber, &line.args).await?,
            "status" => self.status(&language).await?,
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
            "subscribers" => self.list(&language).await?,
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

    fn say(&self, language: &str, key: &str, args: Option<&FluentArgs<'_>>) -> Message {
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
    fn home(&self, language: &str) -> Message {
        let mut reply = self.say(language, "start-home", None);
        reply.actions = self.menu(language);
        reply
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
            generated_code: None,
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
            generated_code: None,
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
                return self.inventory_find(subscriber, &query.join(" ")).await;
            }
            ["add", component] | ["add", component, _] => {
                let version = args.get(2).copied();
                values.set("component", (*component).to_string());
                values.set(
                    "version",
                    version.map_or_else(
                        || self.i18n.text(language, "inventory-no-version", None),
                        str::to_string,
                    ),
                );
                match inventory.add(subscriber.id, component, version).await? {
                    AddOutcome::Added => "inventory-added",
                    AddOutcome::InvalidComponent(_) => "inventory-invalid",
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
            generated_code: None,
        })
    }

    /// `/inventory find <text>`: matching entries, each with a remove button.
    async fn inventory_find(
        &self,
        subscriber: &Subscriber,
        query: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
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
            return Ok(self.say(language, "inventory-find-none", Some(&values)));
        }
        let mut blocks = vec![Block::Heading(self.i18n.text(
            language,
            "inventory-find-header",
            Some(&values),
        ))];
        let mut actions = Vec::new();
        for entry in found.iter().take(INVENTORY_PAGE) {
            blocks.push(Block::Item(self.entry_label(language, entry)));
            let key = display::entry_key(&entry.component, entry.version.as_deref());
            actions.push(vec![Action::button(
                format!("✕ {}", self.entry_label(language, entry)),
                format!("inv:rm:{key}:0"),
            )]);
        }
        if found.len() > INVENTORY_PAGE {
            let mut more = FluentArgs::new();
            more.set("count", found.len() - INVENTORY_PAGE);
            blocks.push(Block::Text(self.i18n.text(
                language,
                "inventory-more",
                Some(&more),
            )));
        }
        Ok(Message {
            blocks,
            actions,
            ..Message::default()
        })
    }

    /// Inventory buttons without a command equivalent: `edit:<page>`, `rm:<key>:<page>`, `clear`.
    async fn inventory_button(
        &self,
        subscriber: &Subscriber,
        data: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let parts: Vec<&str> = data.split(':').collect();
        match parts.as_slice() {
            ["edit", page] => {
                self.inventory_view(subscriber, page.parse().unwrap_or(1), true, None)
                    .await
            }
            ["rm", key, page] => {
                let entries = self.inventory_entries(subscriber).await?;
                let entry = entries
                    .iter()
                    .find(|e| display::entry_key(&e.component, e.version.as_deref()) == *key);
                let notice = match entry {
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
                };
                match page.parse::<usize>() {
                    Ok(page) if page > 0 => {
                        self.inventory_view(subscriber, page, true, Some(notice))
                            .await
                    }
                    _ => {
                        let mut reply = Message::text([notice]);
                        reply.replace = true;
                        Ok(reply)
                    }
                }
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
                    ),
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

    /// The "Details" inline action (`details:<story>`): sources, identifiers, affected
    /// components, and related stories that are still retained.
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
        let mut blocks = vec![Block::Heading(details.title)];
        let mut values = FluentArgs::new();
        values.set("ids", details.identifiers.join(", "));
        blocks.push(Block::Text(self.i18n.text(
            language,
            "details-identifiers",
            Some(&values),
        )));
        let mut values = FluentArgs::new();
        values.set("sources", details.sources.join(", "));
        blocks.push(Block::Text(self.i18n.text(
            language,
            "details-sources",
            Some(&values),
        )));
        for (component, fixed) in details.affected {
            let mut values = FluentArgs::new();
            values.set("component", component);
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
            "entity" => self
                .core
                .watches
                .taxonomy()
                .get(value)
                .map_or_else(|| value.to_string(), |e| e.name.clone()),
            _ => value.to_string(),
        };
        values.set("value", shown);
        let key = match scope {
            "story" => "mute-scope-story",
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
            let label = self.mute_label(language, &mute.scope, &mute.value);
            let mut line = FluentArgs::new();
            line.set("mute", label.clone());
            let key = match mute.until {
                Some(until) => {
                    line.set("until", format_time(until));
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
            generated_code: None,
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
                values.set("mute", self.mute_label(language, scope, value));
                let key = match service.add(subscriber.id, scope, value, duration).await? {
                    Ok(None) => "mutes-added",
                    Ok(Some(until)) => {
                        values.set("until", format_time(until));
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
                self.mutes_view(subscriber, Some(notice)).await
            }
            _ => Ok(self.say(language, "mutes-usage", None)),
        }
    }

    async fn rules(&self, subscriber: &Subscriber, args: &[&str]) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let service = &self.core.rules;
        let notice = match args {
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
                values.set("level", self.severity_name(language, parsed));
                service
                    .set_min_severity(subscriber.id, Some(parsed))
                    .await?;
                Some(
                    self.i18n
                        .text(language, "rules-severity-set", Some(&values)),
                )
            }
            _ => return Ok(self.say(language, "rules-usage", None)),
        };
        let (rules, defaults) = service.effective(subscriber.id).await?;
        let mut blocks: Vec<Block> = notice.into_iter().map(Block::Text).collect();
        let header = if defaults {
            "rules-header-default"
        } else {
            "rules-header"
        };
        blocks.push(Block::Heading(self.i18n.text(language, header, None)));
        for rule in &rules {
            let mut values = FluentArgs::new();
            values.set(
                "conditions",
                self.rule_conditions(language, &rule.conditions),
            );
            let key = match (rule.action, rule.min_severity) {
                (RuleAction::Ignore, _) => "rule-ignore",
                (RuleAction::Notify, None) => "rule-notify",
                (RuleAction::Notify, Some(level)) => {
                    values.set("level", self.severity_name(language, level));
                    "rule-notify-min"
                }
            };
            blocks.push(Block::Item(self.i18n.text(language, key, Some(&values))));
        }
        let min = service.min_severity(subscriber.id).await?;
        let mut values = FluentArgs::new();
        let key = match min {
            Some(level) => {
                values.set("level", self.severity_name(language, level));
                "rules-min-severity"
            }
            None => "rules-min-severity-none",
        };
        blocks.push(Block::Text(self.i18n.text(language, key, Some(&values))));
        blocks.push(self.note(language, "rules-usage", None));
        let level_button = |level: Option<SeverityLevel>| {
            let (name, arg) = match level {
                Some(level) => (
                    format!(
                        "{} {}",
                        display::severity_badge(level),
                        self.severity_name(language, level)
                    ),
                    level.as_str(),
                ),
                None => (self.i18n.text(language, "button-severity-off", None), "off"),
            };
            let label = if min == level {
                format!("✓ {name}")
            } else {
                name
            };
            Action::command(label, format!("/rules severity {arg}"))
        };
        let mut actions = vec![
            vec![
                level_button(Some(SeverityLevel::Critical)),
                level_button(Some(SeverityLevel::High)),
            ],
            vec![
                level_button(Some(SeverityLevel::Medium)),
                level_button(Some(SeverityLevel::Low)),
                level_button(None),
            ],
        ];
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
            generated_code: None,
        })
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
        self.watching(subscriber, 1, Some(notice)).await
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
        self.watching(subscriber, 1, Some(notice)).await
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
                blocks.push(Block::Item(self.i18n.text(
                    language,
                    "watching-line",
                    Some(&values),
                )));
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
            generated_code: None,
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
        Ok(Message {
            blocks,
            actions,
            replace: true,
            generated_code: None,
        })
    }

    async fn invite(&self, admin: &Subscriber) -> Result<Message, StoreError> {
        let (code, expires) = self.core.subscribers.create_invite(admin.id).await?;
        let language = &admin.language;
        let mut values = FluentArgs::new();
        values.set("code", code.clone());
        values.set("expires", format_time(expires));
        let mut message = Message::text([
            self.i18n.text(language, "invite-created", Some(&values)),
            self.i18n
                .text(language, "invite-instructions", Some(&values)),
        ]);
        message.generated_code = Some(GeneratedCode {
            kind: CodeKind::Invite,
            value: code,
        });
        Ok(message)
    }

    async fn list(&self, language: &str) -> Result<Message, StoreError> {
        let all = self.core.subscribers.list().await?;
        let mut count = FluentArgs::new();
        count.set("count", all.len());
        let mut blocks = vec![Block::Heading(self.i18n.text(
            language,
            "subscribers-header",
            Some(&count),
        ))];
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
        }
        Ok(Message {
            blocks,
            ..Message::default()
        })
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

/// Times shown to subscribers; the MVP shows UTC.
pub(crate) fn format_time(timestamp: Timestamp) -> String {
    timestamp.strftime("%Y-%m-%d %H:%M UTC").to_string()
}
