// SPDX-License-Identifier: MIT

//! Telegram platform plugin: Bot API long polling (outbound connections only), private chats,
//! commands, buttons, uploads, and endpoint lifecycle
//! (docs/architecture/platforms.md#platform-plugins, #planned-platforms).

pub mod render;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use cybersecurity_notify_bot_conversation::commands::{COMMANDS, Permission};
use cybersecurity_notify_bot_conversation::message::{CodeKind, Span};
use cybersecurity_notify_bot_conversation::{
    Attachment, Block, ChatKind, Conversation, Incoming, Message,
};
use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::inventory::MAX_UPLOAD_BYTES;
use cybersecurity_notify_bot_core::ports::{Platform, SendError};
use cybersecurity_notify_bot_core::subscribers::EndpointRef;
use teloxide_core::errors::{ApiError, RequestError};
use teloxide_core::payloads::setters::*;
use teloxide_core::requests::Requester;
use teloxide_core::types::{
    AllowedUpdate, BotCommand, BotCommandScope, CallbackQuery, ChatAction, ChatId, ChatMemberKind,
    ChatMemberUpdated, CopyTextButton, ForceReply, InlineKeyboardButton, InlineKeyboardMarkup,
    InputFile, LinkPreviewOptions, MessageId, ParseMode, ReactionType, Recipient, ReplyParameters,
    Update, UpdateKind,
};
use teloxide_core::{Bot, net};

use crate::render::{Rendered, render};

/// The platform ID stored in endpoints.
pub const PLATFORM: &str = "telegram";

/// Seconds a `getUpdates` request waits for updates.
const POLL_TIMEOUT_SECS: u32 = 30;

/// Delay before polling again after a failed `getUpdates`.
const POLL_RETRY: Duration = Duration::from_secs(5);

/// A Telegram bot.
pub struct Telegram {
    bot: Bot,
    token: String,
    /// Per chat, the role and language its command menu was last set for in this run.
    menus: Mutex<HashMap<i64, (bool, String)>>,
    /// The bot's username, from `getMe`, for invite links.
    username: OnceLock<String>,
}

impl Telegram {
    /// A bot for `token`. The HTTP client waits longer than a long-polling request lasts.
    pub fn new(token: &str) -> Result<Self, String> {
        let client = net::default_reqwest_settings()
            .timeout(Duration::from_secs(u64::from(POLL_TIMEOUT_SECS) + 15))
            .build()
            .map_err(|e| format!("cannot build the Telegram HTTP client: {e}"))?;
        Ok(Self {
            bot: Bot::with_client(token, client),
            menus: Mutex::new(HashMap::new()),
            username: OnceLock::new(),
            token: token.to_string(),
        })
    }

    /// The same bot against another Bot API server: a self-hosted Bot API server, or a test
    /// double.
    pub fn with_api_url(self, url: &str) -> Result<Self, String> {
        let url = url
            .parse()
            .map_err(|e| format!("invalid Bot API URL {url}: {e}"))?;
        Ok(Self {
            bot: self.bot.set_api_url(url),
            token: self.token,
            menus: self.menus,
            username: self.username,
        })
    }

    /// An error message with the token removed, for logs and stored attempt errors.
    fn describe(&self, error: &impl std::fmt::Display) -> String {
        error.to_string().replace(&self.token, "<token>")
    }

    /// Maps a Bot API failure to a delivery outcome.
    fn send_error(&self, error: &RequestError) -> SendError {
        match error {
            RequestError::Api(
                ApiError::BotBlocked
                | ApiError::ChatNotFound
                | ApiError::UserDeactivated
                | ApiError::BotKicked
                | ApiError::BotKickedFromSupergroup
                | ApiError::CantInitiateConversation,
            ) => SendError::EndpointGone,
            other => SendError::Temporary(self.describe(other)),
        }
    }

    /// Sends a rendered message to a chat: every part in order, buttons on the last one.
    pub async fn send_rendered(&self, address: &str, rendered: &Rendered) -> Result<(), SendError> {
        self.send_rendered_to(address, rendered, None).await
    }

    /// Like [`Self::send_rendered`], with the first part anchored as a reply to `reply_to`.
    async fn send_rendered_to(
        &self,
        address: &str,
        rendered: &Rendered,
        reply_to: Option<MessageId>,
    ) -> Result<(), SendError> {
        let chat: i64 = address
            .parse()
            .map_err(|_| SendError::Temporary(format!("not a Telegram chat ID: {address}")))?;
        let last = rendered.parts.len().saturating_sub(1);
        for (i, part) in rendered.parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            if i == last
                && let Some(markup) = styled_keyboard(rendered)
            {
                let mut body = serde_json::json!({
                    "chat_id": chat,
                    "text": part,
                    "parse_mode": "HTML",
                    "link_preview_options": {"is_disabled": true},
                    "reply_markup": markup,
                });
                if let (0, Some(message)) = (i, reply_to) {
                    body["reply_parameters"] = serde_json::json!({
                        "message_id": message.0,
                        "allow_sending_without_reply": true,
                    });
                }
                self.raw("sendMessage", &body)
                    .await
                    .map_err(|e| self.raw_send_error(&e))?;
                continue;
            }
            let mut request = self
                .bot
                .send_message(ChatId(chat), part.clone())
                .parse_mode(ParseMode::Html)
                .link_preview_options(no_preview())
                .disable_notification(false);
            if let (0, Some(message)) = (i, reply_to) {
                request = request.reply_parameters(ReplyParameters {
                    allow_sending_without_reply: Some(true),
                    ..ReplyParameters::new(message)
                });
            }
            if i == last && !rendered.buttons.is_empty() {
                request = request.reply_markup(keyboard(rendered));
            } else if i == last
                && let Some(placeholder) = &rendered.prompt
            {
                // Opens the reply field, so the answer is one tap away.
                request = request.reply_markup(
                    ForceReply::new().input_field_placeholder(Some(placeholder.clone())),
                );
            }
            request.await.map_err(|e| self.send_error(&e))?;
        }
        for (name, bytes) in &rendered.files {
            let file = InputFile::memory(bytes.clone()).file_name(name.clone());
            self.bot
                .send_document(ChatId(chat), file)
                .await
                .map_err(|e| self.send_error(&e))?;
        }
        Ok(())
    }

    /// Replaces the text and buttons of a message the bot sent, for replies to buttons that
    /// navigate or toggle. Returns `false` when the message cannot be edited, so the caller sends
    /// a new one instead.
    async fn edit_rendered(&self, chat: i64, message: MessageId, rendered: &Rendered) -> bool {
        // A prompt or a file needs a new message: edits can neither open the reply field nor
        // attach documents.
        let ([part], None, true) = (
            rendered.parts.as_slice(),
            &rendered.prompt,
            rendered.files.is_empty(),
        ) else {
            return false;
        };
        if let Some(markup) = styled_keyboard(rendered) {
            let body = serde_json::json!({
                "chat_id": chat,
                "message_id": message.0,
                "text": part,
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": true},
                "reply_markup": markup,
            });
            return match self.raw("editMessageText", &body).await {
                Ok(()) | Err(RawError::Api(ApiError::MessageNotModified)) => true,
                Err(error) => {
                    tracing::warn!(error = %error, "cannot edit a Telegram message");
                    false
                }
            };
        }
        let request = self
            .bot
            .edit_message_text(ChatId(chat), message, part.clone())
            .parse_mode(ParseMode::Html)
            .link_preview_options(no_preview())
            .reply_markup(keyboard(rendered));
        match request.await {
            // Pressing the button of the page already shown changes nothing.
            Ok(_) | Err(RequestError::Api(ApiError::MessageNotModified)) => true,
            Err(error) => {
                tracing::warn!(error = %self.describe(&error), "cannot edit a Telegram message");
                false
            }
        }
    }

    /// Sets the command menu of a subscriber's chat in their language and role, when it changed
    /// in this run (pairing, `/language`). A chat-scoped menu has no language code, so Telegram
    /// shows it whatever the client language (docs/architecture/platforms.md#planned-platforms).
    async fn chat_menu<S: Store>(&self, conversation: &Conversation<S>, chat: i64) {
        let Some(profile) = conversation
            .chat_profile(&endpoint(&chat.to_string()))
            .await
        else {
            return;
        };
        let current = self
            .menus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&chat)
            .cloned();
        if current.as_ref() == Some(&profile) {
            return;
        }
        let (admin, language) = &profile;
        let i18n = conversation.i18n();
        if current.is_none() {
            // Chat menus with a language code take precedence over the one set here; earlier
            // versions set them, so they are cleared once per run.
            for code in i18n.languages() {
                let request = self
                    .bot
                    .delete_my_commands()
                    .scope(BotCommandScope::Chat {
                        chat_id: Recipient::Id(ChatId(chat)),
                    })
                    .language_code(code.to_string());
                if let Err(error) = request.await {
                    tracing::warn!(error = %self.describe(&error), "cannot clear an old chat menu");
                }
            }
        }
        let commands: Vec<BotCommand> = COMMANDS
            .iter()
            .filter(|c| c.permission != Permission::Anyone)
            .filter(|c| *admin || c.permission != Permission::Admin)
            .map(|c| BotCommand::new(c.name, i18n.text(language, c.description, None)))
            .collect();
        let request = self
            .bot
            .set_my_commands(commands)
            .scope(BotCommandScope::Chat {
                chat_id: Recipient::Id(ChatId(chat)),
            });
        match request.await {
            Ok(_) => {
                self.menus
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(chat, profile);
            }
            Err(error) => {
                tracing::warn!(error = %self.describe(&error), "cannot set a chat's command menu");
            }
        }
    }

    /// Registers the commands subscribers can run, with descriptions per language, so Telegram
    /// shows them in its command menu, and the bot's description and short description.
    pub async fn register_commands<S: Store>(
        &self,
        conversation: &Conversation<S>,
    ) -> Result<(), String> {
        let i18n = conversation.i18n();
        for language in i18n.languages() {
            let commands: Vec<BotCommand> = COMMANDS
                .iter()
                .filter(|c| c.permission != Permission::Admin)
                .map(|c| BotCommand::new(c.name, i18n.text(language, c.description, None)))
                .collect();
            let request = self.bot.set_my_commands(commands);
            let request =
                if language == cybersecurity_notify_bot_conversation::i18n::REFERENCE_LANGUAGE {
                    request
                } else {
                    request.language_code(language.to_string())
                };
            request.await.map_err(|e| self.describe(&e))?;
            // What people see before they start the bot, and in its profile.
            let description = i18n.text(language, "bot-description", None);
            let short = i18n.text(language, "bot-short-description", None);
            let reference =
                language == cybersecurity_notify_bot_conversation::i18n::REFERENCE_LANGUAGE;
            let request = self.bot.set_my_description().description(description);
            let request = if reference {
                request
            } else {
                request.language_code(language.to_string())
            };
            request.await.map_err(|e| self.describe(&e))?;
            let request = self.bot.set_my_short_description().short_description(short);
            let request = if reference {
                request
            } else {
                request.language_code(language.to_string())
            };
            request.await.map_err(|e| self.describe(&e))?;
        }
        Ok(())
    }

    /// Polls for updates forever and answers them through the conversation layer.
    pub async fn run<S: Store>(&self, conversation: Arc<Conversation<S>>) {
        match self.bot.get_me().await {
            Ok(me) => {
                if let Some(username) = me.user.username.clone() {
                    let _ = self.username.set(username);
                }
            }
            Err(error) => {
                tracing::warn!(error = %self.describe(&error), "cannot read the bot username");
            }
        }
        let mut offset = 0;
        loop {
            let updates = self
                .bot
                .get_updates()
                .offset(offset)
                .timeout(POLL_TIMEOUT_SECS)
                .allowed_updates(vec![
                    AllowedUpdate::Message,
                    AllowedUpdate::CallbackQuery,
                    AllowedUpdate::MyChatMember,
                ])
                .await;
            match updates {
                Ok(updates) => {
                    for update in updates {
                        offset = update.id.as_offset();
                        self.handle(&conversation, update).await;
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %self.describe(&error), "Telegram polling failed");
                    tokio::time::sleep(POLL_RETRY).await;
                }
            }
        }
    }

    async fn handle<S: Store>(&self, conversation: &Conversation<S>, update: Update) {
        match update.kind {
            UpdateKind::Message(message) if message.chat.is_private() => {
                let address = message.chat.id.0.to_string();
                let endpoint = endpoint(&address);
                let language_hint = message.from.as_ref().and_then(|u| u.language_code.clone());
                let mut attachment = None;
                let mut reply_to = None;
                if let Some(document) = message.document() {
                    // The file is acknowledged at once; the reply is anchored to it.
                    reply_to = Some(message.id);
                    self.acknowledge_upload(message.chat.id, message.id).await;
                    if u64::from(document.file.size) > MAX_UPLOAD_BYTES as u64 {
                        if let Some(reply) = conversation.oversized_upload(&endpoint).await {
                            self.reply(&address, &reply, reply_to).await;
                        }
                        return;
                    }
                    match self.download(&document.file.id.0).await {
                        Ok(bytes) => {
                            attachment = Some(Attachment {
                                filename: document.file_name.clone().unwrap_or_default(),
                                bytes,
                            });
                        }
                        Err(error) => {
                            tracing::warn!(error = %error, "cannot download a Telegram upload");
                            return;
                        }
                    }
                }
                let text = message
                    .text()
                    .or_else(|| message.caption())
                    .unwrap_or_default()
                    .to_string();
                let incoming = Incoming {
                    endpoint,
                    chat_kind: ChatKind::Private,
                    text,
                    language_hint,
                    attachment,
                };
                if let Some(reply) = conversation.handle(&incoming).await {
                    self.reply(&address, &reply, reply_to).await;
                }
                // After the reply: pairing or `/language` may have changed the menu.
                self.chat_menu(conversation, message.chat.id.0).await;
            }
            UpdateKind::CallbackQuery(query) => self.callback(conversation, query).await,
            UpdateKind::MyChatMember(change) => self.membership(conversation, &change).await,
            // Groups and other updates are not served in the MVP.
            _ => {}
        }
    }

    /// A pressed button: its data runs like a command typed in the private chat.
    async fn callback<S: Store>(&self, conversation: &Conversation<S>, query: CallbackQuery) {
        let Some(data) = query.data.clone() else {
            self.answer(&query, None).await;
            return;
        };
        // In private chats the chat ID is the user ID.
        let address = query.from.id.0.to_string();
        let incoming = Incoming {
            endpoint: endpoint(&address),
            chat_kind: ChatKind::Private,
            text: data,
            language_hint: query.from.language_code.clone(),
            attachment: None,
        };
        let Some(reply) = conversation.handle(&incoming).await else {
            self.answer(&query, None).await;
            return;
        };
        // The press is answered with the reply's toast, shown briefly at the top of the chat.
        self.answer(&query, reply.toast.as_deref()).await;
        self.chat_menu(conversation, query.from.id.0.cast_signed())
            .await;
        let rendered = self.prepare(&reply);
        if reply.replace
            && let Some(message) = &query.message
            && self
                .edit_rendered(query.from.id.0.cast_signed(), message.id(), &rendered)
                .await
        {
            return;
        }
        if let Err(error) = self.send_rendered(&address, &rendered).await {
            tracing::warn!(error = %error, "cannot send a Telegram reply");
        }
    }

    /// Answers a button press, with a short text when there is one (Telegram allows 200 characters).
    async fn answer(&self, query: &CallbackQuery, text: Option<&str>) {
        let mut request = self.bot.answer_callback_query(query.id.clone());
        if let Some(text) = text {
            request = request.text(text.chars().take(MAX_TOAST).collect::<String>());
        }
        if let Err(error) = request.await {
            tracing::warn!(error = %self.describe(&error), "cannot answer a Telegram button press");
        }
    }

    /// Calls a Bot API method with a JSON body, for fields teloxide does not have yet (button
    /// colors, Bot API 9.4).
    async fn raw(&self, method: &str, body: &serde_json::Value) -> Result<(), RawError> {
        let mut url = self.bot.api_url();
        url.path_segments_mut()
            .map_err(|()| RawError::Other("the Bot API URL cannot hold a path".to_string()))?
            .pop_if_empty()
            .push(&format!("bot{}", self.token))
            .push(method);
        let bytes = serde_json::to_vec(body).map_err(|e| RawError::Other(e.to_string()))?;
        let response = self
            .bot
            .client()
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(|e| RawError::Other(self.describe(&e.without_url())))?;
        let text = response
            .text()
            .await
            .map_err(|e| RawError::Other(self.describe(&e.without_url())))?;
        let value: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| RawError::Other(e.to_string()))?;
        if value["ok"] == serde_json::Value::Bool(true) {
            return Ok(());
        }
        let description = value["description"].clone();
        Err(serde_json::from_value::<ApiError>(description)
            .map_or_else(|e| RawError::Other(e.to_string()), RawError::Api))
    }

    /// Maps a failed raw call to a delivery outcome, like [`Self::send_error`].
    fn raw_send_error(&self, error: &RawError) -> SendError {
        match error {
            RawError::Api(api) => self.send_error(&RequestError::Api(api.clone())),
            RawError::Other(message) => SendError::Temporary(self.describe(message)),
        }
    }

    /// The user blocked or unblocked the bot (docs/architecture/subscribers.md).
    async fn membership<S: Store>(
        &self,
        conversation: &Conversation<S>,
        change: &ChatMemberUpdated,
    ) {
        if !change.chat.is_private() {
            return;
        }
        let reachable = match change.new_chat_member.kind {
            ChatMemberKind::Banned(_) | ChatMemberKind::Left => false,
            ChatMemberKind::Member(_) => true,
            _ => return,
        };
        let endpoint = endpoint(&change.chat.id.0.to_string());
        if let Err(error) = conversation
            .subscribers()
            .endpoint_reachable(&endpoint, reachable)
            .await
        {
            tracing::error!(error = %error, "cannot record a Telegram endpoint change");
        }
    }

    async fn download(&self, file_id: &str) -> Result<Vec<u8>, String> {
        let file = self
            .bot
            .get_file(file_id.to_string().into())
            .await
            .map_err(|e| self.describe(&e))?;
        // `{api}/file/bot<token>/<file_path>`, keeping the `/` of `file_path` as path separators.
        let mut url = self.bot.api_url();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| "the Bot API URL cannot hold a path".to_string())?;
            segments
                .pop_if_empty()
                .push("file")
                .push(&format!("bot{}", self.token));
            for segment in file.path.split('/') {
                segments.push(segment);
            }
        }
        let response = self
            .bot
            .client()
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| self.describe(&e.without_url()))?;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_UPLOAD_BYTES as u64)
        {
            return Err("the file is larger than the upload limit".to_string());
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|e| self.describe(&e.without_url()))?;
        if bytes.len() > MAX_UPLOAD_BYTES {
            return Err("the file is larger than the upload limit".to_string());
        }
        Ok(bytes.to_vec())
    }

    async fn reply(&self, address: &str, message: &Message, reply_to: Option<MessageId>) {
        if let Err(error) = self
            .send_rendered_to(address, &self.prepare(message), reply_to)
            .await
        {
            tracing::warn!(error = %error, "cannot send a Telegram reply");
        }
    }

    /// Renders a reply; an invite also gets its deep link, which opens the bot with the code.
    fn prepare(&self, message: &Message) -> Rendered {
        let link = match (&message.generated_code, self.username.get()) {
            (Some(code), Some(username)) if code.kind == CodeKind::Invite => {
                Some(format!("https://t.me/{username}?start={}", code.value))
            }
            _ => None,
        };
        match link {
            Some(url) => {
                let mut message = message.clone();
                message.blocks.push(Block::Line(vec![
                    Span::Text("🔗 ".to_string()),
                    Span::Link {
                        label: url.clone(),
                        url,
                    },
                ]));
                render(&message)
            }
            None => render(message),
        }
    }

    /// A 👀 reaction on an uploaded file and a typing indicator while it is parsed.
    async fn acknowledge_upload(&self, chat: ChatId, message: MessageId) {
        let reaction =
            self.bot
                .set_message_reaction(chat, message)
                .reaction(vec![ReactionType::Emoji {
                    emoji: "👀".to_string(),
                }]);
        if let Err(error) = reaction.await {
            tracing::warn!(error = %self.describe(&error), "cannot react to an upload");
        }
        if let Err(error) = self.bot.send_chat_action(chat, ChatAction::Typing).await {
            tracing::warn!(error = %self.describe(&error), "cannot show the typing indicator");
        }
    }
}

/// Link previews are off: advisory pages add a large card that pushes the alert out of view.
fn no_preview() -> LinkPreviewOptions {
    LinkPreviewOptions {
        is_disabled: true,
        url: None,
        prefer_small_media: false,
        prefer_large_media: false,
        show_above_text: false,
    }
}

/// Telegram's limit on a button press answer, in characters.
const MAX_TOAST: usize = 200;

/// A failed raw Bot API call.
#[derive(Debug)]
enum RawError {
    /// The Bot API refused it.
    Api(ApiError),
    /// The call did not complete.
    Other(String),
}

impl std::fmt::Display for RawError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Api(error) => write!(f, "{error}"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// The keyboard as Bot API JSON with each button's `style`, when any button has one.
fn styled_keyboard(rendered: &Rendered) -> Option<serde_json::Value> {
    if rendered.buttons.iter().flatten().all(|b| b.style.is_none()) {
        return None;
    }
    let mut value = serde_json::to_value(keyboard(rendered)).ok()?;
    for (r, row) in rendered.buttons.iter().enumerate() {
        for (c, button) in row.iter().enumerate() {
            if let Some(style) = button.style {
                value["inline_keyboard"][r][c]["style"] = style.into();
            }
        }
    }
    Some(value)
}

fn keyboard(rendered: &Rendered) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(rendered.buttons.iter().map(|row| {
        row.iter()
            .map(|b| match &b.copy {
                Some(text) => InlineKeyboardButton::copy_text_button(
                    b.label.clone(),
                    CopyTextButton { text: text.clone() },
                ),
                None => InlineKeyboardButton::callback(b.label.clone(), b.data.clone()),
            })
            .collect::<Vec<_>>()
    }))
}

fn endpoint(address: &str) -> EndpointRef {
    EndpointRef {
        platform: PLATFORM.to_string(),
        address: address.to_string(),
    }
}

impl Platform for Telegram {
    type Message = Message;

    fn id(&self) -> &'static str {
        PLATFORM
    }

    async fn send(&self, address: &str, message: &Message) -> Result<(), SendError> {
        self.send_rendered(address, &render(message)).await
    }
}
