// SPDX-License-Identifier: AGPL-3.0-or-later

//! Telegram platform plugin: Bot API long polling (outbound connections only), private chats,
//! commands, buttons, uploads, and endpoint lifecycle
//! (docs/architecture/platforms.md#platform-plugins, #planned-platforms).

pub mod render;

use std::sync::Arc;
use std::time::Duration;

use secure_notify_conversation::commands::{COMMANDS, Permission};
use secure_notify_conversation::{Attachment, ChatKind, Conversation, Incoming, Message};
use secure_notify_core::app::Store;
use secure_notify_core::inventory::MAX_UPLOAD_BYTES;
use secure_notify_core::ports::{Platform, SendError};
use secure_notify_core::subscribers::EndpointRef;
use teloxide_core::errors::{ApiError, RequestError};
use teloxide_core::payloads::setters::*;
use teloxide_core::requests::Requester;
use teloxide_core::types::{
    AllowedUpdate, BotCommand, CallbackQuery, ChatId, ChatMemberKind, ChatMemberUpdated,
    InlineKeyboardButton, InlineKeyboardMarkup, ParseMode, Update, UpdateKind,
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
        let chat: i64 = address
            .parse()
            .map_err(|_| SendError::Temporary(format!("not a Telegram chat ID: {address}")))?;
        let last = rendered.parts.len().saturating_sub(1);
        for (i, part) in rendered.parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            let mut request = self
                .bot
                .send_message(ChatId(chat), part.clone())
                .parse_mode(ParseMode::Html)
                .disable_notification(false);
            if i == last && !rendered.buttons.is_empty() {
                let rows = rendered.buttons.iter().map(|b| {
                    vec![InlineKeyboardButton::callback(
                        b.label.clone(),
                        b.data.clone(),
                    )]
                });
                request = request.reply_markup(InlineKeyboardMarkup::new(rows));
            }
            request.await.map_err(|e| self.send_error(&e))?;
        }
        Ok(())
    }

    /// Registers the commands subscribers can run, with descriptions per language, so Telegram
    /// shows them in its command menu.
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
            let request = if language == secure_notify_conversation::i18n::REFERENCE_LANGUAGE {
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
                if let Some(document) = message.document() {
                    if u64::from(document.file.size) > MAX_UPLOAD_BYTES as u64 {
                        if let Some(reply) = conversation.oversized_upload(&endpoint).await {
                            self.reply(&address, &reply).await;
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
                    self.reply(&address, &reply).await;
                }
            }
            UpdateKind::CallbackQuery(query) => self.callback(conversation, query).await,
            UpdateKind::MyChatMember(change) => self.membership(conversation, &change).await,
            // Groups and other updates are not served in the MVP.
            _ => {}
        }
    }

    /// A pressed button: its data runs like a command typed in the private chat.
    async fn callback<S: Store>(&self, conversation: &Conversation<S>, query: CallbackQuery) {
        if let Err(error) = self.bot.answer_callback_query(query.id.clone()).await {
            tracing::warn!(error = %self.describe(&error), "cannot answer a Telegram button press");
        }
        let Some(data) = query.data else {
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
        if let Some(reply) = conversation.handle(&incoming).await {
            self.reply(&address, &reply).await;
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

    async fn reply(&self, address: &str, message: &Message) {
        if let Err(error) = self.send_rendered(address, &render(message)).await {
            tracing::warn!(error = %error, "cannot send a Telegram reply");
        }
    }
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
