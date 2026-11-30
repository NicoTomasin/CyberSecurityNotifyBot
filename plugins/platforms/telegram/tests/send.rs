// SPDX-License-Identifier: MIT

//! Delivery through the Bot API, against a local test double of the Bot API server
//! (docs/architecture/platforms.md#platform-plugins; docs/architecture/subscribers.md for lost
//! endpoints). Response bodies follow the Bot API documentation (<https://core.telegram.org/bots/api>).

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_conversation::{Action, ActionKind, Block, Message};
use cybersecurity_notify_bot_core::ports::{Platform, SendError};
use cybersecurity_notify_bot_platform_telegram::Telegram;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "123456:test-token";

fn sent() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "ok": true,
        "result": {
            "message_id": 1,
            "date": 1_764_201_600,
            "chat": {"id": 42, "type": "private", "first_name": "Alice"},
            "text": "ok"
        }
    }))
}

fn failed(code: u16, description: &str, extra: Value) -> ResponseTemplate {
    let mut body = json!({"ok": false, "error_code": code, "description": description});
    if let Value::Object(fields) = extra {
        for (k, v) in fields {
            body[k] = v;
        }
    }
    ResponseTemplate::new(code).set_body_json(body)
}

fn bot(server: &MockServer) -> Telegram {
    Telegram::new(TOKEN)
        .unwrap()
        .with_api_url(&server.uri())
        .unwrap()
}

fn notice() -> Message {
    Message {
        blocks: (0..400)
            .map(|i| Block::Item(format!("pkg:npm/package-{i:04} 1.0.{i}")))
            .collect(),
        actions: vec![vec![Action {
            label: "Mute this story".to_string(),
            data: "/mutes add story 1".to_string(),
            command: "/mutes add story 1".to_string(),
            kind: ActionKind::Callback,
            style: cybersecurity_notify_bot_conversation::ButtonStyle::Plain,
        }]],
        replace: false,
        ..Message::default()
    }
}

#[tokio::test]
async fn long_messages_are_sent_in_parts_with_buttons_on_the_last() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/SendMessage")))
        .respond_with(sent())
        .mount(&server)
        .await;
    bot(&server).send("42", &notice()).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(requests.len() > 1);
    let bodies: Vec<Value> = requests
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    for body in &bodies {
        assert_eq!(body["chat_id"], 42);
        assert_eq!(body["parse_mode"], "HTML");
    }
    let (last, rest) = bodies.split_last().unwrap();
    assert!(rest.iter().all(|b| b.get("reply_markup").is_none()));
    assert_eq!(
        last["reply_markup"]["inline_keyboard"][0][0],
        json!({"text": "Mute this story", "callback_data": "/mutes add story 1"})
    );
}

#[tokio::test]
async fn a_user_who_blocked_the_bot_is_a_lost_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(failed(
            403,
            "Forbidden: bot was blocked by the user",
            json!({}),
        ))
        .mount(&server)
        .await;
    let result = bot(&server).send("42", &notice()).await;
    assert_eq!(result, Err(SendError::EndpointGone));
}

#[tokio::test]
async fn flood_control_is_retried_later() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(failed(
            429,
            "Too Many Requests: retry after 5",
            json!({"parameters": {"retry_after": 5}}),
        ))
        .mount(&server)
        .await;
    let result = bot(&server).send("42", &notice()).await;
    assert!(matches!(result, Err(SendError::Temporary(_))), "{result:?}");
}

#[tokio::test]
async fn errors_never_contain_the_token() {
    // Nothing listens on port 9: the request fails before reaching any server.
    let telegram = Telegram::new(TOKEN)
        .unwrap()
        .with_api_url("http://127.0.0.1:9")
        .unwrap();
    let Err(SendError::Temporary(error)) = telegram.send("42", &notice()).await else {
        panic!("expected a temporary failure");
    };
    assert!(!error.contains("test-token"), "{error}");
}
