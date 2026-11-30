// SPDX-License-Identifier: MIT

//! The Telegram plugin end to end: long polling against a local test double of the Bot API
//! server, the real conversation layer, and real SQLite
//! (docs/architecture/platforms.md#platform-plugins, docs/architecture/subscribers.md).
//! Update and response bodies follow the Bot API documentation (<https://core.telegram.org/bots/api>).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::Instance;
use cybersecurity_notify_bot_core::subscribers::{EndpointRef, SubscriberStore};
use cybersecurity_notify_bot_platform_telegram::Telegram;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const TOKEN: &str = "123456:test-token";

fn alice() -> Value {
    json!({"id": 42, "is_bot": false, "first_name": "Alice", "language_code": "es"})
}

fn chat() -> Value {
    json!({"id": 42, "type": "private", "first_name": "Alice"})
}

fn message(id: u32, fields: Value) -> Value {
    let mut message =
        json!({"message_id": id, "date": 1_764_201_600, "chat": chat(), "from": alice()});
    if let Value::Object(fields) = fields {
        for (k, v) in fields {
            message[k] = v;
        }
    }
    json!({"update_id": id, "message": message})
}

fn ok(result: &Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"ok": true, "result": result}))
}

async fn sent_texts(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r: &&Request| r.url.path().ends_with("/SendMessage"))
        .map(|r| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["chat_id"], 42);
            body["text"].as_str().unwrap().to_string()
        })
        .collect()
}

#[tokio::test]
async fn private_chats_are_served_through_long_polling() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    let server = MockServer::start().await;
    let updates = json!([
        message(1, json!({"text": format!("/start {code}")})),
        message(2, json!({"document": {
            "file_id": "F1", "file_unique_id": "U1",
            "file_name": "npm-shrinkwrap.json", "file_size": common::shrinkwrap().len()
        }})),
        // The choice, pressed on the message that asked for it.
        {"update_id": 3, "callback_query": {
            "id": "cb0", "from": alice(), "chat_instance": "c1", "data": "/upload all",
            "message": {"message_id": 100, "date": 1_764_201_600, "chat": chat(), "text": "ok"}
        }},
        message(4, json!({"document": {
            "file_id": "F2", "file_unique_id": "U2",
            "file_name": "package-lock.json", "file_size": 30_000_000
        }})),
        {"update_id": 5, "callback_query": {
            "id": "cb1", "from": alice(), "chat_instance": "c1", "data": "/mutes"
        }},
        // A button that asks for a typed answer, pressed on a message that could be edited.
        {"update_id": 6, "callback_query": {
            "id": "cb2", "from": alice(), "chat_instance": "c1", "data": "ask:inv-add",
            "message": {"message_id": 101, "date": 1_764_201_600, "chat": chat(), "text": "ok"}
        }},
        // A download: the text, then the file as a document.
        {"update_id": 7, "callback_query": {
            "id": "cb3", "from": alice(), "chat_instance": "c1", "data": "/report file md",
            "message": {"message_id": 102, "date": 1_764_201_600, "chat": chat(), "text": "ok"}
        }},
        // An invite: a copy button and the deep link.
        message(8, json!({"text": "/invite"})),
        // A confirmation with a red button (Bot API 9.4 colors, sent as raw JSON).
        {"update_id": 9, "callback_query": {
            "id": "cb4", "from": alice(), "chat_instance": "c1", "data": "inv:clear",
            "message": {"message_id": 104, "date": 1_764_201_600, "chat": chat(), "text": "ok"}
        }},
        // A small action answered with a toast.
        {"update_id": 10, "callback_query": {
            "id": "cb5", "from": alice(), "chat_instance": "c1", "data": "/rules severity high",
            "message": {"message_id": 105, "date": 1_764_201_600, "chat": chat(), "text": "ok"}
        }},
        {"update_id": 11, "my_chat_member": {
            "chat": chat(), "from": alice(), "date": 1_764_201_700,
            "old_chat_member": {"user": {"id": 7, "is_bot": true, "first_name": "Bot"}, "status": "member"},
            "new_chat_member": {"user": {"id": 7, "is_bot": true, "first_name": "Bot"}, "status": "kicked", "until_date": 0}
        }}
    ]);
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/GetUpdates")))
        .respond_with(ok(&updates))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/GetUpdates")))
        .respond_with(ok(&json!([])).set_delay(Duration::from_millis(200)))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/SendMessage")))
        .respond_with(ok(&json!({
            "message_id": 100, "date": 1_764_201_600, "chat": chat(), "text": "ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/editMessageText")))
        .respond_with(ok(&json!({
            "message_id": 104, "date": 1_764_201_600, "chat": chat(), "text": "ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/GetMe")))
        .respond_with(ok(&json!({
            "id": 7, "is_bot": true, "first_name": "Bot", "username": "test_bot",
            "can_join_groups": false, "can_read_all_group_messages": false,
            "supports_inline_queries": false, "has_main_web_app": false
        })))
        .mount(&server)
        .await;
    for request in ["SetMessageReaction", "SendChatAction", "DeleteMyCommands"] {
        Mock::given(method("POST"))
            .and(path(format!("/bot{TOKEN}/{request}")))
            .respond_with(ok(&json!(true)))
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/SendDocument")))
        .respond_with(ok(&json!({
            "message_id": 103, "date": 1_764_201_600, "chat": chat(),
            "document": {"file_id": "D1", "file_unique_id": "U3"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/GetFile")))
        .respond_with(ok(&json!({
            "file_id": "F1", "file_unique_id": "U1",
            "file_size": common::shrinkwrap().len(), "file_path": "documents/file_1.json"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/file/bot{TOKEN}/documents/file_1.json")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(common::shrinkwrap()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/AnswerCallbackQuery")))
        .respond_with(ok(&json!(true)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/EditMessageText")))
        .respond_with(ok(&json!({
            "message_id": 100, "date": 1_764_201_600, "chat": chat(), "text": "ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/bot{TOKEN}/SetMyCommands")))
        .respond_with(ok(&json!(true)))
        .mount(&server)
        .await;

    let database = instance.database.clone();
    let conversation = Arc::new(instance.conversation);
    let telegram = Telegram::new(TOKEN)
        .unwrap()
        .with_api_url(&server.uri())
        .unwrap();
    let polling = tokio::spawn(async move { telegram.run(conversation).await });

    let mut texts = Vec::new();
    for _ in 0..100 {
        texts = sent_texts(&server).await;
        if texts.len() >= 7 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Let the membership update be processed after the last reply.
    tokio::time::sleep(Duration::from_millis(300)).await;
    polling.abort();

    let paths: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r.method,
                r.url.path(),
                String::from_utf8_lossy(&r.body)
            )
        })
        .filter(|p| !p.contains("GetUpdates"))
        .collect();
    assert_eq!(texts.len(), 7, "{texts:?} {paths:?}");
    // Pairing, in the language Telegram reports for the user.
    assert!(texts[0].starts_with("Ahora sos"), "{}", texts[0]);
    // The upload, downloaded through getFile, asks what to add with buttons.
    assert!(
        texts[1].starts_with("<b>📦 Encontré 8 paquetes</b>"),
        "{}",
        texts[1]
    );
    let requests = server.received_requests().await.unwrap();
    let ask: Value = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/SendMessage"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .nth(1)
        .unwrap();
    assert_eq!(
        ask["reply_markup"]["inline_keyboard"][0][0]["callback_data"],
        "/upload all"
    );
    assert_eq!(ask["link_preview_options"]["is_disabled"], true);
    // The button replaced that message in place instead of sending a new one.
    let edits: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/EditMessageText"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(
        edits.len(),
        2,
        "the upload choice and the filter: {edits:?}"
    );
    assert_eq!(edits[0]["message_id"], 100);
    assert!(
        edits[0]["text"]
            .as_str()
            .unwrap()
            .starts_with("✅ Inventario actualizado: 8 nuevos"),
        "{}",
        edits[0]
    );
    // The admin got every command in their chat's menu, in their language and without a
    // language code, so the menu follows /language rather than the client.
    let menus: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/SetMyCommands"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(menus.len(), 1, "set once while nothing changes: {menus:?}");
    assert_eq!(menus[0]["scope"]["chat_id"], 42);
    assert!(menus[0].get("language_code").is_none(), "{}", menus[0]);
    // Chat menus with a language code, set by earlier versions, are cleared first: they would
    // win over the menu without a code.
    let cleared: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/DeleteMyCommands"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(cleared.len(), 2, "{cleared:?}");
    assert!(cleared.iter().all(|c| c["scope"]["chat_id"] == 42));
    assert!(
        cleared.iter().any(|c| c["language_code"] == "es"),
        "{cleared:?}"
    );
    let menu = menus[0]["commands"].to_string();
    assert!(menu.contains("\"invite\""), "{menu}");
    assert!(menu.contains("Qué te afecta ahora mismo"), "{menu}");
    // The upload was acknowledged with a reaction, and its reply anchored to the file.
    assert!(
        requests
            .iter()
            .any(|r| r.url.path().ends_with("/SetMessageReaction")
                && String::from_utf8_lossy(&r.body).contains("👀"))
    );
    assert_eq!(ask["reply_parameters"]["message_id"], 2, "{ask}");
    // The 30 MB file is refused without downloading it.
    assert!(texts[2].contains("20 MB"), "{}", texts[2]);
    let requests = server.received_requests().await.unwrap();
    let get_file: Vec<&Request> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/GetFile"))
        .collect();
    assert_eq!(get_file.len(), 1);
    // The button ran its command and was answered.
    assert!(texts[3].starts_with("No silenciaste nada."), "{}", texts[3]);
    assert!(
        requests
            .iter()
            .any(|r| r.url.path().ends_with("/AnswerCallbackQuery"))
    );
    // The prompt is a new message that opens the reply field with a placeholder.
    assert!(texts[4].starts_with("Mandá el paquete"), "{}", texts[4]);
    let prompt: Value = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/SendMessage"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .nth(4)
        .unwrap();
    assert_eq!(prompt["reply_markup"]["force_reply"], true);
    assert_eq!(
        prompt["reply_markup"]["input_field_placeholder"],
        "lodash 4.17.21"
    );
    // The download is the text, then the file as a document.
    assert!(texts[5].starts_with("📥 Tu reporte en MD."), "{}", texts[5]);
    let documents: Vec<String> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/SendDocument"))
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    assert_eq!(documents.len(), 1, "{documents:?}");
    assert!(
        documents[0].contains("filename=\"security-report-"),
        "{}",
        documents[0]
    );
    assert!(
        documents[0].contains("# Reporte de seguridad"),
        "{}",
        documents[0]
    );
    // The invite has a copy button with the code and the deep link that opens the bot with it.
    let invite: Value = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/SendMessage"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .nth(6)
        .unwrap();
    let code = invite["reply_markup"]["inline_keyboard"][0][0]["copy_text"]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!code.is_empty(), "{invite}");
    assert!(
        invite["text"]
            .as_str()
            .unwrap()
            .contains(&format!("https://t.me/test_bot?start={code}")),
        "{invite}"
    );
    // The clear confirmation was edited in place with a red confirm button.
    let styled: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/editMessageText"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(styled.len(), 1, "{styled:?}");
    assert_eq!(styled[0]["message_id"], 104);
    assert_eq!(
        styled[0]["reply_markup"]["inline_keyboard"][0][0]["style"], "danger",
        "{}",
        styled[0]
    );
    assert_eq!(styled[0]["parse_mode"], "HTML");
    // The filter change was answered with a toast.
    let answers: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/AnswerCallbackQuery"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert!(
        answers
            .iter()
            .any(|a| a["callback_query_id"] == "cb5" && a["text"] == "✅ Guardado."),
        "{answers:?}"
    );
    assert!(
        answers
            .iter()
            .any(|a| a["callback_query_id"] == "cb1" && a.get("text").is_none()),
        "views have no toast: {answers:?}"
    );
    // Blocking the bot deactivated the endpoint.
    let endpoint = EndpointRef {
        platform: "telegram".to_string(),
        address: "42".to_string(),
    };
    assert!(
        database
            .subscriber_by_endpoint(&endpoint)
            .await
            .unwrap()
            .is_none()
    );
}
