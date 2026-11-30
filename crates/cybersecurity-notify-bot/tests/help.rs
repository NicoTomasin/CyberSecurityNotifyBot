// SPDX-License-Identifier: MIT

//! `/help`, `/help <command>`, suggestions for unknown commands, and replies to plain text
//! (docs/architecture/platforms.md#conversation-layer, #command-set).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;

/// An instance with `alice` as admin and `bob` as member.
async fn instance() -> Instance {
    let instance = Instance::with_admin().await;
    let code = instance.invite("alice").await;
    instance
        .send("bob", &format!("/start {code}"))
        .await
        .unwrap();
    instance
}

#[tokio::test]
async fn help_lists_commands_by_topic_and_explains_each_one() {
    let instance = instance().await;
    for language in ["en", "es"] {
        instance
            .send("alice", &format!("/language {language}"))
            .await
            .unwrap();
        let summary = instance.send("alice", "/help").await.unwrap();
        insta::assert_snapshot!(format!("help_admin_{language}"), summary);
        let rules = instance.send("alice", "/help rules").await.unwrap();
        insta::assert_snapshot!(format!("help_rules_{language}"), rules);
    }
    // Members do not see admin commands, nor their help.
    let member = instance.send("bob", "/help").await.unwrap();
    assert!(!member.contains("/invite"), "{member}");
    assert!(member.contains("/report"), "{member}");
    let denied = instance.send("bob", "/help remove").await.unwrap();
    assert!(
        denied.starts_with("There is no command called “remove”."),
        "{denied}"
    );
}

#[tokio::test]
async fn help_accepts_slashes_aliases_and_typos() {
    let instance = instance().await;
    let detail = |text: &str| {
        let text = text.to_string();
        let instance = &instance;
        async move { instance.send("bob", &text).await.unwrap() }
    };
    assert!(
        detail("/help /inventory")
            .await
            .starts_with("ℹ️ /inventory —")
    );
    // Localized aliases work in any language.
    assert!(detail("/help alertas").await.starts_with("ℹ️ /rules —"));
    assert!(detail("/help reprot").await.starts_with("ℹ️ /report —"));
    assert!(
        detail("/help zzzz")
            .await
            .starts_with("There is no command called “zzzz”.\n❓ Help")
    );
}

#[tokio::test]
async fn unknown_commands_and_plain_text_get_an_answer() {
    let instance = instance().await;
    let typo = instance.send("bob", "/reglas").await.unwrap();
    insta::assert_snapshot!("unknown_command_en", typo);
    let nothing = instance.send("bob", "/frobnicate").await.unwrap();
    assert!(
        nothing.starts_with("There is no command /frobnicate. Send /help to see them all."),
        "{nothing}"
    );
    let word = instance.send("bob", "inventory").await.unwrap();
    assert!(word.contains("[/inventory] /inventory"), "{word}");
    let chat = instance.send("bob", "hello there").await.unwrap();
    insta::assert_snapshot!("plain_text_en", chat);
    instance.send("bob", "/language es").await.unwrap();
    let chat = instance.send("bob", "hola, cómo andás").await.unwrap();
    insta::assert_snapshot!("plain_text_es", chat);
    // Strangers still get nothing.
    assert_eq!(instance.send("stranger", "hello").await, None);
}

#[tokio::test]
async fn start_from_a_subscriber_opens_the_menu() {
    let instance = instance().await;
    let home = instance.send("bob", "/start").await.unwrap();
    assert!(
        home.starts_with(
            "🏠 Your summary
📦 0 packages · 👀 0 technologies watched · 🔕 no mutes · Filter: all alerts
"
        ),
        "{home}"
    );
    assert!(home.contains("[📋 Report] /report"), "{home}");
}
