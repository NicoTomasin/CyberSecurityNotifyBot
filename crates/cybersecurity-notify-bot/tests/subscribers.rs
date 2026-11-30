// SPDX-License-Identifier: MIT

//! Pairing, invites, and admin commands through the conversation layer, on real SQLite with the
//! real migrations (docs/architecture/subscribers.md).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_conversation::ChatKind;
use cybersecurity_notify_bot_core::ports::InstanceStore;
use jiff::SignedDuration;

#[tokio::test]
async fn unregistered_chats_get_no_reply_except_start_with_a_valid_code() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    for text in ["/help", "/about", "/start", "/start WRONGCODE1", "hello"] {
        assert_eq!(instance.send("stranger", text).await, None, "{text}");
    }
    let reply = instance.send("alice", &format!("/start {code}")).await;
    assert!(reply.unwrap().contains("You are now the admin"));
}

#[tokio::test]
async fn the_pairing_code_works_once() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    // Codes are accepted in any case.
    let lowercase = code.to_ascii_lowercase();
    instance
        .send("alice", &format!("/start {lowercase}"))
        .await
        .unwrap();
    // The one-time code is deleted once used.
    let store = instance.conversation.subscribers().store();
    assert_eq!(store.instance_value("pairing_code").await.unwrap(), None);
    // Even a pairing code left behind cannot create a second admin.
    store
        .set_instance_value("pairing_code", "ABCDEFGHJK")
        .await
        .unwrap();
    assert_eq!(instance.send("mallory", "/start ABCDEFGHJK").await, None);
    assert_eq!(
        instance.send("mallory", &format!("/start {code}")).await,
        None
    );
    // Once an admin exists, no new pairing code is created.
    let again = instance
        .conversation
        .subscribers()
        .ensure_pairing_code()
        .await
        .unwrap();
    assert_eq!(again, None);
}

#[tokio::test]
async fn invites_are_single_use_and_expire() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    instance
        .send("alice", &format!("/start {code}"))
        .await
        .unwrap();

    let first = instance.invite("alice").await;
    let joined = instance.send("bob", &format!("/start {first}")).await;
    assert!(joined.unwrap().contains("Welcome"));
    assert_eq!(
        instance.send("carol", &format!("/start {first}")).await,
        None
    );

    let second = instance.invite("alice").await;
    // subscribers.md: invites expire; the MVP validity is seven days.
    instance.advance(SignedDuration::from_hours(7 * 24 + 1));
    assert_eq!(
        instance.send("carol", &format!("/start {second}")).await,
        None
    );
}

#[tokio::test]
async fn members_cannot_run_admin_commands() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    instance
        .send("alice", &format!("/start {code}"))
        .await
        .unwrap();
    let invite = instance.invite("alice").await;
    instance
        .send("bob", &format!("/start {invite}"))
        .await
        .unwrap();
    for command in ["invite", "subscribers", "remove"] {
        let reply = instance
            .send("bob", &format!("/{command} 1"))
            .await
            .unwrap();
        assert_eq!(reply, format!("Only admins can use /{command}."));
    }
    let help = instance.send("bob", "/help").await.unwrap();
    assert!(!help.contains("/invite"), "{help}");
}

#[tokio::test]
async fn group_chats_are_ignored() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    assert_eq!(
        instance
            .send_from(
                "group:devs",
                ChatKind::Group,
                &format!("/start {code}"),
                None
            )
            .await,
        None
    );
}

#[tokio::test]
async fn new_persons_get_the_client_language_when_a_locale_exists() {
    // delivery.md#localization-i18n: default for persons is the platform's reported language.
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    let reply = instance
        .send_from(
            "alice",
            ChatKind::Private,
            &format!("/start {code}"),
            Some("es-AR"),
        )
        .await
        .unwrap();
    assert!(reply.starts_with("Ahora sos admin"), "{reply}");
    let invite = instance.invite("alice").await;
    let reply = instance
        .send_from(
            "bob",
            ChatKind::Private,
            &format!("/start {invite}"),
            Some("fr"),
        )
        .await
        .unwrap();
    assert!(reply.starts_with("Welcome"), "{reply}");
}

#[tokio::test]
async fn about_keeps_credit_and_license_untranslated() {
    // licensing.md#about.
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    instance
        .send("alice", &format!("/start {code}"))
        .await
        .unwrap();
    instance.send("alice", "/language es").await.unwrap();
    let about = instance.send("alice", "/about").await.unwrap();
    assert!(about.contains(
        "Based on CyberSecurityNotifyBot (https://github.com/NicoTomasin/CyberSecurityNotifyBot)"
    ));
    assert!(about.contains("Licencia: MIT"), "{about}");
    assert!(
        about.contains("https://example.org/source"),
        "SOURCE_URL is the source link"
    );
}

#[tokio::test]
async fn admins_cannot_remove_themselves_but_can_remove_others() {
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    instance
        .send("alice", &format!("/start {code}"))
        .await
        .unwrap();
    let invite = instance.invite("alice").await;
    instance
        .send("bob", &format!("/start {invite}"))
        .await
        .unwrap();
    assert_eq!(
        instance.send("alice", "/remove 1").await.unwrap(),
        "You cannot remove yourself."
    );
    assert_eq!(
        instance.send("alice", "/remove 2").await.unwrap(),
        "Subscriber #2 and their data were removed."
    );
    // The removed person's chat is unregistered again.
    assert_eq!(instance.send("bob", "/help").await, None);
}

#[tokio::test]
async fn a_blocked_bot_deactivates_the_subscriber_until_it_is_unblocked() {
    // subscribers.md#subscribers-and-endpoints: configuration is kept until reactivated.
    let instance = Instance::with_admin().await;
    instance
        .send("alice", "/inventory add pkg:npm/lodash 4.17.20")
        .await
        .unwrap();
    let endpoint = cybersecurity_notify_bot_core::subscribers::EndpointRef {
        platform: "test".to_string(),
        address: "alice".to_string(),
    };
    let subscribers = instance.conversation.subscribers();
    assert!(
        subscribers
            .endpoint_reachable(&endpoint, false)
            .await
            .unwrap()
    );
    assert!(subscribers.resolve(&endpoint).await.unwrap().is_none());
    assert!(
        subscribers
            .endpoint_reachable(&endpoint, true)
            .await
            .unwrap()
    );
    assert!(subscribers.resolve(&endpoint).await.unwrap().is_some());
    let inventory = instance.send("alice", "/inventory").await.unwrap();
    assert!(inventory.contains("• lodash 4.17.20"), "{inventory}");
    let unknown = cybersecurity_notify_bot_core::subscribers::EndpointRef {
        platform: "test".to_string(),
        address: "nobody".to_string(),
    };
    assert!(
        !subscribers
            .endpoint_reachable(&unknown, true)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn codes_accept_crockford_look_alikes_and_hyphens() {
    // subscribers.md#joining-an-instance: codes use the Crockford base32 alphabet, whose decoding
    // reads I and L as 1 and O as 0.
    let instance = Instance::new();
    let code = instance.pairing_code().await;
    let typed: String = code
        .chars()
        .map(|c| match c {
            '1' => 'l',
            '0' => 'O',
            other => other,
        })
        .collect();
    let typed = format!("{}-{}", &typed[..5], &typed[5..]);
    // A different code is still refused.
    let wrong: String = code
        .chars()
        .map(|c| if c == 'Z' { 'Y' } else { 'Z' })
        .collect();
    assert_eq!(
        instance.send("alice", &format!("/start {wrong}")).await,
        None
    );
    let reply = instance
        .send("alice", &format!("/start {typed}"))
        .await
        .unwrap();
    assert!(reply.starts_with("You are now the admin"), "{reply}");
}
