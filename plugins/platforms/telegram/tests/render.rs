// SPDX-License-Identifier: AGPL-3.0-or-later

//! Telegram rendering: escaping, links, buttons, and splitting
//! (docs/architecture/platforms.md#conversation-layer, #planned-platforms;
//! docs/architecture/security.md).

#![allow(clippy::unwrap_used)]

use secure_notify_conversation::{Action, Block, Message};
use secure_notify_platform_telegram::render::{
    Button, MAX_CALLBACK_DATA, MAX_MESSAGE_LENGTH, render,
};

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

#[test]
fn source_text_is_escaped_and_only_web_links_are_links() {
    let message = Message {
        blocks: vec![
            Block::Heading("<b>Bold</b> & \"quoted\"".to_string()),
            Block::Field {
                label: "CVSS".to_string(),
                value: "7.2 (v3.1)".to_string(),
            },
            Block::Item("a < b".to_string()),
            Block::Link {
                label: "Details".to_string(),
                url: "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm?a=1&b=\"2\"".to_string(),
            },
            Block::Link {
                label: "Trap".to_string(),
                url: "javascript:alert(1)".to_string(),
            },
        ],
        ..Message::default()
    };
    let rendered = render(&message);
    assert_eq!(
        rendered.parts,
        [concat!(
            "<b>&lt;b&gt;Bold&lt;/b&gt; &amp; &quot;quoted&quot;</b>\n",
            "<b>CVSS:</b> 7.2 (v3.1)\n",
            "• a &lt; b\n",
            "<a href=\"https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm?a=1&amp;b=&quot;2&quot;\">Details</a>\n",
            "Trap"
        )]
    );
}

#[test]
fn actions_become_buttons_when_their_data_fits() {
    let long = format!("/inventory remove pkg:npm/{}@1.0.0", "a".repeat(60));
    let message = Message {
        blocks: vec![Block::Text("Notice".to_string())],
        actions: vec![
            Action {
                label: "Mute this story".to_string(),
                data: "/mutes add story 1".to_string(),
                command: "/mutes add story 1".to_string(),
            },
            Action {
                label: "I no longer use it".to_string(),
                data: long.clone(),
                command: long.clone(),
            },
            Action {
                label: "Details".to_string(),
                data: "details:1".to_string(),
                command: String::new(),
            },
            // Data too long and no command: nothing to show.
            Action {
                label: "Lost".to_string(),
                data: "x".repeat(MAX_CALLBACK_DATA + 1),
                command: String::new(),
            },
        ],
        generated_code: None,
    };
    let rendered = render(&message);
    assert_eq!(
        rendered.buttons,
        [
            Button {
                label: "Mute this story".to_string(),
                data: "/mutes add story 1".to_string(),
            },
            Button {
                label: "Details".to_string(),
                data: "details:1".to_string(),
            },
        ]
    );
    assert_eq!(
        rendered.parts,
        [format!("Notice\nI no longer use it: <code>{long}</code>")]
    );
}

#[test]
fn long_messages_are_split_between_blocks_below_the_limit() {
    let items: Vec<String> = (0..400)
        .map(|i| format!("pkg:npm/package-{i:04} 1.0.{i}"))
        .collect();
    let message = Message {
        blocks: items.iter().cloned().map(Block::Item).collect(),
        ..Message::default()
    };
    let rendered = render(&message);
    assert!(rendered.parts.len() > 1);
    assert!(
        rendered
            .parts
            .iter()
            .all(|p| units(p) <= MAX_MESSAGE_LENGTH)
    );
    let lines: Vec<String> = rendered
        .parts
        .iter()
        .flat_map(|p| p.lines().map(str::to_string))
        .collect();
    let expected: Vec<String> = items.iter().map(|i| format!("• {i}")).collect();
    assert_eq!(lines, expected);
}

#[test]
fn a_block_longer_than_the_limit_is_cut_outside_escape_sequences() {
    // 3,000 ampersands escape to 15,000 characters; astral characters count twice.
    let text = format!("{}{}", "&".repeat(3000), "😀".repeat(3000));
    let message = Message::text([text]);
    let rendered = render(&message);
    assert!(
        rendered
            .parts
            .iter()
            .all(|p| units(p) <= MAX_MESSAGE_LENGTH)
    );
    for part in &rendered.parts {
        let stripped = part.replace("&amp;", "");
        assert!(!stripped.contains('&'), "cut inside an escape: {part}");
    }
    let joined = rendered.parts.concat();
    assert_eq!(joined.matches("&amp;").count(), 3000);
    assert_eq!(joined.matches('😀').count(), 3000);
}

#[test]
fn a_message_of_exactly_the_limit_is_sent_whole() {
    // Telegram counts characters, not bytes: 4096 two-byte characters fit in one message.
    let message = Message::text(["é".repeat(MAX_MESSAGE_LENGTH)]);
    assert_eq!(render(&message).parts.len(), 1);
}
