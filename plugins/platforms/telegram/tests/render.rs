// SPDX-License-Identifier: MIT

//! Telegram rendering: escaping, links, buttons, and splitting
//! (docs/architecture/platforms.md#conversation-layer, #planned-platforms;
//! docs/architecture/security.md).

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_conversation::{Action, Block, Message, Span};
use cybersecurity_notify_bot_platform_telegram::render::{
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
fn actions_become_buttons_in_rows_when_their_data_fits() {
    let long = format!("/inventory remove pkg:npm/{}@1.0.0", "a".repeat(60));
    let message = Message {
        blocks: vec![Block::Text("Notice".to_string())],
        actions: vec![
            vec![
                Action::command(
                    "Mute this story".to_string(),
                    "/mutes add story 1".to_string(),
                ),
                Action::button("Details".to_string(), "details:1".to_string()),
            ],
            vec![
                Action::command("I no longer use it".to_string(), long.clone()),
                // Data too long and no command: nothing to show.
                Action::button("Lost".to_string(), "x".repeat(MAX_CALLBACK_DATA + 1)),
            ],
        ],
        ..Message::default()
    };
    let rendered = render(&message);
    assert_eq!(
        rendered.buttons,
        [vec![
            Button {
                label: "Mute this story".to_string(),
                data: "/mutes add story 1".to_string(),
                copy: None,
                style: None,
            },
            Button {
                label: "Details".to_string(),
                data: "details:1".to_string(),
                copy: None,
                style: None,
            },
        ]]
    );
    assert_eq!(
        rendered.parts,
        [format!("Notice\nI no longer use it: <code>{long}</code>")]
    );
}

#[test]
fn lines_escape_text_and_render_only_safe_links() {
    let message = Message {
        blocks: vec![Block::Line(vec![
            Span::Text("1. 🔴 ".to_string()),
            Span::Link {
                label: "<script>".to_string(),
                url: "https://example.org/?a=1&b=2".to_string(),
            },
            Span::Text(" — ".to_string()),
            Span::Link {
                label: "trap".to_string(),
                url: "javascript:alert(1)".to_string(),
            },
            Span::Bold("a & b".to_string()),
        ])],
        ..Message::default()
    };
    assert_eq!(
        render(&message).parts,
        [concat!(
            "1. 🔴 <a href=\"https://example.org/?a=1&amp;b=2\">&lt;script&gt;</a> — trap",
            "<b>a &amp; b</b>"
        )]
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
fn a_block_longer_than_the_limit_is_cut_between_words() {
    let words: Vec<String> = (0..1200).map(|i| format!("word{i:04}")).collect();
    let message = Message::text([words.join(" ")]);
    let rendered = render(&message);
    assert!(rendered.parts.len() > 1);
    assert!(
        rendered
            .parts
            .iter()
            .all(|p| units(p) <= MAX_MESSAGE_LENGTH)
    );
    let split: Vec<&str> = rendered
        .parts
        .iter()
        .flat_map(|p| p.split_whitespace())
        .collect();
    assert_eq!(split, words, "a word was cut");
}

#[test]
fn a_message_of_exactly_the_limit_is_sent_whole() {
    // Telegram counts characters, not bytes: 4096 two-byte characters fit in one message.
    let message = Message::text(["é".repeat(MAX_MESSAGE_LENGTH)]);
    assert_eq!(render(&message).parts.len(), 1);
}

#[test]
fn scoped_package_names_do_not_become_mentions() {
    // Telegram links `@word` to an account; `@astrojs/compiler` must stay a package name.
    let message = Message {
        blocks: vec![Block::Item("@astrojs/compiler 2.13.0 · a@b".to_string())],
        ..Message::default()
    };
    assert_eq!(
        render(&message).parts,
        ["• @\u{2060}astrojs/compiler 2.13.0 · a@\u{2060}b"]
    );
}

#[test]
fn command_hints_are_code_and_escaped() {
    let message = Message {
        blocks: vec![Block::Line(vec![
            Span::Text("Send ".to_string()),
            Span::Code("/watch <name> & more".to_string()),
        ])],
        ..Message::default()
    };
    assert_eq!(
        render(&message).parts,
        ["Send <code>/watch &lt;name&gt; &amp; more</code>"]
    );
}

#[test]
fn quotes_are_expandable_and_copy_buttons_carry_their_text() {
    let message = Message {
        blocks: vec![Block::Quote {
            text: "A <long> summary".to_string(),
            collapsed: true,
        }],
        actions: vec![vec![cybersecurity_notify_bot_conversation::Action::copy(
            "📋 Copy code".to_string(),
            "ABCD-1234".to_string(),
        )]],
        ..Message::default()
    };
    let rendered = render(&message);
    assert_eq!(
        rendered.parts,
        ["<blockquote expandable>A &lt;long&gt; summary</blockquote>"]
    );
    assert_eq!(
        rendered.buttons,
        [vec![Button {
            label: "📋 Copy code".to_string(),
            data: String::new(),
            copy: Some("ABCD-1234".to_string()),
            style: None,
        }]]
    );
}

#[test]
fn bot_profile_texts_fit_telegram_limits() {
    // Bot API: setMyDescription takes up to 512 characters, setMyShortDescription up to 120.
    let i18n = cybersecurity_notify_bot_conversation::I18n::load().unwrap();
    for language in i18n.languages() {
        let description = i18n.text(language, "bot-description", None);
        let short = i18n.text(language, "bot-short-description", None);
        assert!(
            description.chars().count() <= 512,
            "{language}: {description}"
        );
        assert!(short.chars().count() <= 120, "{language}: {short}");
        assert!(!short.is_empty() && !description.is_empty());
    }
}
