// SPDX-License-Identifier: MIT

//! Commands, permissions, the platform-neutral message model, and i18n for CyberSecurityNotifyBot
//! (docs/architecture/platforms.md#conversation-layer).
//!
//! Commands are defined once here; platform plugins render the message model natively and pass
//! incoming messages to [`Conversation::handle`].

pub mod commands;
mod delivery;
mod digest;
pub mod display;
mod export;
mod handler;
mod history;
pub mod i18n;
pub mod message;
mod notice;
mod report;
mod search;
mod status;
mod timezone;

pub use handler::{ATTRIBUTION, About, Attachment, ChatKind, Conversation, Incoming, LICENSE};
pub use i18n::I18n;
pub use message::{
    Action, ActionKind, Block, ButtonStyle, CodeKind, GeneratedCode, Message, OutgoingFile, Span,
    render_plain,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translations_only_define_keys_of_the_reference_locale() {
        // delivery.md: English is the reference; other locales translate its keys.
        let i18n = I18n::load().unwrap();
        let reference = i18n.keys("en");
        for language in i18n.languages() {
            for key in i18n.keys(language) {
                assert!(
                    reference.contains(&key),
                    "locales/{language} defines unknown key {key}"
                );
            }
        }
    }

    #[test]
    fn every_command_has_a_reference_description() {
        let i18n = I18n::load().unwrap();
        let reference = i18n.keys("en");
        for spec in commands::COMMANDS {
            assert!(
                reference.iter().any(|k| k == spec.description),
                "{} has no description in locales/en",
                spec.name
            );
        }
    }

    #[test]
    fn every_listed_command_has_detailed_help() {
        let i18n = I18n::load().unwrap();
        let reference = i18n.keys("en");
        for spec in commands::COMMANDS {
            if spec.group != commands::Group::Hidden {
                assert!(
                    reference.contains(&spec.help_key()),
                    "{} has no {} in locales/en",
                    spec.name,
                    spec.help_key()
                );
            }
        }
    }

    #[test]
    fn report_file_texts_fit_the_standard_pdf_fonts() {
        // delivery.md#localization-i18n: the PDF uses the standard fonts with WinAnsi, so every
        // text it prints must encode there; a translation into another script fails here until
        // a font is embedded.
        let i18n = I18n::load().unwrap();
        let printed = |key: &str| {
            ["export-", "level-", "count-", "held-", "scan-entry"]
                .iter()
                .any(|prefix| key.starts_with(prefix))
                || key == "details-cvss"
                || key == "details-epss"
        };
        for language in i18n.languages() {
            for key in i18n.keys(language).into_iter().filter(|k| printed(k)) {
                let text = i18n.text(language, &key, None);
                assert!(
                    export::pdf::fits_win_ansi(&text),
                    "locales/{language} {key} does not fit WinAnsi: {text}"
                );
            }
        }
    }

    #[test]
    fn missing_keys_fall_back_to_english() {
        let i18n = I18n::load().unwrap();
        // `language-name` exists everywhere; an unknown language falls back to English.
        assert_eq!(i18n.text("xx", "language-name", None), "English");
        assert_eq!(i18n.text("es", "language-name", None), "Español");
    }
}
