// SPDX-License-Identifier: MIT

//! `/delivery`: the delivery mode of each severity level and the quiet hours
//! (docs/architecture/delivery.md#per-severity-modes-and-quiet-hours,
//! docs/architecture/platforms.md#command-set).

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::schedule::{
    DeliveryMode, DeliveryPrefs, LEVELS, QuietHours, format_time_of_day, parse_time_of_day,
};
use cybersecurity_notify_bot_core::subscribers::Subscriber;
use cybersecurity_notify_bot_model::SeverityLevel;
use fluent_bundle::FluentArgs;

use crate::display;
use crate::handler::Conversation;
use crate::message::{Action, Block, Message};

/// What a `/delivery` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Request {
    /// Show the current settings.
    Show,
    /// Set the mode of one level.
    Mode(SeverityLevel, DeliveryMode),
    /// Set or, with `None`, remove the quiet hours.
    Quiet(Option<QuietHours>),
    /// Restore the defaults.
    Reset,
}

/// The level named `text` (`critical`, `high`, `medium`, `low`, `unknown`), ignoring case.
fn level(text: &str) -> Option<SeverityLevel> {
    SeverityLevel::parse(&text.to_ascii_lowercase())
}

/// `HH:MM-HH:MM` as a quiet window; `None` when malformed or empty (`from` equal to `to`).
fn window(text: &str) -> Option<((u8, u8), (u8, u8))> {
    let (from, to) = text.split_once('-')?;
    let (from, to) = (parse_time_of_day(from).ok()?, parse_time_of_day(to).ok()?);
    (from != to).then_some((from, to))
}

/// The arguments of `/delivery`; `None` when they are not valid.
fn parse(args: &[&str]) -> Option<Request> {
    match args {
        [] => Some(Request::Show),
        ["reset"] => Some(Request::Reset),
        ["quiet", "off"] => Some(Request::Quiet(None)),
        ["quiet", range, rest @ ..] => {
            let (from, to) = window(range)?;
            let except = match rest {
                [] => Vec::new(),
                ["except", names @ ..] if !names.is_empty() => names
                    .join(",")
                    .split(',')
                    .filter(|name| !name.is_empty())
                    .map(level)
                    .collect::<Option<Vec<_>>>()?,
                _ => return None,
            };
            Some(Request::Quiet(Some(QuietHours { from, to, except })))
        }
        [name, mode @ ("instant" | "hourly" | "off")] => {
            Some(Request::Mode(level(name)?, mode.parse().ok()?))
        }
        [name, "daily", time] => {
            let (h, m) = parse_time_of_day(time).ok()?;
            Some(Request::Mode(level(name)?, DeliveryMode::daily(h, m)?))
        }
        [name, mode] => Some(Request::Mode(level(name)?, mode.parse().ok()?)),
        _ => None,
    }
}

/// The mode a level's "daily" button sets.
const DAILY_BUTTON: (u8, u8) = (9, 0);

impl<S: Store> Conversation<S> {
    /// `/delivery [<severity> <mode> | quiet <window> | reset]`.
    pub(crate) async fn delivery(
        &self,
        subscriber: &Subscriber,
        args: &[&str],
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        let Some(request) = parse(args) else {
            return Ok(self.say(language, "delivery-invalid", None));
        };
        let service = &self.core().delivery;
        let rescheduled = match request {
            Request::Show => None,
            Request::Mode(level, mode) => Some(service.set_mode(subscriber.id, level, mode).await?),
            Request::Quiet(quiet) => Some(service.set_quiet(subscriber.id, quiet).await?),
            Request::Reset => Some(service.reset(subscriber.id).await?),
        };
        let prefs = service.prefs(subscriber.id).await?;
        let mut blocks = Vec::new();
        let mut toast = None;
        if let Some(count) = rescheduled {
            let saved = self.i18n().text(language, "delivery-saved", None);
            blocks.push(Block::Text(saved.clone()));
            toast = Some(saved);
            if count > 0 {
                let mut values = FluentArgs::new();
                values.set("count", count);
                blocks.push(Block::Text(self.i18n().text(
                    language,
                    "delivery-rescheduled",
                    Some(&values),
                )));
            }
        }
        let mut values = FluentArgs::new();
        values.set("zone", subscriber.timezone.clone());
        blocks.push(Block::Heading(self.i18n().text(
            language,
            "delivery-header",
            Some(&values),
        )));
        for level in LEVELS {
            let mut values = FluentArgs::new();
            values.set("badge", display::severity_badge(level));
            values.set("level", self.i18n().text(language, &level_key(level), None));
            values.set("mode", self.mode_text(language, prefs.mode(level)));
            blocks.push(Block::Item(self.i18n().text(
                language,
                "delivery-level",
                Some(&values),
            )));
        }
        blocks.push(Block::Text(self.quiet_text(language, &prefs)));
        blocks.push(self.note(language, "delivery-usage", None));
        Ok(Message {
            blocks,
            actions: self.delivery_buttons(language, &prefs),
            replace: true,
            toast,
            ..Message::default()
        })
    }

    /// A mode in words.
    fn mode_text(&self, language: &str, mode: DeliveryMode) -> String {
        let (key, time) = match mode {
            DeliveryMode::Instant => ("delivery-mode-instant", None),
            DeliveryMode::Hourly => ("delivery-mode-hourly", None),
            DeliveryMode::Daily(h, m) => ("delivery-mode-daily", Some(format_time_of_day(h, m))),
            DeliveryMode::Off => ("delivery-mode-off", None),
        };
        let mut values = FluentArgs::new();
        if let Some(time) = time {
            values.set("time", time);
        }
        self.i18n().text(language, key, Some(&values))
    }

    /// The quiet hours in words, or that there are none.
    fn quiet_text(&self, language: &str, prefs: &DeliveryPrefs) -> String {
        let Some(quiet) = &prefs.quiet else {
            return self.i18n().text(language, "delivery-quiet-none", None);
        };
        let mut values = FluentArgs::new();
        values.set("from", format_time_of_day(quiet.from.0, quiet.from.1));
        values.set("to", format_time_of_day(quiet.to.0, quiet.to.1));
        let key = if quiet.except.is_empty() {
            "delivery-quiet"
        } else {
            let names: Vec<String> = quiet
                .except
                .iter()
                .map(|l| self.i18n().text(language, &level_key(*l), None))
                .collect();
            values.set("except", names.join(", "));
            "delivery-quiet-except"
        };
        self.i18n().text(language, key, Some(&values))
    }

    /// One row of mode buttons per level, then the quiet hours and reset buttons.
    fn delivery_buttons(&self, language: &str, prefs: &DeliveryPrefs) -> Vec<Vec<Action>> {
        let daily = DeliveryMode::Daily(DAILY_BUTTON.0, DAILY_BUTTON.1);
        let mut rows: Vec<Vec<Action>> = LEVELS
            .iter()
            .map(|level| {
                let badge = display::severity_badge(*level);
                [
                    (DeliveryMode::Instant, "button-delivery-instant", "instant"),
                    (DeliveryMode::Hourly, "button-delivery-hourly", "hourly"),
                    (daily, "button-delivery-daily", "daily 09:00"),
                    (DeliveryMode::Off, "button-delivery-off", "off"),
                ]
                .into_iter()
                .map(|(mode, key, arg)| {
                    let name = self.i18n().text(language, key, None);
                    let mark = if prefs.mode(*level) == mode {
                        "✓ "
                    } else {
                        ""
                    };
                    Action::command(
                        format!("{mark}{badge} {name}"),
                        format!("/delivery {} {arg}", level.as_str()),
                    )
                })
                .collect()
            })
            .collect();
        let mut last = Vec::new();
        last.push(if prefs.quiet.is_some() {
            Action::command(
                self.i18n()
                    .text(language, "button-delivery-quiet-off", None),
                "/delivery quiet off".to_string(),
            )
        } else {
            Action::command(
                self.i18n().text(language, "button-delivery-quiet-on", None),
                "/delivery quiet 23:00-08:00 except critical".to_string(),
            )
        });
        if *prefs != DeliveryPrefs::default() {
            last.push(Action::command(
                self.i18n().text(language, "button-rules-reset", None),
                "/delivery reset".to_string(),
            ));
        }
        rows.push(last);
        rows
    }
}

/// Fluent key of a level's name in running text.
fn level_key(level: SeverityLevel) -> String {
    format!("level-{}", level.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Option<Request> {
        parse(&text.split_whitespace().collect::<Vec<_>>())
    }

    #[test]
    fn the_documented_syntax_parses() {
        // docs/architecture/platforms.md#command-set, `/delivery`.
        assert_eq!(parsed(""), Some(Request::Show));
        assert_eq!(parsed("reset"), Some(Request::Reset));
        assert_eq!(
            parsed("high instant"),
            Some(Request::Mode(SeverityLevel::High, DeliveryMode::Instant))
        );
        assert_eq!(
            parsed("Low hourly"),
            Some(Request::Mode(SeverityLevel::Low, DeliveryMode::Hourly))
        );
        assert_eq!(
            parsed("medium daily 09:00"),
            Some(Request::Mode(
                SeverityLevel::Medium,
                DeliveryMode::Daily(9, 0)
            ))
        );
        assert_eq!(
            parsed("low off"),
            Some(Request::Mode(SeverityLevel::Low, DeliveryMode::Off))
        );
        assert_eq!(parsed("quiet off"), Some(Request::Quiet(None)));
        assert_eq!(
            parsed("quiet 23:00-08:00"),
            Some(Request::Quiet(Some(QuietHours {
                from: (23, 0),
                to: (8, 0),
                except: Vec::new()
            })))
        );
        for text in [
            "quiet 23:00-08:00 except critical,high",
            "quiet 23:00-08:00 except critical, high",
        ] {
            assert_eq!(
                parsed(text),
                Some(Request::Quiet(Some(QuietHours {
                    from: (23, 0),
                    to: (8, 0),
                    except: vec![SeverityLevel::Critical, SeverityLevel::High]
                })))
            );
        }
    }

    #[test]
    fn malformed_input_is_rejected() {
        for text in [
            "bogus",
            "high",
            "high sometimes",
            "high daily",
            "high daily 9:00",
            "high daily 25:00",
            "medium daily 09:00 extra",
            "quiet",
            "quiet 23:00",
            "quiet 23:00-25:00",
            "quiet 08:00-08:00",
            "quiet 23:00-08:00 except",
            "quiet 23:00-08:00 except bogus",
            "quiet 23:00-08:00 critical",
            "reset now",
        ] {
            assert_eq!(parsed(text), None, "{text}");
        }
    }
}
