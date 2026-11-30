// SPDX-License-Identifier: MIT

//! `/timezone`: the time zone every time shown to the subscriber uses
//! (docs/architecture/platforms.md#command-set).

use cybersecurity_notify_bot_core::app::Store;
use cybersecurity_notify_bot_core::ports::StoreError;
use cybersecurity_notify_bot_core::subscribers::Subscriber;
use fluent_bundle::FluentArgs;

use crate::handler::{Conversation, format_time, zone_label};
use crate::message::{Action, Block, Message};

/// Most zones offered for one search.
const ZONE_SUGGESTIONS: usize = 6;

/// IANA zone names that contain `query`, ignoring case, spaces, and underscores; an exact name
/// first. `UTC` is always known.
pub(crate) fn find_zones(query: &str) -> Vec<String> {
    let normalize = |s: &str| s.to_lowercase().replace(['_', ' '], "");
    let needle = normalize(query.trim());
    if needle.is_empty() {
        return Vec::new();
    }
    if needle == "utc" {
        return vec!["UTC".to_string()];
    }
    let mut names: Vec<String> = jiff::tz::db()
        .available()
        .map(|name| name.as_str().to_string())
        // Only canonical-looking zones (Region/City); the database also lists aliases such as
        // `EST5EDT` or `Etc/GMT+3`, whose sign is the opposite of what people expect.
        .filter(|name| name.contains('/') && !name.starts_with("Etc/"))
        .filter(|name| normalize(name).contains(&needle))
        .collect();
    names.sort_by_key(|name| {
        (
            normalize(&zone_label(name)) != needle,
            name.len(),
            name.clone(),
        )
    });
    names.truncate(ZONE_SUGGESTIONS);
    names
}

impl<S: Store> Conversation<S> {
    /// `/timezone [name or city]`.
    pub(crate) async fn timezone(
        &self,
        subscriber: &Subscriber,
        query: &str,
    ) -> Result<Message, StoreError> {
        let language = &subscriber.language;
        if query.trim().is_empty() {
            return Ok(self.timezone_view(subscriber, None));
        }
        let found = find_zones(query);
        let exact = found
            .iter()
            .find(|name| name.eq_ignore_ascii_case(query.trim()))
            .or_else(|| {
                // One match, or several names for the city that was asked for (aliases).
                let city = |name: &String| zone_label(name).to_lowercase();
                let asked = query.trim().to_lowercase();
                let same_city = !found.is_empty() && found.iter().all(|name| city(name) == asked);
                (found.len() == 1 || same_city).then(|| &found[0])
            });
        if let Some(name) = exact {
            self.core()
                .subscribers
                .set_timezone(subscriber.id, name)
                .await?;
            let updated = Subscriber {
                timezone: name.clone(),
                ..subscriber.clone()
            };
            let mut args = FluentArgs::new();
            args.set("zone", name.clone());
            let notice = self.i18n().text(language, "timezone-set", Some(&args));
            let mut reply = self.timezone_view(&updated, Some(notice.clone()));
            reply.toast = Some(notice);
            return Ok(reply);
        }
        let mut args = FluentArgs::new();
        args.set("query", query.trim().to_string());
        if found.is_empty() {
            let mut reply = Message {
                blocks: vec![self.note(language, "timezone-unknown", Some(&args))],
                ..Message::default()
            };
            reply.actions = vec![vec![Action::button(
                self.i18n().text(language, "button-timezone-find", None),
                "ask:tz".to_string(),
            )]];
            return Ok(reply);
        }
        let buttons: Vec<Action> = found
            .iter()
            .map(|name| Action::command(name.replace('_', " "), format!("/timezone {name}")))
            .collect();
        Ok(Message {
            blocks: vec![Block::Text(self.i18n().text(
                language,
                "timezone-choose",
                Some(&args),
            ))],
            actions: buttons.chunks(2).map(<[Action]>::to_vec).collect(),
            ..Message::default()
        })
    }

    /// The current zone, the time there, and the ways to change it.
    fn timezone_view(&self, subscriber: &Subscriber, notice: Option<String>) -> Message {
        let language = &subscriber.language;
        let mut args = FluentArgs::new();
        args.set("zone", subscriber.timezone.clone());
        args.set("now", format_time(self.core().now(), &subscriber.timezone));
        let mut blocks: Vec<Block> = notice.into_iter().map(Block::Text).collect();
        blocks.push(Block::Heading(self.i18n().text(
            language,
            "timezone-current",
            Some(&args),
        )));
        blocks.push(self.note(language, "timezone-usage", None));
        Message {
            blocks,
            actions: vec![vec![
                Action::button(
                    self.i18n().text(language, "button-timezone-find", None),
                    "ask:tz".to_string(),
                ),
                Action::command("UTC".to_string(), "/timezone UTC".to_string()),
            ]],
            replace: true,
            ..Message::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::find_zones;

    #[test]
    fn zones_are_found_by_city_or_name() {
        // `America/Buenos_Aires` and `America/Argentina/Buenos_Aires` name the same zone.
        assert_eq!(
            crate::handler::zone_label(&find_zones("Buenos Aires")[0]),
            "Buenos Aires"
        );
        assert_eq!(find_zones("europe/madrid"), ["Europe/Madrid"]);
        assert_eq!(find_zones("utc"), ["UTC"]);
        assert!(find_zones("zzzz").is_empty());
        assert!(find_zones("america").len() <= 6);
        assert!(find_zones("gmt").iter().all(|z| !z.starts_with("Etc/")));
    }
}
