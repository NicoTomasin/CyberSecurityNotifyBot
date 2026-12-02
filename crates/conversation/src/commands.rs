// SPDX-License-Identifier: MIT

//! The command registry: every command is defined once, with its permission, availability, and
//! localized help (docs/architecture/platforms.md#conversation-layer).

/// Who may run a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Anyone, including unregistered chats (only `/start`).
    Anyone,
    /// Any registered subscriber.
    Subscriber,
    /// Admins only.
    Admin,
}

/// Where a command can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Private chats only.
    Private,
}

/// The topic a command is listed under in `/help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Not listed (`/start`).
    Hidden,
    /// The inventory: uploads and entries.
    Stack,
    /// What reaches the subscriber: the report, rules, mutes.
    Alerts,
    /// Watched technologies.
    Watching,
    /// The bot itself: help, language, about.
    Bot,
    /// Admin commands.
    Admin,
}

impl Group {
    /// Groups in `/help` order.
    pub const LISTED: [Self; 5] = [
        Self::Stack,
        Self::Alerts,
        Self::Watching,
        Self::Bot,
        Self::Admin,
    ];

    /// Fluent key of the group heading.
    pub fn heading(self) -> &'static str {
        match self {
            Self::Hidden => "",
            Self::Stack => "help-group-stack",
            Self::Alerts => "help-group-alerts",
            Self::Watching => "help-group-watching",
            Self::Bot => "help-group-bot",
            Self::Admin => "help-group-admin",
        }
    }
}

/// A command definition. Its detailed help is the Fluent message `help-<name>`, and the words
/// people may type for it in each language are the comma-separated message `alias-<name>`.
#[derive(Debug, Clone, Copy)]
pub struct CommandSpec {
    /// Name without the slash.
    pub name: &'static str,
    /// Required permission.
    pub permission: Permission,
    /// Where it can be used.
    pub availability: Availability,
    /// Topic in `/help`.
    pub group: Group,
    /// Fluent key of the one-line description shown by `/help` and the platform command menu.
    pub description: &'static str,
}

impl CommandSpec {
    /// Fluent key of the detailed help.
    pub fn help_key(&self) -> String {
        format!("help-{}", self.name)
    }

    /// Fluent key of the localized aliases.
    pub fn alias_key(&self) -> String {
        format!("alias-{}", self.name)
    }
}

/// Every command, in `/help` order.
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "start",
        permission: Permission::Anyone,
        availability: Availability::Private,
        group: Group::Hidden,
        description: "command-start",
    },
    CommandSpec {
        name: "help",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Bot,
        description: "command-help",
    },
    CommandSpec {
        name: "about",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Bot,
        description: "command-about",
    },
    CommandSpec {
        name: "upload",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Stack,
        description: "command-upload",
    },
    CommandSpec {
        name: "inventory",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Stack,
        description: "command-inventory",
    },
    CommandSpec {
        name: "report",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-report",
    },
    CommandSpec {
        name: "search",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-search",
    },
    CommandSpec {
        name: "history",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-history",
    },
    CommandSpec {
        name: "watch",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Watching,
        description: "command-watch",
    },
    CommandSpec {
        name: "unwatch",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Watching,
        description: "command-unwatch",
    },
    CommandSpec {
        name: "watching",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Watching,
        description: "command-watching",
    },
    CommandSpec {
        name: "rules",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-rules",
    },
    CommandSpec {
        name: "delivery",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-delivery",
    },
    CommandSpec {
        name: "mutes",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Alerts,
        description: "command-mutes",
    },
    CommandSpec {
        name: "language",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Bot,
        description: "command-language",
    },
    CommandSpec {
        name: "timezone",
        permission: Permission::Subscriber,
        availability: Availability::Private,
        group: Group::Bot,
        description: "command-timezone",
    },
    CommandSpec {
        name: "invite",
        permission: Permission::Admin,
        availability: Availability::Private,
        group: Group::Admin,
        description: "command-invite",
    },
    CommandSpec {
        name: "status",
        permission: Permission::Admin,
        availability: Availability::Private,
        group: Group::Admin,
        description: "command-status",
    },
    CommandSpec {
        name: "subscribers",
        permission: Permission::Admin,
        availability: Availability::Private,
        group: Group::Admin,
        description: "command-subscribers",
    },
    CommandSpec {
        name: "remove",
        permission: Permission::Admin,
        availability: Availability::Private,
        group: Group::Admin,
        description: "command-remove",
    },
];

/// The definition of command `name`.
pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|c| c.name == name)
}

/// Edit distance between two short words, counted in characters.
pub fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut current = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != *cb);
            current.push(substitution.min(previous[j + 1] + 1).min(current[j] + 1));
        }
        previous = current;
    }
    previous[b.len()]
}

/// How close `word` is to a command called `name` or known by one of `aliases`; `None` when it is
/// not close enough to suggest. Lower is closer; `0` is an exact name or alias.
pub fn closeness(word: &str, name: &str, aliases: &[String]) -> Option<usize> {
    let word = word.trim().trim_start_matches('/').to_lowercase();
    if word.is_empty() {
        return None;
    }
    std::iter::once(name)
        .chain(aliases.iter().map(String::as_str))
        .filter_map(|candidate| {
            if candidate == word {
                return Some(0);
            }
            let prefix = word.chars().count() >= 3
                && (candidate.starts_with(&word) || word.starts_with(candidate));
            if prefix {
                return Some(1);
            }
            let d = distance(&word, candidate);
            let allowed = if candidate.chars().count() >= 5 { 2 } else { 1 };
            (d <= allowed).then_some(d + 1)
        })
        .min()
}

/// A parsed command line: `/name@bot arg1 arg2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine<'a> {
    /// Lowercased name without slash or bot suffix.
    pub name: String,
    /// Whitespace-separated arguments.
    pub args: Vec<&'a str>,
}

/// Parses `text` as a command, if it starts with `/`.
pub fn parse(text: &str) -> Option<CommandLine<'_>> {
    let rest = text.trim().strip_prefix('/')?;
    let mut parts = rest.split_whitespace();
    let first = parts.next()?;
    // Telegram appends `@botname` in groups.
    let name = first
        .split('@')
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    Some(CommandLine {
        name,
        args: parts.collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_parsed_with_bot_suffix_and_arguments() {
        let parsed = parse("/Start@cybersecurity_notify_bot_bot  ABC123 ").unwrap();
        assert_eq!(parsed.name, "start");
        assert_eq!(parsed.args, ["ABC123"]);
        assert_eq!(parse("hello"), None);
        assert_eq!(parse("/"), None);
    }

    #[test]
    fn close_words_and_aliases_are_suggested() {
        let none: Vec<String> = Vec::new();
        assert_eq!(closeness("watchin", "watching", &none), Some(1));
        assert_eq!(closeness("/rlues", "rules", &none), Some(3));
        assert_eq!(
            closeness("Reglas", "rules", &["reglas".to_string()]),
            Some(0)
        );
        assert_eq!(closeness("zzz", "rules", &none), None);
        assert_eq!(closeness("", "rules", &none), None);
        assert_eq!(distance("kitten", "sitting"), 3);
    }

    #[test]
    fn only_start_is_left_out_of_help() {
        for spec in COMMANDS {
            assert_eq!(
                spec.group == Group::Hidden,
                spec.name == "start",
                "{}",
                spec.name
            );
        }
    }
}
