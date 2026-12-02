// SPDX-License-Identifier: MIT

//! Free-form organization entities (docs/architecture/taxonomy.md#free-form-organizations):
//! `org:<domain or slug>` IDs derived deterministically from a domain or a name, so that sources
//! and subscribers agree on an organization without a taxonomy file.

/// Longest value after `org:`.
const MAX_LEN: usize = 100;

/// Corporate suffixes dropped from the end of a name, so that "Adobe Inc." and "Adobe" agree.
const SUFFIXES: &[&str] = &[
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "gmbh",
    "ag",
    "sa",
    "plc",
    "llp",
];

/// The free-form organization ID for a domain, a URL, a name, or an `org:` ID: `org:<domain>`
/// for a domain (lowercase, without scheme, `www.`, port, or path), `org:<slug>` for a name
/// (lowercase ASCII words joined with `-`, without corporate suffixes). `None` when nothing
/// usable is left.
pub fn org_id(input: &str) -> Option<String> {
    let lower = input.trim().to_lowercase();
    let lower = lower.strip_prefix("org:").unwrap_or(&lower).trim();
    if lower.is_empty() {
        return None;
    }
    let value = domain(lower).unwrap_or_else(|| slug(lower));
    (!value.is_empty() && value.len() <= MAX_LEN).then(|| format!("org:{value}"))
}

/// Whether `id` is a valid free-form (or taxonomy) organization ID.
pub fn is_org_id(id: &str) -> bool {
    id.strip_prefix("org:").is_some_and(|value| {
        !value.is_empty()
            && value.len() <= MAX_LEN
            && !value.starts_with(['-', '.'])
            && !value.ends_with(['-', '.'])
            && value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
    })
}

/// The host of a domain or URL, when `text` is one.
fn domain(text: &str) -> Option<String> {
    let rest = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))
        .unwrap_or(text);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.split(':').next()?;
    let host = host.strip_prefix("www.").unwrap_or(host);
    let valid = host.contains('.')
        && !host.starts_with(['-', '.'])
        && !host.ends_with(['-', '.'])
        && !host.contains("..")
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'));
    valid.then(|| host.to_string())
}

fn slug(name: &str) -> String {
    let mut words: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    while words.len() > 1 && words.last().is_some_and(|w| SUFFIXES.contains(w)) {
        words.pop();
    }
    words.join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_and_names_normalize_to_stable_ids() {
        let cases = [
            ("adobe.com", Some("org:adobe.com")),
            ("  WWW.Adobe.COM ", Some("org:adobe.com")),
            ("https://www.adobe.com/legal?x=1", Some("org:adobe.com")),
            ("org:adobe.com", Some("org:adobe.com")),
            ("Adobe", Some("org:adobe")),
            ("Adobe Inc.", Some("org:adobe")),
            ("Batten & Shaw, Inc.", Some("org:batten-shaw")),
            ("Example Corp", Some("org:example")),
            ("Inc", Some("org:inc")),
            ("Node.js", Some("org:node.js")),
            ("  ", None),
            ("***", None),
            ("org:", None),
        ];
        for (input, expected) in cases {
            assert_eq!(org_id(input).as_deref(), expected, "{input:?}");
        }
    }

    #[test]
    fn generated_ids_are_valid_ids() {
        for input in ["adobe.com", "Adobe Inc.", "a b c", "x.y.z"] {
            assert!(is_org_id(&org_id(input).unwrap()), "{input}");
        }
        for bad in ["org:", "org:-a", "org:a.", "org:A", "tech:x", "org:a b"] {
            assert!(!is_org_id(bad), "{bad}");
        }
    }
}
