// SPDX-License-Identifier: MIT

//! Presentation helpers shared by replies and notifications: readable component names, severity
//! badges, stable keys for buttons, and pagination.

use cybersecurity_notify_bot_model::SeverityLevel;

use crate::message::{Action, Block, Span};

/// A purl as people read it: `pkg:npm/%40astrojs/compiler` is `@astrojs/compiler`; other
/// ecosystems keep their type, as in `tokio (cargo)`. Anything else is returned as given.
pub fn component_name(purl: &str) -> String {
    let Some((kind, path)) = purl.strip_prefix("pkg:").and_then(|p| p.split_once('/')) else {
        return purl.to_string();
    };
    let name = percent_decode(path);
    if kind == "npm" {
        name
    } else {
        format!("{name} ({kind})")
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        match (
            bytes[i],
            bytes.get(i + 1).copied(),
            bytes.get(i + 2).copied(),
        ) {
            (b'%', Some(h), Some(l)) if hex(h).is_some() && hex(l).is_some() => {
                // Two hex digits always fit in a byte.
                out.push(
                    u8::try_from(hex(h).unwrap_or(0) * 16 + hex(l).unwrap_or(0)).unwrap_or(b'?'),
                );
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The badge shown before a severity, the same in every language.
pub fn severity_badge(level: SeverityLevel) -> &'static str {
    match level {
        SeverityLevel::Critical => "🔴",
        SeverityLevel::High => "🟠",
        SeverityLevel::Medium => "🟡",
        SeverityLevel::Low => "🟢",
        SeverityLevel::Unknown => "⚪",
    }
}

/// A stored identifier (`kind:value`) as people know it: the value alone, linked to its public
/// record when the kind has one (GHSA to the GitHub advisory database, CVE to cve.org).
pub fn identifier_span(identifier: &str) -> Span {
    let (kind, value) = identifier.split_once(':').unwrap_or(("", identifier));
    let url = match kind {
        "ghsa" => Some(format!("https://github.com/advisories/{value}")),
        "cve" => Some(format!("https://www.cve.org/CVERecord?id={value}")),
        _ => None,
    };
    match url {
        // Identifiers come from sources: only well-formed ones become links.
        Some(url) if value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => Span::Link {
            label: value.to_string(),
            url,
        },
        _ => Span::Text(value.to_string()),
    }
}

/// A short, stable key for an inventory entry, small enough for button data (FNV-1a, 64 bits).
pub fn entry_key(component: &str, version: Option<&str>) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in component
        .bytes()
        .chain(std::iter::once(b'@'))
        .chain(version.unwrap_or_default().bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// A translated text as spans: parts between backticks are commands or values to type, shown as
/// code; the rest is plain text. Only for texts written in `locales/`, never for source content.
pub fn marked(text: &str) -> Vec<Span> {
    text.split('`')
        .enumerate()
        .filter(|(_, part)| !part.is_empty())
        .map(|(i, part)| {
            if i % 2 == 1 {
                Span::Code(part.to_string())
            } else {
                Span::Text(part.to_string())
            }
        })
        .collect()
}

/// A translated text as one block per line, with commands between backticks shown as code.
pub fn marked_lines(text: &str) -> Vec<Block> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| Block::Line(marked(line)))
        .collect()
}

/// A page of a list: the 1-based page actually shown, the number of pages, and the slice.
pub fn page<T>(items: &[T], requested: usize, size: usize) -> (usize, usize, &[T]) {
    let pages = items.len().div_ceil(size).max(1);
    let current = requested.clamp(1, pages);
    let start = (current - 1) * size;
    let end = (start + size).min(items.len());
    (current, pages, &items[start.min(end)..end])
}

/// Previous and next buttons around a page indicator; empty when there is a single page.
/// `data(page)` gives the button data of a page.
pub fn pager(current: usize, pages: usize, data: impl Fn(usize) -> String) -> Vec<Action> {
    if pages <= 1 {
        return Vec::new();
    }
    let mut row = Vec::new();
    if current > 1 {
        row.push(Action::button("◀".to_string(), data(current - 1)));
    }
    row.push(Action::button(format!("{current}/{pages}"), data(current)));
    if current < pages {
        row.push(Action::button("▶".to_string(), data(current + 1)));
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_drop_the_kind_and_link_to_their_record() {
        assert_eq!(
            identifier_span("ghsa:GHSA-26w7-cxv4-gfx2"),
            Span::Link {
                label: "GHSA-26w7-cxv4-gfx2".to_string(),
                url: "https://github.com/advisories/GHSA-26w7-cxv4-gfx2".to_string(),
            }
        );
        assert_eq!(
            identifier_span("cve:CVE-2026-1234"),
            Span::Link {
                label: "CVE-2026-1234".to_string(),
                url: "https://www.cve.org/CVERecord?id=CVE-2026-1234".to_string(),
            }
        );
        assert_eq!(
            identifier_span("osv:MAL-2026-1"),
            Span::Text("MAL-2026-1".to_string())
        );
        // A value that could change the URL stays text.
        assert_eq!(
            identifier_span("cve:CVE-1?x=\"y\""),
            Span::Text("CVE-1?x=\"y\"".to_string())
        );
    }

    #[test]
    fn purls_are_shown_decoded() {
        assert_eq!(
            component_name("pkg:npm/%40astrojs/compiler"),
            "@astrojs/compiler"
        );
        assert_eq!(component_name("pkg:npm/lodash"), "lodash");
        assert_eq!(component_name("pkg:cargo/tokio"), "tokio (cargo)");
        assert_eq!(component_name("product:x"), "product:x");
        assert_eq!(component_name("pkg:npm/bad%zz"), "bad%zz");
    }

    #[test]
    fn pages_are_clamped() {
        let items: Vec<u32> = (1..=25).collect();
        assert_eq!(page(&items, 3, 10), (3, 3, &items[20..]));
        assert_eq!(page(&items, 9, 10).0, 3);
        assert_eq!(page(&items, 0, 10), (1, 3, &items[..10]));
        let empty: Vec<u32> = Vec::new();
        assert_eq!(page(&empty, 1, 10), (1, 1, &empty[..]));
    }

    #[test]
    fn backticks_mark_code() {
        assert_eq!(
            marked("Send `/watch <name>`, for example `/watch Node.js`."),
            vec![
                Span::Text("Send ".to_string()),
                Span::Code("/watch <name>".to_string()),
                Span::Text(", for example ".to_string()),
                Span::Code("/watch Node.js".to_string()),
                Span::Text(".".to_string()),
            ]
        );
        assert_eq!(
            marked_lines(
                "a

 b "
            )
            .len(),
            2
        );
    }

    #[test]
    fn entry_keys_differ_by_version() {
        assert_ne!(
            entry_key("pkg:npm/a", Some("1")),
            entry_key("pkg:npm/a", None)
        );
        assert_eq!(entry_key("pkg:npm/a", Some("1")).len(), 16);
    }
}
