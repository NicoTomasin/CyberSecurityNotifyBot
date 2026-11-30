// SPDX-License-Identifier: MIT

//! The report as Markdown. Text from sources is escaped, and only `http`/`https` links become
//! links (docs/architecture/security.md).

use std::fmt::Write as _;

use super::Document;
use crate::message::is_safe_link;

/// Escapes text so Markdown shows it literally.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '`'
                | '*'
                | '_'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | '#'
                | '+'
                | '-'
                | '.'
                | '!'
                | '|'
                | '<'
                | '>'
                | '~'
        ) {
            out.push('\\');
        }
        // Line breaks inside a field would start new Markdown blocks.
        out.push(if c == '\n' || c == '\r' { ' ' } else { c });
    }
    out
}

/// A URL safe inside `(...)`: spaces and parentheses are percent-encoded.
fn link_target(url: &str) -> String {
    url.trim()
        .replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
}

/// Renders the document.
pub(crate) fn render(document: &Document) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", escape(&document.title));
    for line in &document.meta {
        let _ = writeln!(out, "{}  ", escape(line));
    }
    if let Some(summary) = &document.summary {
        let _ = writeln!(out, "\n**{}**", escape(summary));
    }
    for section in &document.sections {
        let _ = writeln!(out, "\n## {}\n", escape(&section.heading));
        if section.items.is_empty() {
            let _ = writeln!(out, "{}", escape(&section.empty));
        }
        for item in &section.items {
            let title = match &item.url {
                Some(url) if is_safe_link(url) => {
                    format!("[{}]({})", escape(&item.title), link_target(url))
                }
                _ => escape(&item.title),
            };
            let _ = writeln!(out, "- **{}** · {}", escape(&item.severity_label), title);
            for line in &item.lines {
                let _ = writeln!(out, "  - {}", escape(line));
            }
        }
    }
    out.push('\n');
    for line in &document.footer {
        let _ = writeln!(out, "_{}_  ", escape(line));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{Item, Section};
    use cybersecurity_notify_bot_model::SeverityLevel;

    #[test]
    fn source_text_is_escaped_and_only_web_links_are_links() {
        let document = Document {
            title: "Report".to_string(),
            meta: vec!["Generated".to_string()],
            summary: None,
            sections: vec![Section {
                heading: "Issues".to_string(),
                empty: "None.".to_string(),
                items: vec![
                    Item {
                        severity: SeverityLevel::High,
                        severity_label: "high".to_string(),
                        title: "Bad [link](javascript:x) *bold*".to_string(),
                        url: Some("https://example.org/a (b)".to_string()),
                        lines: vec!["lodash 4.17.20 → 4.17.21".to_string()],
                    },
                    Item {
                        severity: SeverityLevel::Low,
                        severity_label: "low".to_string(),
                        title: "Trap".to_string(),
                        url: Some("javascript:alert(1)".to_string()),
                        lines: Vec::new(),
                    },
                ],
            }],
            footer: vec!["Based on X".to_string()],
        };
        let markdown = render(&document);
        assert!(
            markdown.contains(
                "- **high** · [Bad \\[link\\]\\(javascript:x\\) \\*bold\\*](https://example.org/a%20%28b%29)"
            ),
            "{markdown}"
        );
        assert!(markdown.contains("- **low** · Trap\n"), "{markdown}");
        assert!(
            markdown.contains("  - lodash 4\\.17\\.20 → 4\\.17\\.21"),
            "{markdown}"
        );
    }
}
