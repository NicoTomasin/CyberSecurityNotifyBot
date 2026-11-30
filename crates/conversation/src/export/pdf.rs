// SPDX-License-Identifier: MIT

//! The report as PDF with the standard Helvetica fonts and WinAnsi encoding, so no font file is
//! embedded (docs/architecture/delivery.md#localization-i18n). Characters outside WinAnsi are
//! replaced; severities are a colored square and their word, never an emoji.

use pdf_writer::types::{ActionType, AnnotationType};
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};

use super::Document;
use crate::message::is_safe_link;
use cybersecurity_notify_bot_model::SeverityLevel;

/// A4, in points.
const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const MARGIN: f32 = 50.0;
/// Room kept at the bottom for the page number.
const FOOTER: f32 = 30.0;
const TEXT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;

/// Encodes `text` in WinAnsi; characters it cannot hold become `?` (arrows become `->`).
pub(crate) fn win_ansi(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' => out.push(c as u8),
            '→' => out.extend_from_slice(b"->"),
            '\n' | '\r' | '\t' => out.push(b' '),
            other => out.push(win_ansi_special(other).unwrap_or(b'?')),
        }
    }
    out
}

/// Whether `text` encodes in WinAnsi without replacements.
#[cfg(test)]
pub(crate) fn fits_win_ansi(text: &str) -> bool {
    text.chars().all(|c| {
        matches!(c, '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' | '→' | '\n')
            || win_ansi_special(c).is_some()
    })
}

/// The WinAnsi code of the characters it places in 0x80–0x9F.
fn win_ansi_special(c: char) -> Option<u8> {
    Some(match c {
        '€' => 0x80,
        '‚' => 0x82,
        'ƒ' => 0x83,
        '„' => 0x84,
        '…' => 0x85,
        '†' => 0x86,
        '‡' => 0x87,
        'ˆ' => 0x88,
        '‰' => 0x89,
        'Š' => 0x8a,
        '‹' => 0x8b,
        'Œ' => 0x8c,
        'Ž' => 0x8e,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '˜' => 0x98,
        '™' => 0x99,
        'š' => 0x9a,
        '›' => 0x9b,
        'œ' => 0x9c,
        'ž' => 0x9e,
        'Ÿ' => 0x9f,
        _ => return None,
    })
}

/// An estimate of a WinAnsi byte's Helvetica width, in thousandths of the font size. It errs on
/// the wide side, so lines are wrapped a little early rather than cut.
fn glyph_width(byte: u8, bold: bool) -> f32 {
    let base = match byte {
        b' ' => 278.0,
        b'i' | b'j' | b'l' | b'.' | b',' | b':' | b';' | b'\'' | b'|' | b'!' => 280.0,
        b'f' | b't' | b'r' | b'I' | b'(' | b')' | b'[' | b']' | b'/' | b'-' => 360.0,
        b'm' | b'w' | b'M' | b'W' | b'@' | b'%' => 900.0,
        b'0'..=b'9' | b'a'..=b'z' => 556.0,
        b'A'..=b'Z' => 722.0,
        _ => 600.0,
    };
    if bold { base * 1.08 } else { base }
}

fn text_width(bytes: &[u8], size: f32, bold: bool) -> f32 {
    bytes.iter().map(|b| glyph_width(*b, bold)).sum::<f32>() * size / 1000.0
}

/// Wraps encoded text into lines no wider than `width`, breaking at spaces, and inside words
/// longer than a line.
fn wrap(bytes: &[u8], size: f32, bold: bool, width: f32) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    for word in bytes.split(|b| *b == b' ').filter(|w| !w.is_empty()) {
        let mut candidate = line.clone();
        if !candidate.is_empty() {
            candidate.push(b' ');
        }
        candidate.extend_from_slice(word);
        if text_width(&candidate, size, bold) <= width {
            line = candidate;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        // A word wider than the line is cut.
        for &byte in word {
            line.push(byte);
            if text_width(&line, size, bold) > width {
                let last = line.pop().unwrap_or(b' ');
                lines.push(std::mem::take(&mut line));
                line.push(last);
            }
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// RGB of a severity mark.
fn severity_color(level: SeverityLevel) -> (f32, f32, f32) {
    match level {
        SeverityLevel::Critical => (0.80, 0.10, 0.10),
        SeverityLevel::High => (0.93, 0.45, 0.05),
        SeverityLevel::Medium => (0.90, 0.75, 0.05),
        SeverityLevel::Low => (0.20, 0.60, 0.25),
        SeverityLevel::Unknown => (0.65, 0.65, 0.65),
    }
}

/// Something drawn on a page.
enum Op {
    Text {
        x: f32,
        y: f32,
        size: f32,
        bold: bool,
        gray: f32,
        bytes: Vec<u8>,
    },
    Square {
        x: f32,
        y: f32,
        side: f32,
        rgb: (f32, f32, f32),
    },
    Link {
        rect: Rect,
        url: String,
    },
}

/// Lays text out top to bottom, starting a new page when one is full.
struct Layout {
    pages: Vec<Vec<Op>>,
    y: f32,
}

impl Layout {
    fn new() -> Self {
        Self {
            pages: vec![Vec::new()],
            y: PAGE_HEIGHT - MARGIN,
        }
    }

    /// Makes room for `height` points, on a new page if needed.
    fn reserve(&mut self, height: f32) {
        if self.y - height < MARGIN + FOOTER {
            self.pages.push(Vec::new());
            self.y = PAGE_HEIGHT - MARGIN;
        }
    }

    fn push(&mut self, op: Op) {
        if let Some(page) = self.pages.last_mut() {
            page.push(op);
        }
    }

    /// A wrapped paragraph; returns the area of its first line, for links.
    fn paragraph(
        &mut self,
        text: &str,
        size: f32,
        bold: bool,
        gray: f32,
        indent: f32,
        gap_after: f32,
    ) -> Option<Rect> {
        let leading = size * 1.35;
        let mut first = None;
        for line in wrap(&win_ansi(text), size, bold, TEXT_WIDTH - indent) {
            self.reserve(leading);
            self.y -= leading;
            let width = text_width(&line, size, bold);
            first.get_or_insert(Rect::new(
                MARGIN + indent,
                self.y - 2.0,
                MARGIN + indent + width,
                self.y + size,
            ));
            self.push(Op::Text {
                x: MARGIN + indent,
                y: self.y,
                size,
                bold,
                gray,
                bytes: line,
            });
        }
        self.y -= gap_after;
        first
    }
}

/// Renders the document.
pub(crate) fn render(document: &Document) -> Vec<u8> {
    let mut layout = Layout::new();
    layout.paragraph(&document.title, 18.0, true, 0.0, 0.0, 6.0);
    for line in &document.meta {
        layout.paragraph(line, 9.5, false, 0.35, 0.0, 0.0);
    }
    if let Some(summary) = &document.summary {
        layout.y -= 6.0;
        layout.paragraph(summary, 11.0, true, 0.0, 0.0, 0.0);
    }
    for section in &document.sections {
        layout.y -= 10.0;
        layout.reserve(40.0);
        layout.paragraph(&section.heading, 13.0, true, 0.0, 0.0, 4.0);
        if section.items.is_empty() {
            layout.paragraph(&section.empty, 10.0, false, 0.35, 0.0, 0.0);
        }
        for item in &section.items {
            // Keep the mark, the title, and at least one detail line together.
            layout.reserve(40.0);
            let title = format!("{} · {}", item.severity_label, item.title);
            let area = layout.paragraph(&title, 10.5, true, 0.0, 14.0, 0.0);
            if let Some(area) = area {
                layout.push(Op::Square {
                    x: MARGIN,
                    y: area.y2 - 1.5,
                    side: 8.0,
                    rgb: severity_color(item.severity),
                });
            }
            for line in &item.lines {
                layout.paragraph(line, 9.0, false, 0.2, 14.0, 0.0);
            }
            if let Some(url) = item.url.as_ref().filter(|u| is_safe_link(u))
                && let Some(rect) = layout.paragraph(url, 8.0, false, 0.4, 14.0, 0.0)
            {
                layout.push(Op::Link {
                    rect,
                    url: url.clone(),
                });
            }
            layout.y -= 6.0;
        }
    }
    layout.y -= 10.0;
    for line in &document.footer {
        layout.paragraph(line, 8.5, false, 0.4, 0.0, 0.0);
    }
    emit(&layout.pages)
}

/// Writes the laid-out pages as a PDF with page numbers.
fn emit(pages: &[Vec<Op>]) -> Vec<u8> {
    let mut pdf = Pdf::new();
    let mut next = 1;
    let mut id = || {
        let r = Ref::new(next);
        next += 1;
        r
    };
    let catalog = id();
    let tree = id();
    let regular = id();
    let bold = id();
    let page_ids: Vec<Ref> = pages.iter().map(|_| id()).collect();
    let content_ids: Vec<Ref> = pages.iter().map(|_| id()).collect();
    let link_ids: Vec<Vec<Ref>> = pages
        .iter()
        .map(|ops| {
            ops.iter()
                .filter(|op| matches!(op, Op::Link { .. }))
                .map(|_| id())
                .collect()
        })
        .collect();
    pdf.catalog(catalog).pages(tree);
    let count = i32::try_from(pages.len()).unwrap_or(i32::MAX);
    pdf.pages(tree).kids(page_ids.iter().copied()).count(count);
    pdf.type1_font(regular)
        .base_font(Name(b"Helvetica"))
        .encoding_predefined(Name(b"WinAnsiEncoding"));
    pdf.type1_font(bold)
        .base_font(Name(b"Helvetica-Bold"))
        .encoding_predefined(Name(b"WinAnsiEncoding"));
    let total = pages.len();
    for (index, ops) in pages.iter().enumerate() {
        let mut page = pdf.page(page_ids[index]);
        page.media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
            .parent(tree)
            .contents(content_ids[index]);
        page.resources()
            .fonts()
            .pair(Name(b"F1"), regular)
            .pair(Name(b"F2"), bold);
        page.annotations(link_ids[index].iter().copied());
        page.finish();

        let mut content = Content::new();
        for op in ops {
            match op {
                Op::Text {
                    x,
                    y,
                    size,
                    bold,
                    gray,
                    bytes,
                } => {
                    content.set_fill_gray(*gray);
                    content.begin_text();
                    content.set_font(Name(if *bold { b"F2" } else { b"F1" }), *size);
                    content.next_line(*x, *y);
                    content.show(Str(bytes));
                    content.end_text();
                }
                Op::Square { x, y, side, rgb } => {
                    content.set_fill_rgb(rgb.0, rgb.1, rgb.2);
                    content.rect(*x, *y - side, *side, *side);
                    content.fill_nonzero();
                }
                Op::Link { .. } => {}
            }
        }
        let number = format!("{} / {total}", index + 1);
        let bytes = win_ansi(&number);
        content.set_fill_gray(0.5);
        content.begin_text();
        content.set_font(Name(b"F1"), 8.0);
        content.next_line(
            PAGE_WIDTH - MARGIN - text_width(&bytes, 8.0, false),
            MARGIN / 2.0,
        );
        content.show(Str(&bytes));
        content.end_text();
        pdf.stream(content_ids[index], &content.finish());

        let links = ops.iter().filter_map(|op| match op {
            Op::Link { rect, url } => Some((*rect, url)),
            _ => None,
        });
        for ((rect, url), link) in links.zip(&link_ids[index]) {
            let mut annotation = pdf.annotation(*link);
            annotation.subtype(AnnotationType::Link).rect(rect);
            annotation.border(0.0, 0.0, 0.0, None);
            annotation
                .action()
                .action_type(ActionType::Uri)
                .uri(Str(url.as_bytes()));
        }
    }
    pdf.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{Item, Section};

    #[test]
    fn text_is_encoded_in_win_ansi_with_replacements() {
        assert_eq!(
            win_ansi("Crítica “x” • 4.0 → 4.1"),
            b"Cr\xedtica \x93x\x94 \x95 4.0 -> 4.1"
        );
        assert_eq!(win_ansi("漢字 🔴"), b"?? ?");
        assert!(fits_win_ansi("Vulnerabilidades explotadas: año"));
        assert!(!fits_win_ansi("🔴 critical"));
    }

    #[test]
    fn long_words_and_lines_are_wrapped_within_the_width() {
        let lines = wrap(&win_ansi(&"word ".repeat(60)), 10.0, false, 200.0);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|l| text_width(l, 10.0, false) <= 200.0));
        let long = wrap(&win_ansi(&"x".repeat(300)), 10.0, false, 100.0);
        assert!(long.iter().all(|l| text_width(l, 10.0, false) <= 100.0));
        assert_eq!(long.concat().len(), 300, "nothing is lost when cutting");
    }

    #[test]
    fn a_long_report_spans_pages_and_stays_a_pdf() {
        let item = Item {
            severity: SeverityLevel::Critical,
            severity_label: "critical".to_string(),
            title: "A vulnerability with a long title that needs more than one line to fit".into(),
            url: Some("https://example.org/advisory".to_string()),
            lines: vec!["lodash 4.17.20 → 4.17.21".to_string()],
        };
        let document = Document {
            title: "Security report".to_string(),
            meta: vec!["Generated".to_string()],
            summary: Some("1 critical".to_string()),
            sections: vec![Section {
                heading: "Issues".to_string(),
                empty: "None.".to_string(),
                items: vec![item; 80],
            }],
            footer: vec!["Based on X".to_string()],
        };
        let bytes = render(&document);
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.ends_with(b"%%EOF") || bytes.ends_with(b"%%EOF\n"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("/Count "), "page tree");
        assert!(!text.contains("/Count 1\n"), "80 items need several pages");
        assert!(text.contains("/URI (https://example.org/advisory)"));
        assert!(text.contains("/BaseFont /Helvetica-Bold"));
        assert!(!text.contains("/FontFile"), "no font is embedded");
    }
}
