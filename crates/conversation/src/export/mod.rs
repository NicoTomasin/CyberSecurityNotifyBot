// SPDX-License-Identifier: MIT

//! Report downloads (`/report file`, docs/architecture/platforms.md#command-set): a neutral
//! document built from the report, rendered as Markdown or as PDF.

pub(crate) mod markdown;
pub(crate) mod pdf;

use cybersecurity_notify_bot_model::SeverityLevel;

/// A report ready to render.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Document {
    /// Title.
    pub title: String,
    /// Lines under the title: when, for what, with which filter.
    pub meta: Vec<String>,
    /// Counts by severity, when there is anything to count.
    pub summary: Option<String>,
    /// Sections in order.
    pub sections: Vec<Section>,
    /// Closing lines: data freshness and the credit line.
    pub footer: Vec<String>,
}

/// A titled list of stories.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Section {
    /// Heading.
    pub heading: String,
    /// Shown instead of items when there are none.
    pub empty: String,
    /// Stories.
    pub items: Vec<Item>,
}

/// One story.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Item {
    /// Severity, for the color mark.
    pub severity: SeverityLevel,
    /// Severity in words.
    pub severity_label: String,
    /// Title, as published.
    pub title: String,
    /// Link; renderers keep only `http` and `https`.
    pub url: Option<String>,
    /// Detail lines: affected versions, scores, why it is held back.
    pub lines: Vec<String>,
}
