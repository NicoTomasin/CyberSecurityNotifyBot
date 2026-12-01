// SPDX-License-Identifier: MIT

//! `NuGet` version ordering: `SemVer` 2.0.0 with up to four numeric parts and case-insensitive
//! pre-release labels (<https://learn.microsoft.com/en-us/nuget/concepts/package-versioning>).
//!
//! Missing parts are zero (`1.0` equals `1.0.0.0`), numeric parts may carry leading zeros, build
//! metadata is ignored, and pre-release labels compare ignoring case.

use std::cmp::Ordering;

/// A pre-release label.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Label {
    Numeric(u64),
    Text(String),
}

impl Ord for Label {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Text(_)) => Ordering::Less,
            (Self::Text(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Label {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A `NuGet` package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NuGetVersion {
    parts: [u64; 4],
    pre: Vec<Label>,
}

fn label_chars(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl NuGetVersion {
    /// Parses `MAJOR[.MINOR[.PATCH[.REVISION]]][-PRERELEASE][+BUILD]`; `None` otherwise.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (rest, build) = match text.split_once('+') {
            Some((rest, build)) => (rest, Some(build)),
            None => (text, None),
        };
        if build.is_some_and(|b| !b.split('.').all(label_chars)) {
            return None;
        }
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let mut parts = [0u64; 4];
        for (count, part) in core.split('.').enumerate() {
            if count == 4 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            parts[count] = part.parse().ok()?;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre
                .split('.')
                .map(|part| {
                    if !label_chars(part) {
                        None
                    } else if part.bytes().all(|b| b.is_ascii_digit()) {
                        part.parse().ok().map(Label::Numeric)
                    } else {
                        Some(Label::Text(part.to_ascii_lowercase()))
                    }
                })
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Self { parts, pre })
    }
}

impl Ord for NuGetVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.parts.cmp(&other.parts).then_with(|| {
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for NuGetVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> NuGetVersion {
        NuGetVersion::parse(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    #[test]
    fn four_part_versions_and_missing_parts() {
        assert_eq!(v("1.0"), v("1.0.0.0"));
        assert_eq!(v("1"), v("1.0.0"));
        assert_eq!(v("1.01"), v("1.1"));
        assert!(v("1.0.0.1") > v("1.0.0"));
        assert!(v("1.0.0.1") < v("1.0.1"));
        assert!(v("4.7.2.1") > v("4.7.2"));
    }

    #[test]
    fn pre_release_labels_follow_the_nuget_documentation() {
        // NuGet package versioning, "Pre-release versions": 1.0.1-beta < 1.0.1 and labels
        // compare alphabetically, ignoring case; numeric labels numerically and before text.
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("1.0.0-BETA"), v("1.0.0-beta"));
        assert_eq!(v("1.0.0+build.5"), v("1.0.0"));
    }

    #[test]
    fn non_versions_are_rejected() {
        for text in [
            "",
            "a.b",
            "1.2.3.4.5",
            "1..2",
            "1.0-",
            "1.0-a..b",
            "1.0+",
            "[1.0,2.0)",
        ] {
            assert!(NuGetVersion::parse(text).is_none(), "{text}");
        }
    }
}
