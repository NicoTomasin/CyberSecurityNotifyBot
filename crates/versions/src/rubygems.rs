// SPDX-License-Identifier: MIT

//! `RubyGems` version ordering, following `Gem::Version`
//! (<https://github.com/rubygems/rubygems/blob/master/lib/rubygems/version.rb>,
//! <https://guides.rubygems.org/patterns/#prerelease-gems>).
//!
//! A version splits into numeric and alphabetic segments; a `-` stands for `.pre.`. A version
//! with a letter segment is a pre-release and sorts before the same version without it. Missing
//! segments count as zero.

use std::cmp::Ordering;

/// A version segment: letters sort before numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Text(String),
    Number(u64),
}

impl Ord for Segment {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Number(a), Self::Number(b)) => a.cmp(b),
            (Self::Text(_), Self::Number(_)) => Ordering::Less,
            (Self::Number(_), Self::Text(_)) => Ordering::Greater,
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Segment {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A `RubyGems` version, kept as its canonical segments (trailing zeros removed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GemVersion {
    segments: Vec<Segment>,
}

fn strip_trailing_zeros(segments: &mut Vec<Segment>) {
    while segments.last() == Some(&Segment::Number(0)) {
        segments.pop();
    }
}

/// `Gem::Version::VERSION_PATTERN`: digits, then dot-separated alphanumerics, then an optional
/// `-` suffix.
fn valid(text: &str) -> bool {
    let (core, suffix) = match text.split_once('-') {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (text, None),
    };
    let mut parts = core.split('.');
    let first_ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    first_ok
        && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()))
        && suffix.is_none_or(|s| {
            s.split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        })
}

impl GemVersion {
    /// Parses a gem version; `None` when it does not match the `RubyGems` version pattern.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return Some(Self {
                segments: Vec::new(),
            });
        }
        if !valid(text) {
            return None;
        }
        let text = text.replace('-', ".pre.");
        let mut segments = Vec::new();
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let start = at;
            if bytes[at].is_ascii_digit() {
                while at < bytes.len() && bytes[at].is_ascii_digit() {
                    at += 1;
                }
                segments.push(Segment::Number(text[start..at].parse().ok()?));
            } else if bytes[at].is_ascii_alphabetic() {
                while at < bytes.len() && bytes[at].is_ascii_alphabetic() {
                    at += 1;
                }
                segments.push(Segment::Text(text[start..at].to_string()));
            } else {
                at += 1;
            }
        }
        // `Gem::Version#canonical_segments`: trailing zeros go from the numeric prefix and from
        // the pre-release part separately.
        let first_text = segments
            .iter()
            .position(|s| matches!(s, Segment::Text(_)))
            .unwrap_or(segments.len());
        let mut tail = segments.split_off(first_text);
        strip_trailing_zeros(&mut segments);
        strip_trailing_zeros(&mut tail);
        segments.extend(tail);
        Some(Self { segments })
    }
}

impl Ord for GemVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let zero = Segment::Number(0);
        for i in 0..self.segments.len().max(other.segments.len()) {
            let left = self.segments.get(i).unwrap_or(&zero);
            let right = other.segments.get(i).unwrap_or(&zero);
            match left.cmp(right) {
                Ordering::Equal => {}
                unequal => return unequal,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for GemVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> GemVersion {
        GemVersion::parse(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    #[test]
    fn ordering_follows_gem_version_documentation() {
        // Examples from the `Gem::Version` documentation and its test suite.
        let ordered = [
            "1.0.0.a",
            "1.0.0.a.1",
            "1.0.0.b",
            "1.0.0.rc1",
            "1.0.0",
            "1.0.1",
            "1.2",
            "1.10",
            "2",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert!(v("1.0.a") < v("1.0"));
        assert!(v("1.0.0.pre") < v("1.0"));
        assert!(v("5.0.0.rc1") < v("5.0.0"));
    }

    #[test]
    fn trailing_zeros_and_dash_suffixes_are_equivalent() {
        assert_eq!(v("1.0"), v("1"));
        assert_eq!(v("1.0.0"), v("1"));
        assert_eq!(v("1.0-rc1"), v("1.0.pre.rc1"));
        assert_eq!(v(""), v("0"));
        assert_eq!(v("1.0.a.0"), v("1.0.a"));
    }

    #[test]
    fn strings_that_are_not_versions_are_rejected() {
        for text in [
            "1..0", "a.1", ".1", "1.0.", "1.0 beta", "~> 1.0", ">= 1", "1.0-",
        ] {
            assert!(GemVersion::parse(text).is_none(), "{text}");
        }
    }
}
