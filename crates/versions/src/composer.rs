// SPDX-License-Identifier: MIT

//! Composer (Packagist) version ordering: versions are normalized as `Composer\Semver\VersionParser`
//! does (four numeric parts and a stability suffix) and compared as PHP's `version_compare`
//! does (<https://github.com/composer/semver>, <https://getcomposer.org/doc/articles/versions.md>).
//!
//! Stability order: `dev` < `alpha` < `beta` < `RC` < stable < `patch`. Branch names
//! (`dev-main`, `1.x-dev`) and unusual combinations are not versions here.

use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stability {
    Dev,
    Alpha,
    Beta,
    Rc,
    Stable,
    Patch,
}

/// A Composer package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerVersion {
    parts: [u64; 4],
    stability: Stability,
    /// The number after the stability suffix (`beta2` → `[2]`, `RC1.5` → `[1, 5]`); a suffix
    /// with a number sorts after the same suffix without one, as in `version_compare`.
    suffix_number: Option<Vec<u64>>,
}

const MODIFIERS: &[(&str, Stability)] = &[
    ("stable", Stability::Stable),
    ("alpha", Stability::Alpha),
    ("beta", Stability::Beta),
    ("patch", Stability::Patch),
    ("pl", Stability::Patch),
    ("rc", Stability::Rc),
    ("a", Stability::Alpha),
    ("b", Stability::Beta),
    ("p", Stability::Patch),
];

impl ComposerVersion {
    /// Parses a version in the forms `VersionParser::normalize` accepts for releases and their
    /// `alpha`/`beta`/`RC`/`patch` suffixes, plus a bare `-dev` suffix. `None` for branches and
    /// anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let lower = text.trim().to_ascii_lowercase();
        // Build metadata is ignored.
        let lower = lower.split('+').next().unwrap_or_default();
        let text = lower.strip_prefix('v').unwrap_or(lower);
        let bytes = text.as_bytes();

        let mut parts = [0u64; 4];
        let mut count = 0;
        let mut at = 0;
        loop {
            let start = at;
            while at < bytes.len() && bytes[at].is_ascii_digit() {
                at += 1;
            }
            if start == at || count == 4 {
                return None;
            }
            parts[count] = text[start..at].parse().ok()?;
            count += 1;
            if bytes.get(at) == Some(&b'.') && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
                at += 1;
            } else {
                break;
            }
        }

        let mut rest = &text[at..];
        if rest.is_empty() {
            return Some(Self::new(parts, Stability::Stable, None));
        }
        rest = rest.strip_prefix(['.', '_', '-']).unwrap_or(rest);
        if rest == "dev" {
            return Some(Self::new(parts, Stability::Dev, None));
        }
        let (word, stability) = MODIFIERS.iter().find(|(w, _)| rest.starts_with(w))?;
        let number = &rest[word.len()..];
        if *stability == Stability::Stable && !number.is_empty() {
            return None;
        }
        let suffix_number = if number.is_empty() {
            None
        } else {
            let number = number.trim_start_matches(['.', '-']);
            let digits = number
                .split(['.', '-'])
                .map(|d| {
                    if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
                        d.parse().ok()
                    } else {
                        None
                    }
                })
                .collect::<Option<Vec<u64>>>()?;
            Some(digits)
        };
        Some(Self::new(parts, *stability, suffix_number))
    }

    fn new(parts: [u64; 4], stability: Stability, suffix_number: Option<Vec<u64>>) -> Self {
        // `1.0.0-stable` is the release itself.
        let suffix_number = if stability == Stability::Stable {
            None
        } else {
            suffix_number
        };
        Self {
            parts,
            stability,
            suffix_number,
        }
    }
}

impl Ord for ComposerVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.parts
            .cmp(&other.parts)
            .then_with(|| self.stability.cmp(&other.stability))
            .then_with(|| self.suffix_number.cmp(&other.suffix_number))
    }
}

impl PartialOrd for ComposerVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> ComposerVersion {
        ComposerVersion::parse(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    #[test]
    fn stability_suffixes_order_as_composer_documents() {
        // getcomposer.org/doc/articles/versions.md: dev < alpha < beta < RC < stable < patch.
        let ordered = [
            "1.0.0-dev",
            "1.0.0-alpha1",
            "1.0.0-alpha2",
            "1.0.0-beta1",
            "1.0.0-beta2",
            "1.0.0-RC1",
            "1.0.0-RC2",
            "1.0.0",
            "1.0.0-p1",
            "1.0.0-patch2",
            "1.0.1",
            "1.1",
            "1.10.0",
            "2.0.0.1",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn spellings_normalize_like_the_version_parser() {
        for (a, b) in [
            ("v1.2.3", "1.2.3"),
            ("1.2", "1.2.0.0"),
            ("1.0.0-stable", "1.0"),
            ("1.0.0-b1", "1.0.0-beta1"),
            ("1.0.0-a1", "1.0.0-alpha1"),
            ("1.0.0RC1", "1.0.0-rc1"),
            ("1.0.0_beta.2", "1.0.0-beta2"),
            ("1.0.0-pl1", "1.0.0-patch1"),
            ("1.0.0+build7", "1.0.0"),
        ] {
            assert_eq!(v(a), v(b), "{a} == {b}");
        }
    }

    #[test]
    fn branches_and_non_versions_are_rejected() {
        for text in [
            "",
            "dev-main",
            "dev-master",
            "1.x-dev",
            "1.0.x",
            "latest",
            "1.2.3.4.5",
            "1.0.0-foo",
            "1.0.0-beta1-dev",
            "^1.0",
        ] {
            assert!(ComposerVersion::parse(text).is_none(), "{text}");
        }
    }
}
