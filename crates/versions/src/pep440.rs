// SPDX-License-Identifier: MIT

//! PEP 440 version ordering, as used by `PyPI` and by OSV `ECOSYSTEM` ranges of `PyPI` packages
//! (<https://packaging.python.org/en/latest/specifications/version-specifiers/>).
//!
//! Accepts the canonical form and the normalizations the specification allows (case, `v` prefix,
//! alternative separators, spelled-out pre-release and post-release names, implicit numbers).
//! Legacy non-PEP 440 versions are rejected, so they evaluate as unknown.

use std::cmp::Ordering;

/// A segment of a local version label: alphanumeric segments sort before numeric ones.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum LocalSegment {
    Text(String),
    Number(u64),
}

/// A PEP 440 version.
#[derive(Debug, Clone)]
pub struct Pep440 {
    epoch: u64,
    /// Release segments without trailing zeros, so `1.0` and `1.0.0` compare equal.
    release: Vec<u64>,
    /// `(letter, number)` with `a` < `b` < `rc`.
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Option<Vec<LocalSegment>>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn digit_follows(&self, offset: usize) -> bool {
        self.bytes
            .get(self.at + offset)
            .is_some_and(u8::is_ascii_digit)
    }

    fn digits(&mut self) -> Option<u64> {
        let start = self.at;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.at += 1;
        }
        if start == self.at {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .ok()?
            .parse()
            .ok()
    }

    fn separator(&mut self) {
        if self.peek().is_some_and(|b| matches!(b, b'.' | b'-' | b'_')) {
            self.at += 1;
        }
    }

    /// Consumes the first of `words` the input continues with.
    fn word<'w>(&mut self, words: &[&'w str]) -> Option<&'w str> {
        let rest = &self.bytes[self.at..];
        let found = words.iter().find(|w| rest.starts_with(w.as_bytes()))?;
        self.at += found.len();
        Some(found)
    }

    /// Optional number after an optional separator; a missing number is zero.
    fn implicit_number(&mut self) -> Option<u64> {
        let saved = self.at;
        self.separator();
        if self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return self.digits();
        }
        self.at = saved;
        Some(0)
    }
}

fn local_label(label: &str) -> Option<Vec<LocalSegment>> {
    label
        .split(['.', '-', '_'])
        .map(|segment| {
            if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_alphanumeric()) {
                None
            } else if segment.bytes().all(|b| b.is_ascii_digit()) {
                segment.parse().ok().map(LocalSegment::Number)
            } else {
                Some(LocalSegment::Text(segment.to_string()))
            }
        })
        .collect()
}

impl Pep440 {
    /// Parses a version; `None` for anything that is not a PEP 440 version.
    pub fn parse(text: &str) -> Option<Self> {
        let lower = text.trim().to_ascii_lowercase();
        let text = lower.strip_prefix('v').unwrap_or(&lower);
        let (public, local) = match text.split_once('+') {
            Some((public, local)) => (public, Some(local)),
            None => (text, None),
        };
        let mut cursor = Cursor {
            bytes: public.as_bytes(),
            at: 0,
        };

        let first = cursor.digits()?;
        let (epoch, first) = if cursor.peek() == Some(b'!') {
            cursor.at += 1;
            (first, cursor.digits()?)
        } else {
            (0, first)
        };
        let mut release = vec![first];
        while cursor.peek() == Some(b'.') && cursor.digit_follows(1) {
            cursor.at += 1;
            release.push(cursor.digits()?);
        }

        let mut pre = None;
        let saved = cursor.at;
        cursor.separator();
        // Longer spellings first: `alpha` before `a`, `preview` before `pre`.
        if let Some(word) = cursor.word(&["alpha", "beta", "preview", "pre", "rc", "a", "b", "c"]) {
            let letter = match word {
                "alpha" | "a" => 0,
                "beta" | "b" => 1,
                _ => 2,
            };
            pre = Some((letter, cursor.implicit_number()?));
        } else {
            cursor.at = saved;
        }

        let mut post = None;
        let saved = cursor.at;
        if cursor.peek() == Some(b'-') && cursor.digit_follows(1) {
            // Implicit post-release: `1.0-1`.
            cursor.at += 1;
            post = Some(cursor.digits()?);
        } else {
            cursor.separator();
            if cursor.word(&["post", "rev", "r"]).is_some() {
                post = Some(cursor.implicit_number()?);
            } else {
                cursor.at = saved;
            }
        }

        let mut dev = None;
        let saved = cursor.at;
        cursor.separator();
        if cursor.word(&["dev"]).is_some() {
            dev = Some(cursor.implicit_number()?);
        } else {
            cursor.at = saved;
        }
        if cursor.at != cursor.bytes.len() {
            return None;
        }

        let local = match local {
            None => None,
            Some(label) => Some(local_label(label)?),
        };
        while release.len() > 1 && release.last() == Some(&0) {
            release.pop();
        }
        Some(Self {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }

    /// Sort key of the pre-release segment: a development release of a bare version sorts before
    /// every pre-release, a final release after all of them (PEP 440, "Summary of permitted
    /// suffixes and relative ordering").
    fn pre_key(&self) -> (u8, u8, u64) {
        match (self.pre, self.post, self.dev) {
            (Some((letter, n)), _, _) => (1, letter, n),
            (None, None, Some(_)) => (0, 0, 0),
            (None, _, _) => (2, 0, 0),
        }
    }

    /// A development release sorts before the same version without `.dev`.
    fn dev_key(&self) -> (u8, u64) {
        match self.dev {
            Some(n) => (0, n),
            None => (1, 0),
        }
    }
}

impl Ord for Pep440 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| self.release.cmp(&other.release))
            .then_with(|| self.pre_key().cmp(&other.pre_key()))
            .then_with(|| self.post.cmp(&other.post))
            .then_with(|| self.dev_key().cmp(&other.dev_key()))
            .then_with(|| self.local.cmp(&other.local))
    }
}

impl PartialOrd for Pep440 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Pep440 {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Pep440 {}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Pep440 {
        Pep440::parse(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    #[test]
    fn ordering_follows_the_pep_440_example() {
        // PEP 440, "Summary of permitted suffixes and relative ordering".
        let ordered = [
            "1.dev0",
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0rc1.dev456",
            "1.0rc1",
            "1.0",
            "1.0+abc.5",
            "1.0+abc.7",
            "1.0+5",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.1.dev1",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn equivalent_spellings_compare_equal() {
        // PEP 440, "Normalization".
        for (a, b) in [
            ("1.0", "1.0.0"),
            ("1.1RC1", "1.1rc1"),
            ("1.1.RC1", "1.1c1"),
            ("1.0alpha1", "1.0a1"),
            ("1.0-beta2", "1.0b2"),
            ("1.0-pre3", "1.0rc3"),
            ("1.0-preview", "1.0rc0"),
            ("1.0-1", "1.0.post1"),
            ("1.0-r4", "1.0.post4"),
            ("1.0.rev", "1.0.post0"),
            ("1.0-dev", "1.0.dev0"),
            ("v1.0", "1.0"),
            ("0!1.0", "1.0"),
        ] {
            assert_eq!(v(a), v(b), "{a} == {b}");
        }
    }

    #[test]
    fn epoch_dominates() {
        assert!(v("1!0.1") > v("99.0"));
        assert!(v("2.0") > v("1.10"));
    }

    #[test]
    fn non_pep_440_versions_are_rejected() {
        for text in [
            "", "latest", "1.0.x", "1..0", "1.0-foo", "1.0+", "1.0+a..b", ">=1.0", "1.0.0.", "abc",
        ] {
            assert!(Pep440::parse(text).is_none(), "{text}");
        }
    }
}
