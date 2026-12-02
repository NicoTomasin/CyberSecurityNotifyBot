// SPDX-License-Identifier: MIT

//! Maven version ordering, a port of Apache Maven's `ComparableVersion`
//! (<https://maven.apache.org/pom.html#version-order-specification>,
//! `org.apache.maven.artifact.versioning.ComparableVersion`).
//!
//! A version is split at `.`, `-`, and digit/letter transitions into numbers, qualifiers, and
//! nested lists; trailing "null" items (`0`, empty qualifier, empty lists) are removed so `1`,
//! `1.0`, and `1-ga` are equal. Known qualifiers order as
//! `alpha < beta < milestone < rc < snapshot < (release) < sp`, unknown qualifiers sort after
//! `sp` alphabetically, and a number outranks any qualifier.

use std::cmp::Ordering;

/// Known qualifiers in order; the empty one stands for a release.
const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
/// Position of the release in [`QUALIFIERS`].
const RELEASE: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Number(u64),
    /// A qualifier, lowercase and with aliases applied.
    Qualifier(String),
    List(Vec<Item>),
}

/// A Maven version.
#[derive(Debug, Clone)]
pub struct MavenVersion {
    items: Vec<Item>,
}

/// Sort key of a qualifier: known ones by position, unknown ones after them, by name.
fn qualifier_key(value: &str) -> (usize, &str) {
    match QUALIFIERS.iter().position(|q| *q == value) {
        Some(index) => (index, ""),
        None => (QUALIFIERS.len(), value),
    }
}

fn qualifier(text: &str, followed_by_digit: bool) -> Item {
    let value = match text {
        "a" if followed_by_digit => "alpha",
        "b" if followed_by_digit => "beta",
        "m" if followed_by_digit => "milestone",
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        other => other,
    };
    Item::Qualifier(value.to_string())
}

fn is_null(item: &Item) -> bool {
    match item {
        Item::Number(n) => *n == 0,
        Item::Qualifier(q) => qualifier_key(q) == (RELEASE, ""),
        Item::List(items) => items.is_empty(),
    }
}

/// Removes trailing null items, looking through nested lists.
fn normalize(items: &mut Vec<Item>) {
    for i in (0..items.len()).rev() {
        if is_null(&items[i]) {
            items.remove(i);
        } else if !matches!(items[i], Item::List(_)) {
            break;
        }
    }
}

fn parse_item(digits: bool, text: &str) -> Option<Item> {
    if digits {
        text.parse().ok().map(Item::Number)
    } else {
        Some(qualifier(text, false))
    }
}

impl MavenVersion {
    /// Parses a version; `None` for an empty version or a number beyond 64 bits.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase();
        if text.is_empty() {
            return None;
        }
        // The innermost list is last; nested lists attach to their parent when the parse ends.
        let mut stack: Vec<Vec<Item>> = vec![Vec::new()];
        let mut is_digit = false;
        let mut start = 0;
        let bytes = text.as_bytes();
        for (i, &c) in bytes.iter().enumerate() {
            if c == b'.' || c == b'-' {
                let item = if i == start {
                    Item::Number(0)
                } else {
                    parse_item(is_digit, &text[start..i])?
                };
                stack.last_mut()?.push(item);
                start = i + 1;
                if c == b'-' {
                    stack.push(Vec::new());
                }
            } else if c.is_ascii_digit() {
                if !is_digit && i > start {
                    // `1.0.0.X1 < 1.0.0-X2`: a qualifier after a dot opens a sublist, as after `-`.
                    if !stack.last()?.is_empty() {
                        stack.push(Vec::new());
                    }
                    stack.last_mut()?.push(qualifier(&text[start..i], true));
                    start = i;
                    stack.push(Vec::new());
                }
                is_digit = true;
            } else {
                if is_digit && i > start {
                    stack.last_mut()?.push(parse_item(true, &text[start..i])?);
                    start = i;
                    stack.push(Vec::new());
                }
                is_digit = false;
            }
        }
        if text.len() > start {
            if !is_digit && !stack.last()?.is_empty() {
                stack.push(Vec::new());
            }
            stack
                .last_mut()?
                .push(parse_item(is_digit, &text[start..])?);
        }
        while stack.len() > 1 {
            let mut list = stack.pop()?;
            normalize(&mut list);
            stack.last_mut()?.push(Item::List(list));
        }
        let mut items = stack.pop()?;
        normalize(&mut items);
        Some(Self { items })
    }
}

/// `Item.compareTo`, with `None` standing for the missing counterpart of a shorter list.
fn compare(left: Option<&Item>, right: Option<&Item>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(r)) => compare(Some(r), None).reverse(),
        (Some(l), None) => match l {
            Item::Number(n) => {
                if *n == 0 {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            Item::Qualifier(q) => qualifier_key(q).cmp(&(RELEASE, "")),
            Item::List(items) => items
                .iter()
                .map(|item| compare(Some(item), None))
                .find(|ordering| *ordering != Ordering::Equal)
                .unwrap_or(Ordering::Equal),
        },
        (Some(l), Some(r)) => match (l, r) {
            (Item::Number(a), Item::Number(b)) => a.cmp(b),
            // A number sorts after a qualifier or a nested list; a nested list after a qualifier.
            (Item::Number(_), _) | (Item::List(_), Item::Qualifier(_)) => Ordering::Greater,
            (Item::Qualifier(a), Item::Qualifier(b)) => qualifier_key(a).cmp(&qualifier_key(b)),
            (Item::Qualifier(_), _) | (Item::List(_), Item::Number(_)) => Ordering::Less,
            (Item::List(a), Item::List(b)) => compare_lists(a, b),
        },
    }
}

fn compare_lists(left: &[Item], right: &[Item]) -> Ordering {
    for i in 0..left.len().max(right.len()) {
        match compare(left.get(i), right.get(i)) {
            Ordering::Equal => {}
            unequal => return unequal,
        }
    }
    Ordering::Equal
}

impl Ord for MavenVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_lists(&self.items, &other.items)
    }
}

impl PartialOrd for MavenVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for MavenVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for MavenVersion {}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> MavenVersion {
        MavenVersion::parse(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    fn assert_ascending(versions: &[&str]) {
        for pair in versions.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn qualifiers_order_as_the_maven_specification_says() {
        assert_ascending(&[
            "1-alpha",
            "1-beta",
            "1-milestone",
            "1-rc",
            "1-snapshot",
            "1",
            "1-sp",
            "1-abc",
            "1-def",
            "1-1",
            "1-2",
            "1.1",
        ]);
        assert_ascending(&["1.0.0-alpha-1", "1.0.0-alpha-2", "1.0.0-beta-1", "1.0.0"]);
    }

    #[test]
    fn equivalent_versions_compare_equal() {
        for (a, b) in [
            ("1", "1.0"),
            ("1", "1.0.0"),
            ("1", "1-ga"),
            ("1.0", "1-final"),
            ("1", "1-release"),
            ("1-a1", "1-alpha-1"),
            ("1-cr1", "1-rc1"),
            ("1.0-m1", "1.0-milestone-1"),
            ("1-SNAPSHOT", "1-snapshot"),
            ("1.0.0.0", "1"),
        ] {
            assert_eq!(v(a), v(b), "{a} == {b}");
        }
    }

    #[test]
    fn numbers_compare_numerically_and_beat_qualifiers() {
        assert_ascending(&["1.2.3", "1.10.0", "2", "2.0.1", "2.1"]);
        assert_ascending(&["2.0-alpha", "2.0", "2.0.1"]);
        assert!(v("1.0.0-RC1") < v("1.0.0"));
        assert!(v("1.0-1") > v("1.0"));
        assert!(v("1.0-sp1") > v("1.0"));
    }

    #[test]
    fn digit_to_letter_transitions_split_the_version() {
        // `b1` is `beta-1`, but a lone `b` is an unknown qualifier, which sorts after releases
        // (Maven aliases `a`, `b`, `m` only when a digit follows).
        assert_eq!(v("2.1-b1"), v("2.1-beta-1"));
        assert_eq!(v("2.1b1"), v("2.1-beta-1"));
        assert!(v("2.1b") > v("2.1"));
        // The parser treats `.X1` like `-X1` (Maven's comment: 1.0.0.X1 < 1.0.0-X2).
        assert!(v("1.0.0.RC1") < v("1.0.0-RC2"));
    }

    #[test]
    fn empty_or_huge_numbers_are_unknown() {
        assert!(MavenVersion::parse("").is_none());
        assert!(MavenVersion::parse("99999999999999999999999").is_none());
    }
}
