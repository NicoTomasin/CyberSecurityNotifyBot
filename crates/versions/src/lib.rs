// SPDX-License-Identifier: MIT

//! Per-ecosystem version and range evaluation for CyberSecurityNotifyBot
//! (docs/architecture/matching-and-rules.md#version-evaluation).
//!
//! Exact versions from inventories are evaluated locally against OSV-style ranges, each purl
//! type with its own ordering: semantic versioning (npm, crates.io, Go), PEP 440 (`PyPI`),
//! `RubyGems`, Composer, Maven, and `NuGet`. Ecosystems and range types without a reliable
//! implementation yield [`Evaluation::Unknown`], which the matcher turns into `component`
//! relevance instead of guessing.

mod composer;
mod maven;
mod nuget;
mod pep440;
mod rubygems;
mod semver;

use std::cmp::Ordering;

use cybersecurity_notify_bot_model::{Affected, RangeEvent, RangeType};

pub use composer::ComposerVersion;
pub use maven::MavenVersion;
pub use nuget::NuGetVersion;
pub use pep440::Pep440;
pub use rubygems::GemVersion;
pub use semver::SemVer;

/// Whether a version is inside an affected entry's ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evaluation {
    /// The version is affected.
    Affected,
    /// The version is outside every range.
    NotAffected,
    /// The version or the ranges cannot be evaluated reliably.
    Unknown,
}

/// The version ordering of a purl type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// Semantic Versioning: npm, crates.io, and Go modules (a `v` prefix is accepted and
    /// pseudo-versions are semver pre-releases).
    SemVer,
    Pep440,
    NuGet,
    RubyGems,
    Composer,
    Maven,
}

impl Scheme {
    /// The ordering of a purl type, when implemented.
    fn of(purl: &str) -> Option<Self> {
        let purl_type = purl.strip_prefix("pkg:")?.split('/').next()?;
        match purl_type {
            "npm" | "cargo" | "golang" => Some(Self::SemVer),
            "pypi" => Some(Self::Pep440),
            "nuget" => Some(Self::NuGet),
            "gem" => Some(Self::RubyGems),
            "composer" => Some(Self::Composer),
            "maven" => Some(Self::Maven),
            _ => None,
        }
    }

    /// Compares two version strings; `None` when either is not a version of this scheme.
    fn compare(self, a: &str, b: &str) -> Option<Ordering> {
        fn of<V: Ord>(parse: fn(&str) -> Option<V>, a: &str, b: &str) -> Option<Ordering> {
            Some(parse(a)?.cmp(&parse(b)?))
        }
        match self {
            Self::SemVer => of(SemVer::parse, a, b),
            Self::Pep440 => of(Pep440::parse, a, b),
            Self::NuGet => of(NuGetVersion::parse, a, b),
            Self::RubyGems => of(GemVersion::parse, a, b),
            Self::Composer => of(ComposerVersion::parse, a, b),
            Self::Maven => of(MavenVersion::parse, a, b),
        }
    }

    /// Whether `version` is inside the range made of `events`; `None` when the version or an
    /// event cannot be parsed.
    fn in_range(self, version: &str, events: &[RangeEvent]) -> Option<bool> {
        match self {
            Self::SemVer => in_range(version, events, SemVer::parse),
            Self::Pep440 => in_range(version, events, Pep440::parse),
            Self::NuGet => in_range(version, events, NuGetVersion::parse),
            Self::RubyGems => in_range(version, events, GemVersion::parse),
            Self::Composer => in_range(version, events, ComposerVersion::parse),
            Self::Maven => in_range(version, events, MavenVersion::parse),
        }
    }
}

/// Evaluates `version` against the ranges of `affected` (an entry of an event or story).
///
/// OSV `ECOSYSTEM` ranges, and the explicit version lists stored as one-version ranges, use the
/// ordering of the purl type; `SEMVER` ranges use semantic versioning whatever the ecosystem;
/// `GIT` ranges are not evaluated against inventories. A range that cannot be read makes the
/// result [`Evaluation::Unknown`] unless another range contains the version.
pub fn evaluate(affected: &Affected, version: &str) -> Evaluation {
    let Some(scheme) = affected.component.purl.as_deref().and_then(Scheme::of) else {
        return Evaluation::Unknown;
    };
    let mut evaluated = false;
    let mut unreadable = false;
    for range in &affected.ranges {
        let scheme = match range.kind {
            RangeType::Semver => Scheme::SemVer,
            RangeType::Ecosystem => scheme,
            _ => continue,
        };
        match scheme.in_range(version, &range.events) {
            Some(true) => return Evaluation::Affected,
            Some(false) => evaluated = true,
            None => unreadable = true,
        }
    }
    if evaluated && !unreadable {
        Evaluation::NotAffected
    } else {
        Evaluation::Unknown
    }
}

/// The fixed versions of `affected` that are later than `version`: the upgrades that matter for
/// an entry. All fixed versions when the ordering is unknown or a version cannot be parsed.
pub fn fixes_for(affected: &Affected, version: &str) -> Vec<String> {
    let Some(scheme) = affected.component.purl.as_deref().and_then(Scheme::of) else {
        return affected.fixed.clone();
    };
    let mut later = Vec::new();
    for fixed in &affected.fixed {
        match scheme.compare(fixed, version) {
            Some(Ordering::Greater) => later.push(fixed.clone()),
            Some(_) => {}
            None => return affected.fixed.clone(),
        }
    }
    later
}

/// The OSV evaluation of one range: events sorted by version; `introduced` opens the range,
/// `fixed` closes it at that version, `last_affected` closes it after that version, and `limit`
/// bounds the whole range. `introduced: "0"` is below every version. `None` when the version or
/// an event cannot be parsed.
fn in_range<V: Ord>(
    version: &str,
    events: &[RangeEvent],
    parse: fn(&str) -> Option<V>,
) -> Option<bool> {
    let version = parse(version)?;
    // `None` is the version below all others, `introduced: "0"`.
    let mut sorted: Vec<(Option<V>, u8)> = Vec::with_capacity(events.len());
    for event in events {
        let (text, rank) = match event {
            RangeEvent::Introduced(v) => (v, 0),
            RangeEvent::Fixed(v) => (v, 1),
            RangeEvent::LastAffected(v) => (v, 2),
            RangeEvent::Limit(v) => (v, 3),
        };
        let parsed = if text == "0" && rank == 0 {
            None
        } else {
            Some(parse(text)?)
        };
        sorted.push((parsed, rank));
    }
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let reached = |event: &Option<V>| event.as_ref().is_none_or(|e| version >= *e);
    if sorted
        .iter()
        .any(|(limit, rank)| *rank == 3 && reached(limit))
    {
        return Some(false);
    }
    let mut affected = false;
    for (event_version, rank) in &sorted {
        match rank {
            0 if reached(event_version) => affected = true,
            1 if reached(event_version) => affected = false,
            2 if event_version.as_ref().is_none_or(|e| version > *e) => affected = false,
            _ => {}
        }
    }
    Some(affected)
}
