// SPDX-License-Identifier: MIT

//! Version evaluation of the ecosystems besides npm against real OSV records (test vectors)
//! and properties (docs/engineering/testing.md#test-layers: version ranges).
//!
//! Ranges are copied from `https://api.osv.dev/v1/vulns/<ID>`; the expected result of each
//! version is what `POST https://api.osv.dev/v1/query` answered for that package and version
//! (the advisory is in the answer or not). Retrieved 2026-12-01.

#![allow(clippy::format_push_string, clippy::unwrap_used)]

use cybersecurity_notify_bot_model::{Affected, Component, Range, RangeEvent, RangeType};
use cybersecurity_notify_bot_versions::{
    ComposerVersion, Evaluation, GemVersion, MavenVersion, NuGetVersion, Pep440, evaluate,
    fixes_for,
};
use proptest::prelude::*;
use std::cmp::Ordering;

struct Advisory {
    id: &'static str,
    purl: &'static str,
    ranges: &'static [(&'static str, &'static [(&'static str, &'static str)])],
    vectors: &'static [(&'static str, bool)],
}

fn event(kind: &str, version: &str) -> RangeEvent {
    let version = version.to_string();
    match kind {
        "introduced" => RangeEvent::Introduced(version),
        "fixed" => RangeEvent::Fixed(version),
        "last_affected" => RangeEvent::LastAffected(version),
        _ => RangeEvent::Limit(version),
    }
}

fn affected(purl: &str, ranges: &[(&str, &[(&str, &str)])]) -> Affected {
    Affected {
        component: Component {
            purl: Some(purl.to_string()),
            cpe: None,
        },
        ranges: ranges
            .iter()
            .map(|(kind, events)| Range {
                kind: match *kind {
                    "SEMVER" => RangeType::Semver,
                    "ECOSYSTEM" => RangeType::Ecosystem,
                    _ => RangeType::Git,
                },
                events: events.iter().map(|(k, v)| event(k, v)).collect(),
            })
            .collect(),
        fixed: Vec::new(),
    }
}

const ADVISORIES: &[Advisory] = &[
    Advisory {
        id: "GHSA-2hrw-hx67-34x6",
        purl: "pkg:pypi/django",
        ranges: &[
            ("ECOSYSTEM", &[("introduced", "3.2a1"), ("fixed", "3.2.18")]),
            ("ECOSYSTEM", &[("introduced", "4.1a1"), ("fixed", "4.1.7")]),
            ("ECOSYSTEM", &[("introduced", "4.0a1"), ("fixed", "4.0.10")]),
        ],
        vectors: &[
            ("3.1.14", false),
            ("3.2a1", true),
            ("3.2", true),
            ("3.2.17", true),
            ("3.2.18", false),
            ("4.0.9", true),
            ("4.0.10", false),
            ("4.1.6", true),
            ("4.1.7", false),
            ("4.2", false),
            ("4.2rc1", false),
        ],
    },
    Advisory {
        id: "GHSA-j8r2-6x86-q33q",
        purl: "pkg:pypi/requests",
        ranges: &[("ECOSYSTEM", &[("introduced", "2.3.0"), ("fixed", "2.31.0")])],
        vectors: &[
            ("0.14.2", false),
            ("2.2.1", false),
            ("2.3.0", true),
            ("2.30.0", true),
            ("2.31.0", false),
        ],
    },
    Advisory {
        id: "GHSA-wcg3-cvx6-7396",
        purl: "pkg:cargo/time",
        ranges: &[
            ("SEMVER", &[("introduced", "0.1.0"), ("fixed", "0.2.23")]),
            ("SEMVER", &[("introduced", "0.2.7"), ("fixed", "0.2.23")]),
        ],
        vectors: &[
            ("0.0.9", false),
            ("0.1.0", true),
            ("0.1.43", true),
            ("0.2.22", true),
            ("0.2.23", false),
            ("0.3.0", false),
        ],
    },
    Advisory {
        id: "GHSA-2c4m-59x9-fr2g",
        purl: "pkg:golang/github.com/gin-gonic/gin",
        ranges: &[(
            "SEMVER",
            &[
                ("introduced", "1.3.1-0.20190301021747-ccb9e902956d"),
                ("fixed", "1.9.1"),
            ],
        )],
        vectors: &[
            ("v1.3.0", false),
            ("v1.3.1-0.20190301021746-ccb9e902956d", false),
            ("v1.3.1-0.20190301021747-ccb9e902956d", true),
            ("v1.6.0", true),
            ("v1.9.0", true),
            ("v1.9.1", false),
        ],
    },
    Advisory {
        id: "GHSA-7wjx-3g7j-8584",
        purl: "pkg:gem/actionpack",
        ranges: &[
            (
                "ECOSYSTEM",
                &[("introduced", "6.0.0"), ("fixed", "6.0.3.7")],
            ),
            (
                "ECOSYSTEM",
                &[("introduced", "6.1.0"), ("fixed", "6.1.3.2")],
            ),
            ("ECOSYSTEM", &[("introduced", "5.2.5"), ("fixed", "5.2.6")]),
            (
                "ECOSYSTEM",
                &[("introduced", "4.0.0"), ("fixed", "5.2.4.6")],
            ),
        ],
        vectors: &[
            ("3.2.22", false),
            ("4.0.0", true),
            ("5.2.4.5", true),
            ("5.2.4.6", false),
            ("5.2.5", true),
            ("5.2.6", false),
            ("6.0.3.6", true),
            ("6.0.3.7", false),
            ("6.1.3.1", true),
            ("6.1.3.2", false),
            ("6.1.7.4", false),
        ],
    },
    Advisory {
        id: "GHSA-2586-8ghr-69fj",
        purl: "pkg:gem/actionpack",
        ranges: &[
            (
                "ECOSYSTEM",
                &[("introduced", "8.1.0.beta1"), ("fixed", "8.1.4.1")],
            ),
            ("ECOSYSTEM", &[("introduced", "0"), ("fixed", "8.0.5.2")]),
        ],
        vectors: &[
            ("8.0.5.1", true),
            ("8.0.5.2", false),
            ("8.1.0.beta1", true),
            ("8.1.4", true),
            ("8.1.4.1", false),
        ],
    },
    Advisory {
        id: "GHSA-h7vf-5wrv-9fhv",
        purl: "pkg:composer/symfony/http-kernel",
        ranges: &[
            ("ECOSYSTEM", &[("introduced", "2.0.0"), ("fixed", "4.4.50")]),
            ("ECOSYSTEM", &[("introduced", "5.0.0"), ("fixed", "5.4.20")]),
            ("ECOSYSTEM", &[("introduced", "6.0.0"), ("fixed", "6.0.20")]),
            ("ECOSYSTEM", &[("introduced", "6.1.0"), ("fixed", "6.1.12")]),
            ("ECOSYSTEM", &[("introduced", "6.2.0"), ("fixed", "6.2.6")]),
        ],
        vectors: &[
            ("1.5.0", false),
            ("4.4.49", true),
            ("v4.4.49", true),
            ("4.4.50", false),
            ("5.0.0", true),
            ("5.4.19", true),
            ("5.4.20", false),
            ("6.0.19", true),
            ("6.0.20", false),
            ("6.2.5", true),
            ("6.2.6", false),
        ],
    },
    Advisory {
        id: "GHSA-5crp-9r3c-p9vr",
        purl: "pkg:nuget/Newtonsoft.Json",
        ranges: &[("ECOSYSTEM", &[("introduced", "0"), ("fixed", "13.0.1")])],
        vectors: &[
            ("9.0.1", true),
            ("12.0.3", true),
            ("13.0.0.1", true),
            ("13.0.1", false),
            ("13.0.1.0", false),
            ("13.0.3", false),
        ],
    },
    Advisory {
        id: "GHSA-23cv-jh4v-vffm",
        purl: "pkg:nuget/Microsoft.AspNetCore.App",
        ranges: &[
            ("ECOSYSTEM", &[("introduced", "3.1.0"), ("fixed", "3.1.1")]),
            ("ECOSYSTEM", &[("introduced", "3.0.0"), ("fixed", "3.0.1")]),
            ("ECOSYSTEM", &[("introduced", "2.1.0"), ("fixed", "2.1.15")]),
        ],
        vectors: &[
            ("2.0.9", false),
            ("2.1.0", true),
            ("2.1.14", true),
            ("2.1.15", false),
            ("3.0.0", true),
            ("3.0.1", false),
            ("3.1.0", true),
            ("3.1.1", false),
        ],
    },
    Advisory {
        id: "GHSA-jfh8-c2jp-5v3q",
        purl: "pkg:maven/org.apache.logging.log4j/log4j-core",
        ranges: &[
            (
                "ECOSYSTEM",
                &[("introduced", "2.13.0"), ("fixed", "2.15.0")],
            ),
            (
                "ECOSYSTEM",
                &[("introduced", "2.0-beta9"), ("fixed", "2.3.1")],
            ),
            ("ECOSYSTEM", &[("introduced", "2.4"), ("fixed", "2.12.2")]),
        ],
        vectors: &[
            ("1.2.17", false),
            ("2.0-beta9", true),
            ("2.3.1", false),
            ("2.4", true),
            ("2.12.2", false),
            ("2.13.0", true),
            ("2.14.1", true),
            ("2.15.0", false),
        ],
    },
    Advisory {
        id: "GHSA-6gf2-pvqw-37ph",
        purl: "pkg:maven/org.springframework/spring-core",
        ranges: &[
            ("ECOSYSTEM", &[("introduced", "5.3.0"), ("fixed", "5.3.14")]),
            ("ECOSYSTEM", &[("introduced", "5.2.0"), ("fixed", "5.2.19")]),
        ],
        vectors: &[
            ("5.1.20.RELEASE", false),
            ("5.2.0.RELEASE", true),
            ("5.2.18.RELEASE", true),
            ("5.2.19.RELEASE", false),
            ("5.3.0", true),
            ("5.3.13", true),
            ("5.3.14", false),
        ],
    },
];

#[test]
fn real_advisory_ranges_agree_with_the_osv_api() {
    for advisory in ADVISORIES {
        let entry = affected(advisory.purl, advisory.ranges);
        for (version, expected) in advisory.vectors {
            let expected = if *expected {
                Evaluation::Affected
            } else {
                Evaluation::NotAffected
            };
            assert_eq!(
                evaluate(&entry, version),
                expected,
                "{} {} {version}",
                advisory.id,
                advisory.purl
            );
        }
    }
}

#[test]
fn explicit_version_lists_are_exact_membership() {
    // OSV `versions` lists become one-version ranges (`introduced` and `last_affected` equal).
    let entry = affected(
        "pkg:pypi/example",
        &[
            (
                "ECOSYSTEM",
                &[("introduced", "1.0"), ("last_affected", "1.0")],
            ),
            (
                "ECOSYSTEM",
                &[("introduced", "1.2.post1"), ("last_affected", "1.2.post1")],
            ),
        ],
    );
    assert_eq!(evaluate(&entry, "1.0"), Evaluation::Affected);
    // Equal spellings are the same version.
    assert_eq!(evaluate(&entry, "1.0.0"), Evaluation::Affected);
    assert_eq!(evaluate(&entry, "1.2.post1"), Evaluation::Affected);
    assert_eq!(evaluate(&entry, "1.2-1"), Evaluation::Affected);
    assert_eq!(evaluate(&entry, "1.1"), Evaluation::NotAffected);
    assert_eq!(evaluate(&entry, "1.2"), Evaluation::NotAffected);
    assert_eq!(evaluate(&entry, "1.0.1"), Evaluation::NotAffected);
}

#[test]
fn unreadable_versions_and_ranges_are_unknown_never_not_affected() {
    let range: &[(&str, &[(&str, &str)])] =
        &[("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")])];
    // Versions that are not versions of the ecosystem.
    for (purl, version) in [
        ("pkg:pypi/x", "not.a.version"),
        ("pkg:pypi/x", "1.0-foo"),
        ("pkg:gem/x", "~> 1.0"),
        ("pkg:composer/x", "dev-main"),
        ("pkg:composer/x", "1.x-dev"),
        ("pkg:nuget/x", "[1.0,2.0)"),
        ("pkg:maven/g/x", ""),
        ("pkg:cargo/x", "1.0"),
        ("pkg:golang/x", "stdlib"),
    ] {
        let entry = affected(purl, range);
        assert_eq!(
            evaluate(&entry, version),
            Evaluation::Unknown,
            "{purl} {version}"
        );
    }
    // An event that is not a version, and ecosystems without an implementation.
    let broken = affected(
        "pkg:pypi/x",
        &[("ECOSYSTEM", &[("introduced", "0"), ("fixed", "soon")])],
    );
    assert_eq!(evaluate(&broken, "1.0"), Evaluation::Unknown);
    for purl in ["pkg:deb/x", "pkg:apk/x", "pkg:swift/x", "pkg:hex/x"] {
        assert_eq!(
            evaluate(&affected(purl, range), "1.0"),
            Evaluation::Unknown,
            "{purl}"
        );
    }
    // A commit-range alone says nothing about versions.
    let commits = affected("pkg:pypi/x", &[("GIT", &[("introduced", "0")])]);
    assert_eq!(evaluate(&commits, "1.0"), Evaluation::Unknown);
    // A readable range that contains the version wins over an unreadable one.
    let mixed = affected(
        "pkg:pypi/x",
        &[
            ("ECOSYSTEM", &[("introduced", "0"), ("fixed", "soon")]),
            ("ECOSYSTEM", &[("introduced", "0"), ("fixed", "2.0")]),
        ],
    );
    assert_eq!(evaluate(&mixed, "1.0"), Evaluation::Affected);
    assert_eq!(evaluate(&mixed, "3.0"), Evaluation::Unknown);
}

#[test]
fn semver_ranges_keep_semver_rules_in_any_ecosystem() {
    // OSV publishes SEMVER ranges for crates.io and Go records.
    let entry = affected(
        "pkg:cargo/x",
        &[("SEMVER", &[("introduced", "0"), ("fixed", "1.2.3")])],
    );
    assert_eq!(evaluate(&entry, "1.2.2"), Evaluation::Affected);
    assert_eq!(evaluate(&entry, "1.2.3"), Evaluation::NotAffected);
    assert_eq!(evaluate(&entry, "1.2.3-rc.1"), Evaluation::Affected);
}

#[test]
fn only_later_fixes_matter_in_every_ecosystem() {
    let cases: [(&str, &str, [&str; 3], Vec<&str>); 7] = [
        (
            "pkg:pypi/x",
            "2.30.0",
            ["2.31.0", "2.29.0", "3.0rc1"],
            vec!["2.31.0", "3.0rc1"],
        ),
        (
            "pkg:cargo/x",
            "0.1.43",
            ["0.2.23", "0.1.43", "0.0.9"],
            vec!["0.2.23"],
        ),
        (
            "pkg:golang/x",
            "v1.6.0",
            ["1.9.1", "1.7.7", "1.3.0"],
            vec!["1.9.1", "1.7.7"],
        ),
        (
            "pkg:gem/x",
            "6.0.3.6",
            ["6.0.3.7", "6.1.3.2", "5.2.4.6"],
            vec!["6.0.3.7", "6.1.3.2"],
        ),
        (
            "pkg:composer/x",
            "v5.4.19",
            ["5.4.20", "6.0.20", "4.4.50"],
            vec!["5.4.20", "6.0.20"],
        ),
        (
            "pkg:nuget/x",
            "13.0.0.1",
            ["13.0.1", "13.0.0.0", "12.0.3"],
            vec!["13.0.1"],
        ),
        (
            "pkg:maven/g/x",
            "5.3.13",
            ["5.3.14", "5.2.19.RELEASE", "6.0.0"],
            vec!["5.3.14", "6.0.0"],
        ),
    ];
    for (purl, installed, fixed, later) in cases {
        let mut entry = affected(purl, &[]);
        entry.fixed = fixed.iter().map(ToString::to_string).collect();
        assert_eq!(fixes_for(&entry, installed), later, "{purl} {installed}");
    }
}

fn assert_total_order<V: Ord + std::fmt::Debug>(a: &V, b: &V, c: &V) -> Result<(), TestCaseError> {
    prop_assert_eq!(a.cmp(a), Ordering::Equal);
    prop_assert_eq!(a.cmp(b), b.cmp(a).reverse());
    if a <= b && b <= c {
        prop_assert!(
            a <= c,
            "{:?} <= {:?} <= {:?} but not the first <= the last",
            a,
            b,
            c
        );
    }
    Ok(())
}

fn numbers(max: u8, len: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    proptest::collection::vec(0..max, len).prop_map(|parts| {
        parts
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".")
    })
}

fn pep440() -> impl Strategy<Value = String> {
    (
        proptest::option::of(0u8..3),
        numbers(12, 1..4),
        proptest::option::of(("(a|b|rc|alpha|c)", 0u8..4)),
        proptest::option::of(0u8..4),
        proptest::option::of(0u8..4),
    )
        .prop_map(|(epoch, release, pre, post, dev)| {
            let mut text = epoch.map_or_default(|e| format!("{e}!"));
            text += &release;
            if let Some((letter, n)) = pre {
                text += &format!("{letter}{n}");
            }
            if let Some(n) = post {
                text += &format!(".post{n}");
            }
            if let Some(n) = dev {
                text += &format!(".dev{n}");
            }
            text
        })
}

fn ruby() -> impl Strategy<Value = String> {
    (
        numbers(12, 1..5),
        proptest::option::of(("(a|b|pre|rc|beta)", proptest::option::of(0u8..4))),
    )
        .prop_map(|(release, pre)| {
            let mut text = release;
            if let Some((word, n)) = pre {
                text += &format!(".{word}");
                if let Some(n) = n {
                    text += &format!(".{n}");
                }
            }
            text
        })
}

fn composer() -> impl Strategy<Value = String> {
    (
        numbers(12, 1..5),
        proptest::option::of(("(dev|alpha|beta|RC|patch|p)", proptest::option::of(0u8..4))),
    )
        .prop_map(|(release, suffix)| {
            let mut text = release;
            if let Some((word, n)) = suffix {
                text += &format!("-{word}");
                if let (Some(n), false) = (n, word == "dev") {
                    text += &n.to_string();
                }
            }
            text
        })
}

fn nuget() -> impl Strategy<Value = String> {
    (
        numbers(12, 1..5),
        proptest::option::of(("(alpha|Beta|rc|preview)", proptest::option::of(0u8..12))),
    )
        .prop_map(|(release, pre)| {
            let mut text = release;
            if let Some((word, n)) = pre {
                text += &format!("-{word}");
                if let Some(n) = n {
                    text += &format!(".{n}");
                }
            }
            text
        })
}

fn maven() -> impl Strategy<Value = String> {
    (
        numbers(12, 1..4),
        proptest::option::of((
            "(alpha|beta|milestone|rc|snapshot|ga|sp|final)",
            proptest::option::of(0u8..4),
        )),
    )
        .prop_map(|(release, qualifier)| {
            let mut text = release;
            if let Some((word, n)) = qualifier {
                text += &format!("-{word}");
                if let Some(n) = n {
                    text += &format!("-{n}");
                }
            }
            text
        })
}

proptest! {
    #[test]
    fn pep440_order_is_total(a in pep440(), b in pep440(), c in pep440()) {
        let parse = |t: &str| Pep440::parse(t).unwrap();
        assert_total_order(&parse(&a), &parse(&b), &parse(&c))?;
    }

    #[test]
    fn rubygems_order_is_total(a in ruby(), b in ruby(), c in ruby()) {
        let parse = |t: &str| GemVersion::parse(t).unwrap();
        assert_total_order(&parse(&a), &parse(&b), &parse(&c))?;
    }

    #[test]
    fn composer_order_is_total(a in composer(), b in composer(), c in composer()) {
        let parse = |t: &str| ComposerVersion::parse(t).unwrap();
        assert_total_order(&parse(&a), &parse(&b), &parse(&c))?;
    }

    #[test]
    fn nuget_order_is_total(a in nuget(), b in nuget(), c in nuget()) {
        let parse = |t: &str| NuGetVersion::parse(t).unwrap();
        assert_total_order(&parse(&a), &parse(&b), &parse(&c))?;
    }

    #[test]
    fn maven_order_is_total(a in maven(), b in maven(), c in maven()) {
        let parse = |t: &str| MavenVersion::parse(t).unwrap();
        assert_total_order(&parse(&a), &parse(&b), &parse(&c))?;
    }

    #[test]
    fn pypi_introduced_is_affected_and_fixed_is_not(a in pep440(), b in pep440()) {
        let (x, y) = (Pep440::parse(&a).unwrap(), Pep440::parse(&b).unwrap());
        prop_assume!(x < y);
        let entry = affected("pkg:pypi/x", &[("ECOSYSTEM", &[("introduced", &a), ("fixed", &b)])]);
        prop_assert_eq!(evaluate(&entry, &a), Evaluation::Affected);
        prop_assert_eq!(evaluate(&entry, &b), Evaluation::NotAffected);
    }

    #[test]
    fn maven_introduced_is_affected_and_fixed_is_not(a in maven(), b in maven()) {
        let (x, y) = (MavenVersion::parse(&a).unwrap(), MavenVersion::parse(&b).unwrap());
        prop_assume!(x < y);
        let entry = affected("pkg:maven/g/x", &[("ECOSYSTEM", &[("introduced", &a), ("fixed", &b)])]);
        prop_assert_eq!(evaluate(&entry, &a), Evaluation::Affected);
        prop_assert_eq!(evaluate(&entry, &b), Evaluation::NotAffected);
    }

    #[test]
    fn rubygems_introduced_is_affected_and_fixed_is_not(a in ruby(), b in ruby()) {
        let (x, y) = (GemVersion::parse(&a).unwrap(), GemVersion::parse(&b).unwrap());
        prop_assume!(x < y);
        let entry = affected("pkg:gem/x", &[("ECOSYSTEM", &[("introduced", &a), ("fixed", &b)])]);
        prop_assert_eq!(evaluate(&entry, &a), Evaluation::Affected);
        prop_assert_eq!(evaluate(&entry, &b), Evaluation::NotAffected);
    }
}
