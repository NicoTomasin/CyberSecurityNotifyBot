// SPDX-License-Identifier: MIT

//! Package URL helpers shared by parsers and sources, so both sides build identical purls.

use crate::validate::check_purl;

/// The purl of an npm package name, without version: `lodash` → `pkg:npm/lodash`,
/// `@babel/core` → `pkg:npm/%40babel/core` (the purl specification percent-encodes the `@` of
/// a scope). Names are kept as published so they match advisory data.
pub fn npm_purl(name: &str) -> String {
    match name.strip_prefix('@') {
        Some(scoped) => format!("pkg:npm/%40{scoped}"),
        None => format!("pkg:npm/{name}"),
    }
}

/// Percent-encodes one purl path segment: everything but ASCII letters, digits, and `-._~+`.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.extend([byte >> 4, byte & 0xF].map(|n| {
                char::from_digit(u32::from(n), 16).map_or('0', |c| c.to_ascii_uppercase())
            }));
        }
    }
    out
}

/// `pkg:<kind>/` followed by `parts` encoded and joined with `/`.
fn purl_of<'a>(kind: &str, parts: impl IntoIterator<Item = &'a str>) -> String {
    let path: Vec<String> = parts.into_iter().map(encode_segment).collect();
    format!("pkg:{kind}/{}", path.join("/"))
}

/// The purl of a `PyPI` project with its name normalized as PEP 503 requires (lowercase, runs of
/// `-`, `_`, and `.` become one `-`): `Django_Rest.Framework` → `pkg:pypi/django-rest-framework`.
pub fn pypi_purl(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
        } else {
            if separator && !normalized.is_empty() {
                normalized.push('-');
            }
            separator = false;
            normalized.extend(c.to_lowercase());
        }
    }
    purl_of("pypi", [normalized.as_str()])
}

/// The purl of a crates.io crate: `serde` → `pkg:cargo/serde`.
pub fn cargo_purl(name: &str) -> String {
    purl_of("cargo", [name])
}

/// The purl of a Go module, whose path keeps its `/` separators:
/// `github.com/gin-gonic/gin` → `pkg:golang/github.com/gin-gonic/gin`.
pub fn golang_purl(module: &str) -> String {
    purl_of("golang", module.split('/'))
}

/// The purl of a `RubyGems` gem: `rails` → `pkg:gem/rails`.
pub fn gem_purl(name: &str) -> String {
    purl_of("gem", [name])
}

/// The purl of a Composer package, `vendor/name` → `pkg:composer/vendor/name`.
pub fn composer_purl(name: &str) -> String {
    purl_of("composer", name.split('/'))
}

/// The purl of a Maven artifact: `org.apache.logging.log4j`, `log4j-core` →
/// `pkg:maven/org.apache.logging.log4j/log4j-core`.
pub fn maven_purl(group: &str, artifact: &str) -> String {
    purl_of("maven", [group, artifact])
}

/// The purl of a `NuGet` package: `Newtonsoft.Json` → `pkg:nuget/Newtonsoft.Json`.
pub fn nuget_purl(name: &str) -> String {
    purl_of("nuget", [name])
/// The purl, without version, of a package of an advisory ecosystem (`npm`, `pip`/`PyPI`,
/// `maven`, `nuget`, `rubygems`, `composer`, `go`, `rust`/`crates.io`), or `None` for ecosystems
/// without a purl type this project matches. Names follow each purl type's rules: `PyPI` names are
/// lowercase with `_` and `.` as `-`, Composer names are lowercase, Maven `group:artifact`
/// becomes `group/artifact`, and the `@` of an npm scope is encoded.
pub fn ecosystem_purl(ecosystem: &str, name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return None;
    }
    let purl = match ecosystem.to_ascii_lowercase().as_str() {
        "npm" => npm_purl(name),
        "pip" | "pypi" => {
            let normalized = name.to_ascii_lowercase().replace(['_', '.'], "-");
            format!("pkg:pypi/{normalized}")
        }
        "maven" => format!("pkg:maven/{}", name.replacen(':', "/", 1)),
        "nuget" => format!("pkg:nuget/{name}"),
        "rubygems" | "gem" => format!("pkg:gem/{name}"),
        "composer" | "packagist" => format!("pkg:composer/{}", name.to_ascii_lowercase()),
        "go" | "golang" => format!("pkg:golang/{name}"),
        "rust" | "crates.io" | "cargo" => format!("pkg:cargo/{name}"),
        _ => return None,
    };
    validate_purl(&purl).ok().map(|()| purl)
}

/// Checks that `purl` is a package URL without version.
pub fn validate_purl(purl: &str) -> Result<(), String> {
    check_purl(purl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_names_encode_the_at_sign() {
        assert_eq!(npm_purl("lodash"), "pkg:npm/lodash");
        assert_eq!(npm_purl("@babel/core"), "pkg:npm/%40babel/core");
    }

    #[test]
    fn pypi_names_are_normalized() {
        assert_eq!(pypi_purl("Django"), "pkg:pypi/django");
        assert_eq!(
            pypi_purl("Django_Rest.Framework"),
            "pkg:pypi/django-rest-framework"
        );
        assert_eq!(pypi_purl("a--b__c..d"), "pkg:pypi/a-b-c-d");
    }

    #[test]
    fn ecosystem_purls_keep_namespaces_and_encode_reserved_characters() {
        assert_eq!(cargo_purl("serde"), "pkg:cargo/serde");
        assert_eq!(
            golang_purl("github.com/gin-gonic/gin"),
            "pkg:golang/github.com/gin-gonic/gin"
        );
        assert_eq!(gem_purl("rails"), "pkg:gem/rails");
        assert_eq!(
            composer_purl("symfony/http-kernel"),
            "pkg:composer/symfony/http-kernel"
        );
        assert_eq!(
            maven_purl("org.apache.logging.log4j", "log4j-core"),
            "pkg:maven/org.apache.logging.log4j/log4j-core"
        );
        assert_eq!(nuget_purl("Newtonsoft.Json"), "pkg:nuget/Newtonsoft.Json");
        // A version separator never survives: these purls carry no version.
        assert_eq!(gem_purl("odd@name"), "pkg:gem/odd%40name");
    }

    #[test]
    fn every_helper_builds_a_valid_purl_without_version() {
        for purl in [
            pypi_purl("Pillow"),
            cargo_purl("tokio"),
            golang_purl("golang.org/x/crypto"),
            gem_purl("nokogiri"),
            composer_purl("laravel/framework"),
            maven_purl("com.fasterxml.jackson.core", "jackson-databind"),
            nuget_purl("System.Text.Json"),
            gem_purl("odd@name"),
        ] {
            assert_eq!(validate_purl(&purl), Ok(()), "{purl}");
        }
    fn ecosystems_map_to_their_purl_types() {
        let cases = [
            ("npm", "@babel/core", "pkg:npm/%40babel/core"),
            (
                "pip",
                "Django_Rest.Framework",
                "pkg:pypi/django-rest-framework",
            ),
            (
                "maven",
                "org.apache.logging.log4j:log4j-core",
                "pkg:maven/org.apache.logging.log4j/log4j-core",
            ),
            ("nuget", "Newtonsoft.Json", "pkg:nuget/Newtonsoft.Json"),
            ("rubygems", "rails", "pkg:gem/rails"),
            (
                "composer",
                "Symfony/Http-Kernel",
                "pkg:composer/symfony/http-kernel",
            ),
            (
                "go",
                "github.com/gin-gonic/gin",
                "pkg:golang/github.com/gin-gonic/gin",
            ),
            ("rust", "tokio", "pkg:cargo/tokio"),
        ];
        for (ecosystem, name, purl) in cases {
            assert_eq!(ecosystem_purl(ecosystem, name).as_deref(), Some(purl));
        }
        assert_eq!(ecosystem_purl("actions", "actions/checkout"), None);
        assert_eq!(ecosystem_purl("npm", ""), None);
        assert_eq!(ecosystem_purl("npm", "bad name"), None);
    }
}
