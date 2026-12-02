// SPDX-License-Identifier: MIT

//! Declarative source definitions, `content/feeds/<id>.toml`
//! (docs/architecture/plugin-runtimes.md#declarative-runtime).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::event::{EventKind, SeverityLevel};
use crate::json_path::JsonPath;
use crate::rate::RateLimit;
use crate::source_secret::SourceSecret;

/// Declarative source types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DeclarativeType {
    /// An RSS feed.
    Rss,
    /// An Atom feed.
    Atom,
    /// A JSON Feed (version 1 or 1.1).
    JsonFeed,
    /// A JSON endpoint mapped with the `[json]` table.
    JsonApi,
}

/// Values applied to every event of the source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// Event kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EventKind>,
    /// Taxonomy entity IDs.
    #[serde(default)]
    pub entities: Vec<String>,
    /// Severity level when the item states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<SeverityLevel>,
}

/// Longest accepted pattern, in characters.
const MAX_PATTERN_CHARS: usize = 200;
/// Compiled-program size bound; content files are contributed, so patterns are untrusted.
const REGEX_SIZE_LIMIT: usize = 100_000;
/// Namespaces that belong to built-in identifier kinds.
const RESERVED_NAMESPACES: [&str; 5] = ["cve", "ghsa", "osv", "url", "other"];

/// A pattern whose matches in an entry's title, summary, or link become `identifiers.other`
/// entries `<namespace>:<match>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentifierPattern {
    /// Namespace: lowercase letters, digits, and `-`; not `cve`, `ghsa`, `osv`, `url`, or `other`.
    pub namespace: String,
    /// Regular expression (Rust `regex` syntax) for the ID as published; it MUST NOT match the
    /// empty string.
    pub pattern: String,
    /// Case applied to each match before it becomes an identifier; defaults to `preserve`.
    #[serde(default, skip_serializing_if = "IdentifierCase::is_preserve")]
    pub case: IdentifierCase,
}

/// How a matched advisory ID is cased.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum IdentifierCase {
    /// Keep the match as published.
    #[default]
    Preserve,
    /// Uppercase the match.
    Upper,
    /// Lowercase the match.
    Lower,
}

impl IdentifierCase {
    // serde's `skip_serializing_if` passes a reference.
    #[expect(clippy::trivially_copy_pass_by_ref)]
    fn is_preserve(&self) -> bool {
        *self == Self::Preserve
    }

    /// The match with this case applied.
    pub fn apply(self, value: &str) -> String {
        match self {
            Self::Preserve => value.to_string(),
            Self::Upper => value.to_uppercase(),
            Self::Lower => value.to_lowercase(),
        }
    }
}

impl IdentifierPattern {
    /// Compiles the pattern, enforcing the size bound.
    pub fn compile(&self) -> Result<regex::Regex, String> {
        regex::RegexBuilder::new(&self.pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT * 4)
            .build()
            .map_err(|e| format!("identifiers `{}`: invalid pattern: {e}", self.namespace))
    }

    /// Every problem with this pattern.
    fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let ns = &self.namespace;
        problems.extend(namespace_problems(ns));
        if self.pattern.chars().count() > MAX_PATTERN_CHARS {
            problems.push(format!(
                "identifiers `{ns}`: pattern longer than {MAX_PATTERN_CHARS} characters"
            ));
        } else {
            match self.compile() {
                Ok(re) => {
                    if ["", "a", " a "].iter().any(|t| re.is_match(t)) {
                        problems.push(format!("identifiers `{ns}`: pattern can match empty"));
                    }
                }
                Err(problem) => problems.push(problem),
            }
        }
        problems
    }
}

/// Most pages a paginated `json-api` source reads per fetch.
const MAX_JSON_PAGES: u32 = 10;

/// One `JSONPath` or several; the first that selects a usable value wins (identifier paths
/// contribute every value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PathSpec {
    /// A single path.
    One(String),
    /// Several paths.
    Many(Vec<String>),
}

impl PathSpec {
    /// The paths, in order.
    pub fn paths(&self) -> Vec<&str> {
        match self {
            Self::One(p) => vec![p.as_str()],
            Self::Many(ps) => ps.iter().map(String::as_str).collect(),
        }
    }
}

/// A namespaced identifier read from the item: `<namespace>:<value>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OtherIdentifier {
    /// Namespace, under the same rules as `[[identifiers]]`.
    pub namespace: String,
    /// Path of the value (a string, a number, or an array of them), relative to the item.
    pub path: PathSpec,
    /// Text put before the value, such as `hibp:` for `breach:hibp:<Name>`; no whitespace, at most
    /// 100 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

/// Field mapping of a `json-api` source. Paths are relative to the item (`$` is the item).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JsonMapping {
    /// Path(s) selecting the items in the response (`$[*]` for a top-level array). Several paths
    /// are concatenated in order.
    pub items: PathSpec,
    /// Stable item ID (`source_item_id`): a string or an integer.
    pub id: PathSpec,
    /// Title path. One of `title` and `title_template` is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<PathSpec>,
    /// Title template; `{id}` is replaced with the item ID and `{$.path}` with the first usable
    /// value of that item path (an item with an unusable placeholder is dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_template: Option<String>,
    /// Event URL path (`http` or `https` values only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<PathSpec>,
    /// Event URL template, an `http(s)` URL; `{id}` is replaced with the percent-encoded item ID.
    /// Exclusive with `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_template: Option<String>,
    /// Summary path (HTML is stripped, capped at 1000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<PathSpec>,
    /// Publication time path (RFC 3339 or `YYYY-MM-DD`, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<PathSpec>,
    /// Modification time path (RFC 3339 or `YYYY-MM-DD`, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<PathSpec>,
    /// CVE ID path(s): a string or an array of strings; values that are not CVE IDs are ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve: Option<PathSpec>,
    /// GHSA ID path(s), like `cve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghsa: Option<PathSpec>,
    /// Namespaced identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other: Vec<OtherIdentifier>,
    /// Breach record count path; only with `defaults.kind = "breach"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_records: Option<PathSpec>,
    /// Breach data classes path (array of strings); only with `defaults.kind = "breach"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_data_classes: Option<PathSpec>,
    /// When the breach occurred (RFC 3339 or `YYYY-MM-DD`); only with `defaults.kind = "breach"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_occurred: Option<PathSpec>,
    /// Organization path(s) (a domain or a name; strings): every usable value becomes a free-form
    /// `org:` entity of the event, the first also `breach.organization`. Only with
    /// `defaults.kind` `breach`, `attack`, or `outage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<PathSpec>,
    /// Path, relative to the response, of the next page URL (`https`, the source's host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Pages read per fetch when `next` is set, at most 10; default 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pages: Option<u32>,
}

impl JsonMapping {
    /// Every problem with the mapping.
    fn validate(&self, defaults: &Defaults) -> Vec<String> {
        let mut problems = Vec::new();
        check_paths(&mut problems, "items", &self.items);
        check_paths(&mut problems, "id", &self.id);
        let optional = [
            ("title", &self.title),
            ("url", &self.url),
            ("summary", &self.summary),
            ("published", &self.published),
            ("updated", &self.updated),
            ("cve", &self.cve),
            ("ghsa", &self.ghsa),
            ("breach_records", &self.breach_records),
            ("breach_data_classes", &self.breach_data_classes),
            ("breach_occurred", &self.breach_occurred),
            ("organization", &self.organization),
        ];
        for (name, spec) in optional {
            if let Some(spec) = spec {
                check_paths(&mut problems, name, spec);
            }
        }
        for other in &self.other {
            check_paths(&mut problems, "other.path", &other.path);
            problems.extend(namespace_problems(&other.namespace));
            if let Some(prefix) = &other.prefix
                && (prefix.chars().count() > 100
                    || prefix.chars().any(|c| c.is_whitespace() || c.is_control()))
            {
                problems.push(format!(
                    "json.other `{}`: prefix must be at most 100 characters without whitespace",
                    other.namespace
                ));
            }
        }
        if let Some(next) = &self.next
            && let Err(e) = JsonPath::parse(next)
        {
            problems.push(format!("json.next: {e}"));
        }
        match (&self.title, &self.title_template) {
            (None, None) => {
                problems.push("json: one of title and title_template is required".to_string());
            }
            (Some(_), Some(_)) => {
                problems.push("json: title and title_template are exclusive".to_string());
            }
            _ => {}
        }
        if self.url.is_some() && self.url_template.is_some() {
            problems.push("json: url and url_template are exclusive".to_string());
        }
        if let Some(template) = &self.url_template
            && (!template.contains("{id}") || template.replace("{id}", "").contains(['{', '}']))
        {
            problems.push(
                "json.url_template: `{id}` is the only placeholder and it must appear".to_string(),
            );
        }
        if let Some(template) = &self.title_template {
            match placeholders(template) {
                Some(found) if !found.is_empty() => {
                    for placeholder in found {
                        if placeholder != "id"
                            && let Err(e) = JsonPath::parse(placeholder)
                        {
                            problems.push(format!("json.title_template: {e}"));
                        }
                    }
                }
                _ => problems.push(
                    "json.title_template: use placeholders `{id}` or `{$.path}`, balanced"
                        .to_string(),
                ),
            }
        }
        if let Some(template) = &self.url_template {
            let lower = template.to_ascii_lowercase();
            if !(lower.starts_with("https://") || lower.starts_with("http://")) {
                problems.push("json.url_template: must start with http:// or https://".to_string());
            }
        }
        let breach_fields = self.breach_records.is_some()
            || self.breach_data_classes.is_some()
            || self.breach_occurred.is_some();
        if breach_fields && defaults.kind != Some(EventKind::Breach) {
            problems.push("json.breach_*: only with defaults.kind = \"breach\"".to_string());
        }
        if self.organization.is_some()
            && !matches!(
                defaults.kind,
                Some(EventKind::Breach | EventKind::Attack | EventKind::Outage)
            )
        {
            problems.push(
                "json.organization: only with defaults.kind breach, attack, or outage".to_string(),
            );
        }
        match (self.next.is_some(), self.max_pages) {
            (false, Some(_)) => problems.push("json.max_pages: needs json.next".to_string()),
            (true, Some(n)) if !(1..=MAX_JSON_PAGES).contains(&n) => {
                problems.push(format!("json.max_pages: between 1 and {MAX_JSON_PAGES}"));
            }
            _ => {}
        }
        problems
    }
}

/// The text inside each `{...}` of a template, in order; `None` when braces are unbalanced.
pub fn placeholders(template: &str) -> Option<Vec<&str>> {
    let mut found = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find(['{', '}']) {
        if rest[start..].starts_with('}') {
            return None;
        }
        let after = &rest[start + 1..];
        let end = after.find(['{', '}'])?;
        if !after[end..].starts_with('}') {
            return None;
        }
        found.push(&after[..end]);
        rest = &after[end + 1..];
    }
    Some(found)
}

/// Fills a template: each `{placeholder}` is replaced with what `lookup` returns for it. `None`
/// when the template is unbalanced or a placeholder has no value.
pub fn render_template(
    template: &str,
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('}')?;
        out.push_str(&lookup(&after[..end])?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Adds a problem for each path of `spec` that is not valid.
fn check_paths(problems: &mut Vec<String>, name: &str, spec: &PathSpec) {
    let paths = spec.paths();
    if paths.is_empty() {
        problems.push(format!("json.{name}: no path"));
    }
    for path in paths {
        if let Err(e) = JsonPath::parse(path) {
            problems.push(format!("json.{name}: {e}"));
        }
    }
}

/// Problems with an identifier namespace.
fn namespace_problems(ns: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let ns_ok = !ns.is_empty()
        && ns
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ns_ok {
        problems.push(format!(
            "identifiers namespace `{ns}` must be lowercase letters, digits, and `-`"
        ));
    }
    if RESERVED_NAMESPACES.contains(&ns) {
        problems.push(format!(
            "identifiers namespace `{ns}` collides with a built-in identifier kind"
        ));
    }
    problems
}

/// A declarative source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Declarative source")]
pub struct DeclarativeSource {
    /// Source ID: lowercase letters, digits, and `-`; equal to the file name; never changes.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Source type.
    #[serde(rename = "type")]
    pub kind: DeclarativeType,
    /// Feed URL (`https`).
    pub url: String,
    /// Schedule (`30m`, `1h`).
    pub interval: String,
    /// Whether the source is enabled when the operator says nothing.
    #[serde(default)]
    pub default_enabled: bool,
    /// Request limit to the source's host, `<requests>/<duration>` (`5/30s`); the host's pacing
    /// is the strictest of this and the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<String>,
    /// Advisory ID patterns extracted as namespaced identifiers (`[[identifiers]]` tables).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<IdentifierPattern>,
    /// Field mapping of a `json-api` source (`[json]` table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<JsonMapping>,
    /// Values applied to every event.
    #[serde(default)]
    pub defaults: Defaults,
    /// An API key the HTTP layer adds to requests (`[secret]` table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SourceSecret>,
}

/// Parses and validates a definition from `content/feeds/<file_stem>.toml`.
pub fn load_declarative_source(
    file_stem: &str,
    text: &str,
) -> Result<DeclarativeSource, Vec<String>> {
    let source: DeclarativeSource = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
    let mut problems = Vec::new();
    let id_ok = !source.id.is_empty()
        && source
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !id_ok || source.id != file_stem {
        problems.push(format!(
            "id `{}` must be lowercase letters, digits, and `-`, equal to the file name",
            source.id
        ));
    }
    if !source.url.starts_with("https://") {
        problems.push("url must be an https URL".to_string());
    }
    if source.name.trim().is_empty() {
        problems.push("name must not be empty".to_string());
    }
    let interval_ok = source
        .interval
        .strip_suffix(['s', 'm', 'h', 'd'])
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    if !interval_ok {
        problems.push(format!(
            "interval `{}` is not a duration such as 30m",
            source.interval
        ));
    }
    if let Some(secret) = &source.secret {
        problems.extend(secret.validate());
        if !secret.hosts.is_empty() {
            problems.push(
                "secret `hosts` is for native and WASM sources; a declarative source has one host"
                    .to_string(),
            );
        }
    }
    if let Some(rate) = &source.rate
        && let Err(problem) = RateLimit::parse(rate)
    {
        problems.push(problem);
    }
    for pattern in &source.identifiers {
        problems.extend(pattern.validate());
    }
    match (source.kind, &source.json) {
        (DeclarativeType::JsonApi, Some(json)) => problems.extend(json.validate(&source.defaults)),
        (DeclarativeType::JsonApi, None) => {
            problems.push("type json-api requires a [json] table".to_string());
        }
        (_, Some(_)) => problems.push("[json] is only allowed for type json-api".to_string()),
        (_, None) => {}
    }
    if problems.is_empty() {
        Ok(source)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "id = \"nodejs-security\"\nname = \"Node.js\"\ntype = \"rss\"\nurl = \"https://nodejs.org/en/feed/vulnerability.xml\"\ninterval = \"30m\"\n";

    #[test]
    fn a_valid_rate_is_accepted() {
        let source =
            load_declarative_source("nodejs-security", &format!("{VALID}rate = \"5/30s\"\n"))
                .unwrap();
        assert_eq!(source.rate.as_deref(), Some("5/30s"));
    }

    #[test]
    fn identifier_case_is_parsed_and_applied() {
        let text = format!(
            "{VALID}[[identifiers]]\nnamespace = \"icsa\"\npattern = '(?i)icsa-\\d{{2}}-\\d{{3}}-\\d{{2}}'\ncase = \"upper\"\n"
        );
        let source = load_declarative_source("nodejs-security", &text).unwrap();
        assert_eq!(source.identifiers[0].case, IdentifierCase::Upper);
        assert_eq!(IdentifierCase::Upper.apply("icsa-26-1"), "ICSA-26-1");
        assert_eq!(IdentifierCase::Lower.apply("ICSA-26-1"), "icsa-26-1");
        assert_eq!(IdentifierCase::Preserve.apply("Ab"), "Ab");
        let bad = format!(
            "{VALID}[[identifiers]]\nnamespace = \"x\"\npattern = 'X-1'\ncase = \"title\"\n"
        );
        assert!(load_declarative_source("nodejs-security", &bad).is_err());
    }

    #[test]
    fn identifier_patterns_are_validated() {
        let table = |ns: &str, pattern: &str| {
            format!("{VALID}[[identifiers]]\nnamespace = \"{ns}\"\npattern = '{pattern}'\n")
        };
        let ok = load_declarative_source("nodejs-security", &table("zdi", r"ZDI-\d{2}-\d{3,5}"));
        assert_eq!(ok.unwrap().identifiers[0].namespace, "zdi");
        let long = "a".repeat(201);
        let huge = r"(\w{100}){100}";
        let cases = [
            (table("zdi", "(unclosed"), "invalid pattern"),
            (table("", "X-\\d"), "lowercase letters"),
            (table("ZDI", "X-\\d"), "lowercase letters"),
            (table("cve", "X-\\d"), "collides"),
            (table("ghsa", "X-\\d"), "collides"),
            (table("osv", "X-\\d"), "collides"),
            (table("url", "X-\\d"), "collides"),
            (table("zdi", "X*"), "match empty"),
            (table("zdi", r"\b"), "match empty"),
            (table("zdi", &long), "longer than"),
            (table("zdi", huge), "invalid pattern"),
            (
                format!("{VALID}[[identifiers]]\nnamespace = \"zdi\"\n"),
                "missing field",
            ),
        ];
        for (text, expected) in cases {
            let problems = load_declarative_source("nodejs-security", &text).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains(expected)),
                "{expected}: {problems:?}"
            );
        }
    }

    #[test]
    fn templates_fill_placeholders_or_give_nothing() {
        assert_eq!(
            placeholders("{$.group} claims attack on {$.victim}"),
            Some(vec!["$.group", "$.victim"])
        );
        assert_eq!(placeholders("plain"), Some(Vec::new()));
        assert_eq!(placeholders("{a"), None);
        assert_eq!(placeholders("a}"), None);
        let lookup = |name: &str| match name {
            "id" => Some("7".to_string()),
            "$.group" => Some("interlock".to_string()),
            _ => None,
        };
        assert_eq!(
            render_template("{$.group} #{id}", lookup).as_deref(),
            Some("interlock #7")
        );
        assert_eq!(render_template("{$.missing}", lookup), None);
    }

    const API: &str = "id = \"nodejs-security\"\nname = \"N\"\ntype = \"json-api\"\nurl = \"https://api.example.com/x\"\ninterval = \"1h\"\n";
    const MAPPING: &str = "[json]\nitems = \"$.data[*]\"\nid = \"$.id\"\ntitle = \"$.name\"\n";

    #[test]
    fn json_api_mappings_are_validated() {
        let ok = format!(
            "{API}[json]\nitems = [\"$.a[*]\", \"$.b[*]\"]\nid = \"$.id\"\ntitle_template = \"{{id}}\"\n\
             url_template = \"https://x.example/{{id}}\"\nnext = \"$.links.next\"\nmax_pages = 5\n\
             cve = [\"$.cve\", \"$.ids[*]\"]\nbreach_records = \"$.n\"\n\
             other = [{{ namespace = \"breach\", prefix = \"hibp:\", path = \"$.Name\" }}]\n\
             [defaults]\nkind = \"breach\"\n"
        );
        let source = load_declarative_source("nodejs-security", &ok).unwrap();
        assert_eq!(source.json.unwrap().max_pages, Some(5));
        let cases = [
            (API.to_string(), "requires a [json] table"),
            (format!("{API}{MAPPING}[json]\n"), "duplicate key"),
            (
                format!("{}{MAPPING}", API.replace("json-api", "rss")),
                "only allowed for type json-api",
            ),
            (
                format!("{API}[json]\nid = \"$.id\"\ntitle = \"$.t\"\n"),
                "missing field `items`",
            ),
            (
                format!("{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\n"),
                "title_template is required",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\ntitle_template = \"{{id}}\"\n"
                ),
                "title and title_template are exclusive",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle_template = \"{{$..x}} text\"\n"
                ),
                "json.title_template: JSONPath",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle_template = \"text\"\n"
                ),
                "use placeholders",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\norganization = \"$.o\"\n"
                ),
                "json.organization: only with defaults.kind",
            ),
            (
                format!("{API}{MAPPING}").replace("$.data[*]", "$..data"),
                "json.items: JSONPath",
            ),
            (
                format!("{API}{MAPPING}").replace("\"$.id\"", "\"id\""),
                "must start with `$`",
            ),
            (
                format!("{API}{MAPPING}")
                    .replace("title = \"$.name\"", "title = [\"$.a\", \"$[?(@.b)]\"]"),
                "json.title",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nurl = \"$.u\"\nurl_template = \"https://a/{{id}}\"\n"
                ),
                "url and url_template are exclusive",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nurl_template = \"https://a/{{name}}\"\n"
                ),
                "only placeholder",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nurl_template = \"javascript:{{id}}\"\n"
                ),
                "must start with http",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nbreach_records = \"$.n\"\n"
                ),
                "only with defaults.kind",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nmax_pages = 2\n"
                ),
                "needs json.next",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nnext = \"$.n\"\nmax_pages = 11\n"
                ),
                "between 1 and 10",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nother = [{{ namespace = \"cve\", path = \"$.x\" }}]\n"
                ),
                "collides",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nother = [{{ namespace = \"x\", prefix = \"a b\", path = \"$.x\" }}]\n"
                ),
                "prefix",
            ),
            (
                format!(
                    "{API}[json]\nitems = \"$[*]\"\nid = \"$.id\"\ntitle = \"$.t\"\nbogus = 1\n"
                ),
                "unknown field",
            ),
        ];
        for (text, expected) in cases {
            let problems = load_declarative_source("nodejs-security", &text).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains(expected)),
                "{expected}: {problems:?}"
            );
        }
    }

    #[test]
    fn json_feed_takes_no_mapping_table() {
        let feed = VALID.replace("rss", "json-feed");
        assert!(load_declarative_source("nodejs-security", &feed).is_ok());
        let problems =
            load_declarative_source("nodejs-security", &format!("{feed}{MAPPING}")).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("only allowed for type json-api"))
        );
    }

    #[test]
    fn definition_rules_are_enforced() {
        assert!(load_declarative_source("nodejs-security", VALID).is_ok());
        let cases = [
            ("other-name", VALID.to_string(), "equal to the file name"),
            (
                "nodejs-security",
                VALID.replace("https://", "http://"),
                "https URL",
            ),
            (
                "nodejs-security",
                VALID.replace("30m", "often"),
                "not a duration",
            ),
            (
                "nodejs-security",
                VALID.replace("rss", "html"),
                "unknown variant",
            ),
            (
                "nodejs-security",
                format!("{VALID}key = \"X\"\n"),
                "unknown field",
            ),
            (
                "nodejs-security",
                format!("{VALID}secret = \"X\"\n"),
                "invalid type",
            ),
            (
                "nodejs-security",
                format!("{VALID}[secret]\nname = \"X_KEY\"\nheader = \"k\"\nquery = \"k\"\n"),
                "choose one",
            ),
            (
                "nodejs-security",
                format!("{VALID}rate = \"often\"\n"),
                "not a limit",
            ),
        ];
        for (stem, text, expected) in cases {
            let problems = load_declarative_source(stem, &text).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains(expected)),
                "{expected}: {problems:?}"
            );
        }
    }
}
