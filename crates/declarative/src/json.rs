// SPDX-License-Identifier: MIT

//! The `json-feed` and `json-api` mappings
//! (docs/architecture/plugin-runtimes.md#json-mapping): a compiled form of the `[json]` table, and
//! the extraction of an item's fields from its JSON.

use cybersecurity_notify_bot_model::{
    Breach, DataClass, JsonMapping, JsonPath, PathSpec, org_id, render_template,
};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use serde_json::Value;
use std::fmt::Write as _;

/// Most pages a paginated source reads per fetch when the definition says nothing.
const DEFAULT_MAX_PAGES: u32 = 10;
/// Most organization entities kept per item.
const MAX_ORGANIZATIONS: usize = 4;
/// Most data classes kept per breach.
const MAX_DATA_CLASSES: usize = 40;

/// Alternative paths for one field.
#[derive(Debug)]
pub(crate) struct Paths(Vec<JsonPath>);

impl Paths {
    fn compile(spec: &PathSpec) -> Result<Self, String> {
        Self::from_strs(&spec.paths())
    }

    fn from_strs(paths: &[&str]) -> Result<Self, String> {
        paths
            .iter()
            .map(|p| JsonPath::parse(p))
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn optional(spec: Option<&PathSpec>) -> Result<Option<Self>, String> {
        spec.map(Self::compile).transpose()
    }

    /// Everything the paths select, path by path.
    pub(crate) fn select<'a>(&self, root: &'a Value) -> Vec<&'a Value> {
        self.0.iter().flat_map(|p| p.select(root)).collect()
    }

    /// The first selected value that is a non-empty string or a number, as text.
    fn first(&self, root: &Value) -> Option<String> {
        self.select(root).into_iter().find_map(scalar)
    }

    /// Every selected string or number, with arrays flattened one level.
    fn all(&self, root: &Value) -> Vec<String> {
        let mut out = Vec::new();
        for value in self.select(root) {
            match value {
                Value::Array(items) => out.extend(items.iter().filter_map(scalar)),
                other => out.extend(scalar(other)),
            }
        }
        out
    }
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A `[json]` table with its paths parsed.
#[derive(Debug)]
pub(crate) struct CompiledJson {
    pub(crate) items: Paths,
    id: Paths,
    title: Option<Paths>,
    title_template: Option<String>,
    url: Option<Paths>,
    url_template: Option<String>,
    summary: Option<Paths>,
    published: Option<Paths>,
    updated: Option<Paths>,
    cve: Option<Paths>,
    ghsa: Option<Paths>,
    other: Vec<(String, Option<String>, Paths)>,
    breach_records: Option<Paths>,
    breach_data_classes: Option<Paths>,
    breach_occurred: Option<Paths>,
    organization: Option<Paths>,
    pub(crate) next: Option<JsonPath>,
    pub(crate) max_pages: u32,
}

/// What an item says, before the shared normalization.
#[derive(Debug, Default)]
pub(crate) struct Extracted {
    pub(crate) title: Option<String>,
    pub(crate) link: Option<String>,
    pub(crate) summary: Option<String>,
    pub(crate) published: Option<Timestamp>,
    pub(crate) updated: Option<Timestamp>,
    /// Text searched for CVE and GHSA IDs, from the mapped identifier fields.
    pub(crate) id_text: String,
    /// Mapped namespaced identifiers.
    pub(crate) other: Vec<String>,
    pub(crate) breach: Option<Breach>,
    /// Free-form `org:` entity IDs of the mapped organization values.
    pub(crate) organizations: Vec<String>,
}

impl CompiledJson {
    /// The fixed mapping of JSON Feed 1.1 (<https://www.jsonfeed.org/version/1.1/>).
    pub(crate) fn json_feed() -> Result<Self, String> {
        let paths = |p: &[&str]| Paths::from_strs(p);
        Ok(Self {
            items: paths(&["$.items[*]"])?,
            id: paths(&["$.id"])?,
            // `title` is optional in JSON Feed; the Kubernetes CVE feed puts the headline in `summary`.
            title: Some(paths(&["$.title", "$.summary"])?),
            title_template: None,
            url: Some(paths(&["$.url", "$.external_url"])?),
            url_template: None,
            summary: Some(paths(&["$.summary", "$.content_text", "$.content_html"])?),
            published: Some(paths(&["$.date_published"])?),
            updated: Some(paths(&["$.date_modified"])?),
            // The Kubernetes CVE feed uses the CVE ID as the item ID; other IDs are ignored.
            cve: Some(paths(&["$.id"])?),
            ghsa: None,
            other: Vec::new(),
            breach_records: None,
            breach_data_classes: None,
            breach_occurred: None,
            organization: None,
            next: None,
            max_pages: 1,
        })
    }

    /// Compiles a validated `[json]` table.
    pub(crate) fn compile(mapping: &JsonMapping) -> Result<Self, String> {
        let other = mapping
            .other
            .iter()
            .map(|o| {
                Ok((
                    o.namespace.clone(),
                    o.prefix.clone(),
                    Paths::compile(&o.path)?,
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            items: Paths::compile(&mapping.items)?,
            id: Paths::compile(&mapping.id)?,
            title: Paths::optional(mapping.title.as_ref())?,
            title_template: mapping.title_template.clone(),
            url: Paths::optional(mapping.url.as_ref())?,
            url_template: mapping.url_template.clone(),
            summary: Paths::optional(mapping.summary.as_ref())?,
            published: Paths::optional(mapping.published.as_ref())?,
            updated: Paths::optional(mapping.updated.as_ref())?,
            cve: Paths::optional(mapping.cve.as_ref())?,
            ghsa: Paths::optional(mapping.ghsa.as_ref())?,
            other,
            breach_records: Paths::optional(mapping.breach_records.as_ref())?,
            breach_data_classes: Paths::optional(mapping.breach_data_classes.as_ref())?,
            breach_occurred: Paths::optional(mapping.breach_occurred.as_ref())?,
            organization: Paths::optional(mapping.organization.as_ref())?,
            next: mapping.next.as_deref().map(JsonPath::parse).transpose()?,
            max_pages: if mapping.next.is_some() {
                mapping.max_pages.unwrap_or(DEFAULT_MAX_PAGES)
            } else {
                1
            },
        })
    }

    /// The item's stable ID, a string or an integer.
    pub(crate) fn item_id(&self, item: &Value) -> Option<String> {
        self.id.first(item)
    }

    /// The item's fields; `id` is the item's ID, already extracted.
    pub(crate) fn extract(&self, item: &Value, id: &str) -> Extracted {
        let first = |p: &Option<Paths>| p.as_ref().and_then(|p| p.first(item));
        let time = |p: &Option<Paths>| {
            p.as_ref().and_then(|p| {
                p.select(item)
                    .into_iter()
                    .find_map(|v| parse_time(v.as_str()?))
            })
        };
        let title = match &self.title_template {
            Some(template) => render_template(template, |placeholder| {
                if placeholder == "id" {
                    return Some(id.to_string());
                }
                Paths::from_strs(&[placeholder])
                    .ok()
                    .and_then(|p| p.first(item))
            }),
            None => first(&self.title),
        };
        let link = match &self.url_template {
            Some(template) => Some(template.replace("{id}", &percent_encode(id))),
            None => first(&self.url),
        };
        let mut id_text = String::new();
        for paths in [&self.cve, &self.ghsa].into_iter().flatten() {
            for value in paths.all(item) {
                id_text.push_str(&value);
                id_text.push(' ');
            }
        }
        let mut other = Vec::new();
        for (namespace, prefix, paths) in &self.other {
            for value in paths.all(item) {
                other.push(format!(
                    "{namespace}:{}{value}",
                    prefix.as_deref().unwrap_or_default()
                ));
            }
        }
        let mut organizations: Vec<String> = Vec::new();
        if let Some(paths) = &self.organization {
            for value in paths.all(item) {
                if let Some(org) = org_id(&value)
                    && !organizations.contains(&org)
                    && organizations.len() < MAX_ORGANIZATIONS
                {
                    organizations.push(org);
                }
            }
        }
        Extracted {
            title,
            link,
            summary: first(&self.summary),
            published: time(&self.published),
            updated: time(&self.updated),
            id_text,
            other,
            breach: self.breach(item, organizations.first()),
            organizations,
        }
    }

    fn breach(&self, item: &Value, organization: Option<&String>) -> Option<Breach> {
        let records = self.breach_records.as_ref().and_then(|p| {
            p.select(item).into_iter().find_map(|v| match v {
                Value::Number(n) => n.as_u64(),
                Value::String(s) => s.trim().parse().ok(),
                _ => None,
            })
        });
        let mut data_classes = Vec::new();
        if let Some(paths) = &self.breach_data_classes {
            for name in paths.all(item) {
                let class = data_class(&name);
                if !data_classes.contains(&class) && data_classes.len() < MAX_DATA_CLASSES {
                    data_classes.push(class);
                }
            }
        }
        let occurred_at = self.breach_occurred.as_ref().and_then(|p| {
            p.select(item)
                .into_iter()
                .find_map(|v| parse_time(v.as_str()?))
        });
        (records.is_some()
            || !data_classes.is_empty()
            || occurred_at.is_some()
            || organization.is_some())
        .then_some(Breach {
            organization: organization.cloned(),
            disclosed_at: None,
            occurred_at,
            records,
            data_classes,
        })
    }
}

/// An RFC 3339 time, or a date or local date-time read as UTC.
pub(crate) fn parse_time(text: &str) -> Option<Timestamp> {
    let text = text.trim();
    if let Ok(t) = text.parse::<Timestamp>() {
        return Some(t);
    }
    // A local date-time, or a date alone (midnight).
    text.parse::<DateTime>()
        .ok()?
        .to_zoned(TimeZone::UTC)
        .ok()
        .map(|z| z.timestamp())
}

/// Percent-encodes everything but unreserved characters.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Maps a provider's name for a class of exposed data (Have I Been Pwned style names, or our own
/// kebab-case names) to a [`DataClass`]; anything unknown is `Other`.
pub(crate) fn data_class(name: &str) -> DataClass {
    let key = name.trim().to_ascii_lowercase().replace(['-', '_'], " ");
    let class = |names: &[&str], class: DataClass| names.contains(&key.as_str()).then_some(class);
    class(
        &["email addresses", "email address", "email", "emails"],
        DataClass::Email,
    )
    .or_else(|| class(&["usernames", "username"], DataClass::Username))
    .or_else(|| {
        class(
            &["names", "name", "full names", "personal names"],
            DataClass::Name,
        )
    })
    .or_else(|| class(&["phone numbers", "phone"], DataClass::Phone))
    .or_else(|| {
        class(
            &[
                "physical addresses",
                "address",
                "addresses",
                "postal addresses",
            ],
            DataClass::Address,
        )
    })
    .or_else(|| class(&["dates of birth", "date of birth"], DataClass::DateOfBirth))
    .or_else(|| class(&["ip addresses", "ip address"], DataClass::IpAddress))
    .or_else(|| class(&["geographic locations", "location"], DataClass::Location))
    .or_else(|| class(&["passwords", "password"], DataClass::Password))
    .or_else(|| {
        class(
            &["password hashes", "password hash"],
            DataClass::PasswordHash,
        )
    })
    .or_else(|| {
        class(
            &["security questions and answers", "security qa"],
            DataClass::SecurityQa,
        )
    })
    .or_else(|| class(&["auth tokens", "auth token"], DataClass::AuthToken))
    .or_else(|| class(&["private messages"], DataClass::PrivateMessages))
    .or_else(|| {
        class(
            &[
                "bank account numbers",
                "financial",
                "financial transactions",
                "salary histories",
            ],
            DataClass::Financial,
        )
    })
    .or_else(|| {
        class(
            &[
                "credit cards",
                "payment cards",
                "payment card",
                "partial credit card data",
            ],
            DataClass::PaymentCard,
        )
    })
    .or_else(|| {
        class(
            &[
                "government issued ids",
                "government id",
                "social security numbers",
            ],
            DataClass::GovernmentId,
        )
    })
    .or_else(|| {
        class(
            &[
                "health",
                "medical conditions",
                "health insurance information",
            ],
            DataClass::Health,
        )
    })
    .or_else(|| class(&["biometric", "biometric data"], DataClass::Biometric))
    .unwrap_or(DataClass::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_wording_maps_to_data_classes() {
        for (name, class) in [
            ("Email addresses", DataClass::Email),
            ("  PASSWORD HASHES ", DataClass::PasswordHash),
            ("password-hash", DataClass::PasswordHash),
            ("Dates of birth", DataClass::DateOfBirth),
            ("Credit cards", DataClass::PaymentCard),
            ("Social security numbers", DataClass::GovernmentId),
            ("Security questions and answers", DataClass::SecurityQa),
            ("Favourite colours", DataClass::Other),
        ] {
            assert_eq!(data_class(name), class, "{name}");
        }
    }

    #[test]
    fn times_are_read_as_utc() {
        let ts = |s: &str| parse_time(s).map(|t| t.to_string());
        assert_eq!(ts("2026-01-02").as_deref(), Some("2026-01-02T00:00:00Z"));
        assert_eq!(
            ts("2026-01-02T03:04:05").as_deref(),
            Some("2026-01-02T03:04:05Z")
        );
        assert_eq!(
            ts("2026-01-02T03:04:05.123Z").as_deref(),
            Some("2026-01-02T03:04:05.123Z")
        );
        assert_eq!(ts("yesterday"), None);
    }

    #[test]
    fn ids_are_percent_encoded_in_urls() {
        assert_eq!(percent_encode("Ab-1._~"), "Ab-1._~");
        assert_eq!(percent_encode("a b/c#d"), "a%20b%2Fc%23d");
    }
}
