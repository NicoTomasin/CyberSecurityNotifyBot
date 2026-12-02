// SPDX-License-Identifier: MIT

//! The secret a source declares, such as an API key
//! (docs/architecture/plugin-runtimes.md#source-secrets).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Environment variables the instance reads for itself; a source can never declare them.
const RESERVED: &[&str] = &[
    "TELEGRAM_BOT_TOKEN",
    "DISCORD_BOT_TOKEN",
    "SMTP_URL",
    "SECRET_KEY",
    "DATA_DIR",
    "LOG_LEVEL",
    "CONFIG_FILE",
    "SOURCE_URL",
];

/// Where the HTTP layer puts the secret in a request to the source's hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretPlacement {
    /// A request header, with the value optionally preceded by a prefix such as `Bearer `.
    Header {
        /// Header name.
        name: String,
        /// Text placed before the value.
        prefix: Option<String>,
    },
    /// A query parameter.
    Query {
        /// Parameter name.
        param: String,
    },
}

/// A secret a source needs. The operator provides it as the environment variable `name` (or
/// `<name>_FILE`); the source never sees the value, the HTTP layer adds it to requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawSourceSecret", into = "RawSourceSecret")]
#[schemars(with = "RawSourceSecret")]
pub struct SourceSecret {
    /// Environment variable name: `UPPER_SNAKE_CASE`, conventionally `<PROVIDER>_API_KEY`.
    pub name: String,
    /// Whether the source stays disabled until the secret is provided. When `false`, the source
    /// runs without it.
    pub required: bool,
    /// How the value is added to requests.
    pub placement: SecretPlacement,
    /// The declared hosts that receive the value; empty means all of them. A source that follows
    /// a pre-signed URL to another host lists only the API host here, so the key never reaches
    /// the other one.
    pub hosts: Vec<String>,
}

/// The `[secret]` table of a declarative source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Source secret")]
struct RawSourceSecret {
    /// Environment variable name (`UPPER_SNAKE_CASE`, e.g. `NVD_API_KEY`).
    name: String,
    /// Whether the source needs the secret to run (default `true`).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    required: bool,
    /// Send the value in this request header. Exactly one of `header` and `query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    header: Option<String>,
    /// Send the value in this query parameter. Exactly one of `header` and `query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    query: Option<String>,
    /// Text placed before the value (header only), such as `Bearer `.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
    /// Hosts that receive the value, a subset of the source's declared hosts (native and WASM
    /// sources). Default: all declared hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hosts: Vec<String>,
}

fn yes() -> bool {
    true
}

// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(value: &bool) -> bool {
    *value
}

impl SourceSecret {
    /// The hosts that receive the value: the secret's own, else every declared host.
    pub fn target_hosts<'a>(&'a self, declared: &'a [String]) -> &'a [String] {
        if self.hosts.is_empty() {
            declared
        } else {
            &self.hosts
        }
    }

    /// Checks that every host the secret is scoped to is one the source declares.
    pub fn validate_hosts(&self, declared: &[String]) -> Vec<String> {
        self.hosts
            .iter()
            .filter(|h| !declared.iter().any(|d| d.eq_ignore_ascii_case(h)))
            .map(|h| format!("secret host `{h}` must also be one of the declared hosts"))
            .collect()
    }

    /// Checks the declaration; returns every problem.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let name_ok = self.name.starts_with(|c: char| c.is_ascii_uppercase())
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !name_ok {
            problems.push(format!(
                "secret name `{}` must be UPPER_SNAKE_CASE, such as EXAMPLE_API_KEY",
                self.name
            ));
        } else if self.name.ends_with("_FILE") {
            problems.push(format!(
                "secret name `{}` must not end with `_FILE`; the operator may add that suffix",
                self.name
            ));
        } else if RESERVED.contains(&self.name.as_str()) {
            problems.push(format!(
                "secret name `{}` is an instance setting and cannot be used by a source",
                self.name
            ));
        }
        match &self.placement {
            SecretPlacement::Header { name, prefix } => {
                let ok = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if !ok {
                    problems.push(format!(
                        "secret header `{name}` must be letters, digits, `-`, or `_`"
                    ));
                }
                if prefix
                    .as_ref()
                    .is_some_and(|p| p.chars().any(|c| c.is_control() || !c.is_ascii()))
                {
                    problems.push("secret prefix must be printable ASCII".to_string());
                }
            }
            SecretPlacement::Query { param } => {
                let ok = !param.is_empty()
                    && param
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
                if !ok {
                    problems.push(format!(
                        "secret query parameter `{param}` must be letters, digits, `-`, `_`, or `.`"
                    ));
                }
            }
        }
        problems
    }
}

impl TryFrom<RawSourceSecret> for SourceSecret {
    type Error = String;

    fn try_from(raw: RawSourceSecret) -> Result<Self, String> {
        let placement = match (raw.header, raw.query, raw.prefix) {
            (Some(name), None, prefix) => SecretPlacement::Header { name, prefix },
            (None, Some(param), None) => SecretPlacement::Query { param },
            (None, Some(_), Some(_)) => {
                return Err("secret `prefix` applies to `header` only".to_string());
            }
            (Some(_), Some(_), _) => {
                return Err("secret sets both `header` and `query`; choose one".to_string());
            }
            (None, None, _) => {
                return Err("secret must set `header` or `query`".to_string());
            }
        };
        let secret = Self {
            name: raw.name,
            required: raw.required,
            placement,
            hosts: raw.hosts,
        };
        match secret.validate().into_iter().next() {
            Some(problem) => Err(problem),
            None => Ok(secret),
        }
    }
}

impl From<SourceSecret> for RawSourceSecret {
    fn from(secret: SourceSecret) -> Self {
        let hosts = secret.hosts;
        let (header, query, prefix) = match secret.placement {
            SecretPlacement::Header { name, prefix } => (Some(name), None, prefix),
            SecretPlacement::Query { param } => (None, Some(param), None),
        };
        Self {
            name: secret.name,
            required: secret.required,
            header,
            query,
            prefix,
            hosts,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<SourceSecret, String> {
        toml::from_str::<SourceSecret>(text).map_err(|e| e.to_string())
    }

    #[test]
    fn a_header_secret_is_parsed_with_its_prefix() {
        let secret =
            parse("name = \"EXAMPLE_API_KEY\"\nheader = \"Authorization\"\nprefix = \"Bearer \"\n")
                .unwrap();
        assert_eq!(secret.name, "EXAMPLE_API_KEY");
        assert!(
            secret.required,
            "secrets are required unless said otherwise"
        );
        assert_eq!(
            secret.placement,
            SecretPlacement::Header {
                name: "Authorization".to_string(),
                prefix: Some("Bearer ".to_string())
            }
        );
    }

    #[test]
    fn a_secret_can_be_scoped_to_declared_hosts() {
        let secret =
            parse("name = \"A_KEY\"\nheader = \"x\"\nhosts = [\"api.example.com\"]\n").unwrap();
        let declared = [
            "api.example.com".to_string(),
            "files.example.com".to_string(),
        ];
        assert_eq!(secret.target_hosts(&declared), ["api.example.com"]);
        assert!(secret.validate_hosts(&declared).is_empty());
        assert_eq!(secret.validate_hosts(&declared[1..]).len(), 1);
        let unscoped = parse("name = \"A_KEY\"\nheader = \"x\"\n").unwrap();
        assert_eq!(unscoped.target_hosts(&declared), declared);
    }

    #[test]
    fn a_query_secret_can_be_optional() {
        let secret =
            parse("name = \"EXAMPLE_API_KEY\"\nrequired = false\nquery = \"key\"\n").unwrap();
        assert!(!secret.required);
        assert_eq!(
            secret.placement,
            SecretPlacement::Query {
                param: "key".to_string()
            }
        );
    }

    #[test]
    fn invalid_declarations_are_rejected() {
        let cases = [
            (
                "name = \"A_KEY\"\nheader = \"x\"\nquery = \"y\"\n",
                "choose one",
            ),
            ("name = \"A_KEY\"\n", "must set `header` or `query`"),
            (
                "name = \"A_KEY\"\nquery = \"k\"\nprefix = \"x\"\n",
                "header` only",
            ),
            ("name = \"a_key\"\nheader = \"x\"\n", "UPPER_SNAKE_CASE"),
            ("name = \"1_KEY\"\nheader = \"x\"\n", "UPPER_SNAKE_CASE"),
            ("name = \"A_KEY_FILE\"\nheader = \"x\"\n", "_FILE"),
            (
                "name = \"TELEGRAM_BOT_TOKEN\"\nheader = \"x\"\n",
                "instance setting",
            ),
            ("name = \"A_KEY\"\nheader = \"bad name\"\n", "secret header"),
            ("name = \"A_KEY\"\nquery = \"a&b\"\n", "query parameter"),
            (
                "name = \"A_KEY\"\nheader = \"x\"\nvalue = \"1\"\n",
                "unknown field",
            ),
        ];
        for (text, expected) in cases {
            let error = parse(text).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
