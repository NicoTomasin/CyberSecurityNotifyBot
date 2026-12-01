// SPDX-License-Identifier: MIT

//! The `JSONPath` subset of declarative `json-api` sources
//! (docs/architecture/plugin-runtimes.md#json-mapping): `$`, `.name`, `['name']`, `[0]`, `[*]`,
//! and `.*`. No filters, slices, recursive descent, or functions, so evaluation is linear in the
//! document and cannot be made expensive by a content file.

use serde_json::Value;

/// Longest accepted path, in characters.
const MAX_PATH_CHARS: usize = 200;
/// Most segments in one path.
const MAX_SEGMENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Key(String),
    Index(usize),
    Wildcard,
}

/// A parsed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPath {
    segments: Vec<Segment>,
}

impl JsonPath {
    /// Parses a path, rejecting everything outside the supported subset.
    pub fn parse(path: &str) -> Result<Self, String> {
        let err = |why: &str| format!("JSONPath `{path}`: {why}");
        if path.chars().count() > MAX_PATH_CHARS {
            return Err(err("longer than 200 characters"));
        }
        let rest = path
            .strip_prefix('$')
            .ok_or_else(|| err("must start with `$`"))?;
        let chars: Vec<char> = rest.chars().collect();
        let mut segments = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '.' => {
                    i += 1;
                    if chars.get(i) == Some(&'*') {
                        segments.push(Segment::Wildcard);
                        i += 1;
                        continue;
                    }
                    let start = i;
                    while i < chars.len()
                        && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '-')
                    {
                        i += 1;
                    }
                    if start == i {
                        return Err(err("expected a name after `.`"));
                    }
                    segments.push(Segment::Key(chars[start..i].iter().collect()));
                }
                '[' => {
                    i += 1;
                    match chars.get(i) {
                        Some('*') => {
                            segments.push(Segment::Wildcard);
                            i += 1;
                        }
                        Some(&quote @ ('\'' | '"')) => {
                            i += 1;
                            let start = i;
                            while i < chars.len() && chars[i] != quote {
                                i += 1;
                            }
                            if i >= chars.len() || start == i {
                                return Err(err("unterminated or empty quoted name"));
                            }
                            segments.push(Segment::Key(chars[start..i].iter().collect()));
                            i += 1;
                        }
                        Some(c) if c.is_ascii_digit() => {
                            let start = i;
                            while i < chars.len() && chars[i].is_ascii_digit() {
                                i += 1;
                            }
                            let n: String = chars[start..i].iter().collect();
                            let n = n.parse().map_err(|_| err("index too large"))?;
                            segments.push(Segment::Index(n));
                        }
                        _ => return Err(err("expected `*`, an index, or a quoted name")),
                    }
                    if chars.get(i) != Some(&']') {
                        return Err(err("expected `]`"));
                    }
                    i += 1;
                }
                c => return Err(err(&format!("unexpected `{c}`"))),
            }
        }
        if segments.len() > MAX_SEGMENTS {
            return Err(err("more than 16 segments"));
        }
        Ok(Self { segments })
    }

    /// Every value the path selects in `root`, in document order.
    pub fn select<'a>(&self, root: &'a Value) -> Vec<&'a Value> {
        let mut current = vec![root];
        for segment in &self.segments {
            let mut next = Vec::new();
            for value in current {
                match (segment, value) {
                    (Segment::Key(k), Value::Object(map)) => next.extend(map.get(k)),
                    (Segment::Index(n), Value::Array(items)) => next.extend(items.get(*n)),
                    (Segment::Wildcard, Value::Array(items)) => next.extend(items),
                    (Segment::Wildcard, Value::Object(map)) => next.extend(map.values()),
                    _ => {}
                }
            }
            current = next;
        }
        current
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn select(path: &str, doc: &Value) -> Vec<Value> {
        JsonPath::parse(path)
            .unwrap()
            .select(doc)
            .into_iter()
            .cloned()
            .collect()
    }

    #[test]
    fn selects_keys_indexes_and_wildcards() {
        let doc = json!({"data": [{"id": 1, "tags": ["a", "b"]}, {"id": 2}], "x-y": {"k": true}});
        assert_eq!(select("$.data[*].id", &doc), [json!(1), json!(2)]);
        assert_eq!(select("$.data[0].tags[1]", &doc), [json!("b")]);
        assert_eq!(select("$['x-y'].k", &doc), [json!(true)]);
        assert_eq!(select("$.data[*].tags[*]", &doc), [json!("a"), json!("b")]);
        assert_eq!(select("$.data[5]", &doc), Vec::<Value>::new());
        assert_eq!(select("$.missing.deeper", &doc), Vec::<Value>::new());
        assert_eq!(select("$.x-y.*", &doc), [json!(true)]);
        assert_eq!(select("$", &json!([1])), [json!([1])]);
        assert_eq!(select("$[*]", &json!([1, 2])), [json!(1), json!(2)]);
    }

    #[test]
    fn rejects_everything_outside_the_subset() {
        let long = format!("$.{}", "a".repeat(201));
        let deep = format!("${}", ".a".repeat(17));
        for bad in [
            "a.b",
            "$.",
            "$..a",
            "$[?(@.a)]",
            "$[1:2]",
            "$[-1]",
            "$['a'",
            "$[]",
            "$.a b",
            "$['']",
            &long,
            &deep,
        ] {
            assert!(JsonPath::parse(bad).is_err(), "{bad}");
        }
    }
}
