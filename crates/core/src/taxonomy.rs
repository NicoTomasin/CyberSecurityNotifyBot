// SPDX-License-Identifier: MIT

//! The taxonomy and deterministic tagging (docs/architecture/taxonomy.md#tagging).

use std::collections::BTreeSet;

use cybersecurity_notify_bot_model::{
    NormalizedEvent, TaxonomyEntity, cpe_matches, load_taxonomy, normalize_text,
};

/// The loaded taxonomy.
#[derive(Debug, Clone, Default)]
pub struct Taxonomy {
    entities: Vec<TaxonomyEntity>,
}

impl Taxonomy {
    /// Loads taxonomy files, given as paths relative to `content/taxonomy/` and their text.
    pub fn load(files: &[(String, String)]) -> Result<Self, Vec<String>> {
        Ok(Self {
            entities: load_taxonomy(files)?,
        })
    }

    /// Every entity, sorted by ID.
    pub fn entities(&self) -> impl Iterator<Item = &TaxonomyEntity> {
        self.entities.iter()
    }

    /// The entity with this ID.
    pub fn get(&self, id: &str) -> Option<&TaxonomyEntity> {
        self.entities.iter().find(|e| e.id == id)
    }

    /// The entity a subscriber means: an ID, the name, or an alias, in any letter case.
    pub fn resolve(&self, query: &str) -> Option<&TaxonomyEntity> {
        let query = query.trim().to_lowercase();
        self.entities.iter().find(|e| {
            e.id == query
                || e.name.to_lowercase() == query
                || e.aliases.iter().any(|a| a.to_lowercase() == query)
        })
    }

    /// Entities mapped exactly to a purl (without version).
    pub fn entities_for_purl(&self, purl: &str) -> impl Iterator<Item = &str> {
        self.entities
            .iter()
            .filter(move |e| e.mappings.purl.iter().any(|p| p == purl))
            .map(|e| e.id.as_str())
    }

    /// Entities mapped to a CPE 2.3 string: a mapping covers a CPE whose vendor (and product,
    /// when the mapping names one) it names.
    pub fn entities_for_cpe(&self, cpe: &str) -> impl Iterator<Item = &str> {
        self.entities
            .iter()
            .filter(move |e| e.mappings.cpe.iter().any(|m| cpe_matches(m, cpe)))
            .map(|e| e.id.as_str())
    }

    /// Entities the core adds to an event: exact purl and CPE mappings of its affected
    /// components, keyword matches in its title and summary, and the vendor of every product it
    /// is tagged with (watching a vendor includes its products). Deterministic for the same
    /// input and taxonomy. Entities the source already set are not repeated.
    pub fn tag(&self, event: &NormalizedEvent) -> BTreeSet<String> {
        let mut tags = BTreeSet::new();
        for affected in &event.affected {
            if let Some(purl) = &affected.component.purl {
                tags.extend(self.entities_for_purl(purl).map(str::to_string));
            }
            if let Some(cpe) = &affected.component.cpe {
                tags.extend(self.entities_for_cpe(cpe).map(str::to_string));
            }
        }
        let text = normalize_text(&format!(
            "{} {}",
            event.title,
            event.summary.as_deref().unwrap_or_default()
        ));
        for entity in &self.entities {
            let keyword_found = entity.keywords.iter().any(|k| contains_word(&text, k));
            let qualified = entity.requires_any.is_empty()
                || entity.requires_any.iter().any(|q| contains_word(&text, q));
            if keyword_found && qualified {
                tags.insert(entity.id.clone());
            }
        }
        let vendors: Vec<String> = tags
            .iter()
            .map(String::as_str)
            .chain(event.entities.iter())
            .filter(|id| id.starts_with("product:"))
            .filter_map(|id| self.get(id)?.parent.clone())
            .filter(|parent| parent.starts_with("vendor:"))
            .collect();
        tags.extend(vendors);
        for own in event.entities.iter() {
            tags.remove(own);
        }
        tags
    }
}

/// Whether `needle` occurs in `text` with word boundaries (no letter or digit on either side).
fn contains_word(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    text.match_indices(needle).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + needle.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_keywords_need_a_qualifier() {
        // taxonomy.md#tagging: the documented `go` example; synthetic entity and texts.
        let files = [(
            "technologies/go.toml".to_string(),
            "id = \"tech:go\"
name = \"Go\"
keywords = [\"go\"]
requires_any = [\"golang\", \"go module\"]
"
            .to_string(),
        )];
        let taxonomy = Taxonomy::load(&files).unwrap();
        let event = |title: &str| {
            let mut value: NormalizedEvent = serde_json::from_value(serde_json::json!({
                "schema_version": "1", "source": "s", "source_item_id": "1",
                "title": title, "kind": "news"
            }))
            .unwrap();
            value.summary = None;
            value
        };
        assert!(taxonomy.tag(&event("Time to go: upgrade now")).is_empty());
        assert_eq!(
            taxonomy
                .tag(&event("Go module proxy flaw in golang tooling"))
                .len(),
            1
        );
    }

    fn event_with_cpe(title: &str, cpe: Option<&str>) -> NormalizedEvent {
        let mut value: NormalizedEvent = serde_json::from_value(serde_json::json!({
            "schema_version": "1", "source": "s", "source_item_id": "1",
            "title": title, "kind": "vulnerability"
        }))
        .unwrap();
        if let Some(cpe) = cpe {
            value.affected = vec![cybersecurity_notify_bot_model::Affected {
                component: cybersecurity_notify_bot_model::Component {
                    purl: None,
                    cpe: Some(cpe.to_string()),
                },
                ranges: Vec::new(),
                fixed: Vec::new(),
            }];
        }
        value
    }

    fn vendor_taxonomy() -> Taxonomy {
        let files = [
            (
                "vendors/fortinet.toml".to_string(),
                "id = \"vendor:fortinet\"
name = \"Fortinet\"
keywords = [\"fortinet\"]
[mappings]
cpe = [\"cpe:2.3:*:fortinet\"]
"
                .to_string(),
            ),
            (
                "products/fortinet/fortios.toml".to_string(),
                "id = \"product:fortinet/fortios\"
name = \"FortiOS\"
parent = \"vendor:fortinet\"
keywords = [\"fortios\"]
[mappings]
cpe = [\"cpe:2.3:o:fortinet:fortios\"]
"
                .to_string(),
            ),
        ];
        Taxonomy::load(&files).unwrap()
    }

    #[test]
    fn cpe_components_map_to_their_vendor_and_product() {
        // taxonomy.md#tagging: CPE → product/vendor; a product's vendor is tagged with it.
        let taxonomy = vendor_taxonomy();
        let tags = |cpe: &str| -> Vec<String> {
            taxonomy
                .tag(&event_with_cpe("Advisory", Some(cpe)))
                .into_iter()
                .collect()
        };
        assert_eq!(
            tags("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
            ["product:fortinet/fortios", "vendor:fortinet"]
        );
        // A product the taxonomy does not know still tags its vendor.
        assert_eq!(
            tags("cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*"),
            ["vendor:fortinet"]
        );
        // Other vendors, and vendors that merely share a prefix, are not tagged.
        assert!(tags("cpe:2.3:a:fortinetx:thing:*:*:*:*:*:*:*:*").is_empty());
        assert!(tags("cpe:2.3:a:cisco:ios:*:*:*:*:*:*:*:*").is_empty());
    }

    #[test]
    fn a_product_tagged_by_keyword_or_by_the_source_tags_its_vendor() {
        let taxonomy = vendor_taxonomy();
        let tagged = taxonomy.tag(&event_with_cpe("FortiOS heap overflow", None));
        assert_eq!(
            tagged.into_iter().collect::<Vec<_>>(),
            ["product:fortinet/fortios", "vendor:fortinet"]
        );
        let mut from_source = event_with_cpe("Advisory", None);
        from_source.entities.products = vec!["product:fortinet/fortios".to_string()];
        assert_eq!(
            taxonomy.tag(&from_source).into_iter().collect::<Vec<_>>(),
            ["vendor:fortinet"]
        );
    }

    #[test]
    fn keywords_match_whole_words_only() {
        assert!(contains_word("pnpm: path traversal", "pnpm"));
        assert!(contains_word("issue in npm cli logs", "npm cli"));
        assert!(!contains_word("npmcli logs", "npm cli"));
        assert!(!contains_word("xpnpm tool", "pnpm"));
        assert!(!contains_word("pnpm2 tool", "pnpm"));
    }
}
