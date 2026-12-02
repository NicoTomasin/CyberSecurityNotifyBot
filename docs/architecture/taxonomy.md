# Taxonomy

The taxonomy is the curated, contributable catalog of everything a subscriber can watch by name:
technologies, products, vendors, and organizations. Each entity has aliases, keywords, and
mappings to standard identifiers (purl, CPE, domains), so that structured data can be matched
exactly and free text can be tagged deterministically, without an LLM.

## Entity kinds and identifiers

> Status: `Proposed`

| Kind | ID format | Examples | Typical mappings |
|---|---|---|---|
| Technology | `tech:<slug>` | `tech:node`, `tech:postgresql`, `tech:kubernetes` | purl ecosystems and package names, CPE products |
| Product | `product:<vendor-slug>/<product-slug>` | `product:fortinet/fortios`, `product:microsoft/exchange-server` | CPE `vendor:product`, purl |
| Vendor | `vendor:<slug>` | `vendor:fortinet`, `vendor:atlassian` | CPE vendor |
| Organization | `org:<slug>` or a [free-form](#free-form-organizations) `org:<domain or slug>` | `org:github`, `org:adobe.com`, `org:example` | domains, status page URL, breach provider names |

- IDs are lowercase ASCII, stable, and never reused. Renames keep the old slug as an alias.
- An entity MAY declare a parent (a product's vendor, a technology's ecosystem). Watching a vendor
  includes its products.
- One real-world company can be both a vendor and an organization (e.g. it publishes products and
  runs an online service); these are separate entities linked to each other.

## Free-form organizations

> Status: `Decided`

Organizations in breach, attack, and outage reports come from free text and responses, and cannot
all be in the taxonomy. An organization entity therefore has a deterministic free-form form that
needs no file: `org:<value>`, where the value is made from a domain or a name by one rule shared
by sources and subscribers.

- **Domain** (it contains a dot and no spaces; a URL is reduced to its host): lowercase, without
  `http(s)://`, `www.`, port, or path. `https://www.Adobe.com/x` becomes `org:adobe.com`.
- **Name** (anything else): lowercase ASCII words joined with `-`, with trailing corporate
  suffixes (`inc`, `llc`, `ltd`, `corp`, `gmbh`, `ag`, `plc`, ...) dropped when other words
  remain. `Adobe Inc.` becomes `org:adobe`; `Batten & Shaw, Inc.` becomes `org:batten-shaw`.
- The value is at most 100 characters of `a-z`, `0-9`, `-`, and `.`, and starts and ends with a
  letter or digit. Taxonomy organization slugs are a subset, so both kinds validate the same way.
- A source that knows both a domain and a name lists both as the event's organizations (the
  declarative `organization` field of a [`json-api` mapping](plugin-runtimes.md#json-mapping)
  takes several paths), so a subscriber watching `adobe.com` and one watching `Adobe` both match.
  The first one is also the breach's or incident's `organization`.
- A taxonomy organization file wins over the free-form form for the names and aliases it lists.
- A free-form organization is watched with `/watch org <name or domain>` or `/watch org:<id>`
  ([platforms.md](platforms.md#command-set)); it is shown by its value without the `org:` prefix.

## Entity files

> Status: `Proposed`

One TOML file per entity in `content/taxonomy/<kind>/<slug>.toml`, so pull requests are small and
conflicts are rare:

```toml
# content/taxonomy/products/fortinet/fortios.toml
id = "product:fortinet/fortios"
name = "FortiOS"
parent = "vendor:fortinet"
aliases = ["Fortinet FortiOS", "FortiGate OS"]
keywords = ["fortios", "fortigate"]

[mappings]
cpe = ["cpe:2.3:o:fortinet:fortios"]
```

A CPE mapping is `cpe:2.3:<part>:<vendor>` or `cpe:2.3:<part>:<vendor>:<product>`, compared field
by field and exactly (no wildcards inside names); a vendor entity uses `*` as the part
(`cpe = ["cpe:2.3:*:fortinet"]`) to cover every product of the vendor. The vendor and product
names are those of the official CPE dictionary.

```toml
# content/taxonomy/organizations/github.toml
id = "org:github"
name = "GitHub"
aliases = ["GitHub, Inc."]
keywords = ["github"]

[mappings]
domains = ["github.com"]
statuspage = "https://www.githubstatus.com"
```

## Tagging

> Status: `Decided`

- Structured data is mapped exactly: purl → technology/product, CPE → product/vendor, breach
  provider name or domain → organization ([free-form](#free-form-organizations) when the taxonomy
  has no file for it). A story whose `affected` components carry a CPE is tagged with the entities
  whose CPE mapping covers it, so a CPE-only vulnerability record reaches the watchers of its
  vendor or product. Only vendors and products in the taxonomy are tagged.
- A story tagged with a product is also tagged with the product's vendor (its `vendor:` parent),
  which is how watching a vendor includes its products.
- Free text (titles and summaries) is tagged by keyword matching over normalized text (multi-pattern
  matching, e.g. Aho-Corasick, with word boundaries). The result is deterministic for the same input
  and taxonomy version. It runs for every source, so news, research, and CERT items that carry no
  entities get them from their text; a name that is also a common word, or part of other names
  (Node.js, WordPress plugins, Apple, Google, Oracle), is not a keyword, or only a specific phrase
  of it is.
- Tagging is conservative: a false tag produces noise for every subscriber watching that entity.
  Ambiguous keywords (e.g. "Go", "Swift", "Rust", "Notion") MUST require qualifiers declared in the
  entity file (e.g. `requires_any = ["golang", "go module", "go1."]`) or be omitted.
- Tags added by the core are recorded separately from tags set by the source, so their accuracy can
  be measured.

## Contribution rules

> Status: `Proposed`

- Entity files are validated in CI against their JSON Schema (unique IDs, valid mappings, existing
  parents, no keyword collisions without qualifiers).
- Entries are factual: no marketing text, no descriptions beyond the name.
- Taxonomy changes reach instances through content bundles (see [content-registry.md](content-registry.md)).
