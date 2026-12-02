// SPDX-License-Identifier: MIT

//! Tagging with the repository's taxonomy (docs/architecture/taxonomy.md#tagging) and watches
//! through the bot commands.

#![allow(clippy::unwrap_used)]

mod common;

use common::{Instance, repository_taxonomy};
use cybersecurity_notify_bot_model::{
    Affected, Component, Entities, EventKind, Identifiers, NormalizedEvent, Severity,
};

/// An event with a real advisory summary as title and its real affected npm packages.
fn advisory(title: &str, packages: &[&str]) -> NormalizedEvent {
    NormalizedEvent {
        schema_version: "1".to_string(),
        source: "osv".to_string(),
        source_item_id: "test".to_string(),
        url: None,
        title: title.to_string(),
        summary: None,
        published_at: None,
        updated_at: None,
        kind: EventKind::Vulnerability,
        identifiers: Identifiers::default(),
        links: Vec::new(),
        affected: packages
            .iter()
            .map(|p| Affected {
                component: Component {
                    purl: Some(format!("pkg:npm/{}", p.replace('@', "%40"))),
                    cpe: None,
                },
                ranges: Vec::new(),
                fixed: Vec::new(),
            })
            .collect(),
        entities: Entities::default(),
        severity: Severity::default(),
        breach: None,
        incident: None,
    }
}

#[test]
fn real_advisories_are_tagged_as_expected() {
    // Summaries and affected packages from the GitHub Advisory Database, retrieved 2026-11-27
    // (https://github.com/advisories/<ID>); Node.js title from the Node.js vulnerability feed.
    let taxonomy = repository_taxonomy();
    let mut crossenv = advisory("crossenv is malware", &["crossenv"]);
    // OSV details of GHSA-c2m4-w5hm-vqjw (api.osv.dev, retrieved 2026-11-27): the word "npm"
    // alone must not tag the npm CLI.
    crossenv.summary = Some(
        "The `crossenv` package is a piece of malware that steals environment variables and sends \n         them to attacker controlled locations. All versions have been unpublished from the npm \n         registry."
            .to_string(),
    );
    let cases: [(&str, NormalizedEvent, &[&str]); 7] = [
        ("GHSA-c2m4-w5hm-vqjw", crossenv, &[]),
        (
            "GHSA-c59q-g84q-2gj5",
            advisory(
                "pnpm: Virtual store linker path traversal via unvalidated depPath name in lockfileToDepGraph",
                &["pnpm"],
            ),
            &["tech:pnpm"],
        ),
        (
            "GHSA-93f3-23rq-pjfp",
            advisory(
                "npm CLI exposing sensitive information through logs",
                &["npm"],
            ),
            &["tech:npm"],
        ),
        (
            "GHSA-v9mx-4pqq-h232",
            advisory(
                "Bun has an Application-level Prototype Pollution vulnerability in the runtime native API for Glo",
                &["bun"],
            ),
            &["tech:bun"],
        ),
        (
            // `javascript:` URLs are a common advisory topic, not the JavaScript technology.
            "GHSA-6hgp-fmhr-mrg4",
            advisory(
                "Highcharts Grid: `javascript:` URL in credits.href runs script on click",
                &["@highcharts/dashboards", "@highcharts/grid-pro"],
            ),
            &[],
        ),
        (
            // A library written in TypeScript is not a TypeScript vulnerability.
            "GHSA-f897-62hf-6gxq",
            advisory(
                "MCP TypeScript SDK: HTTP server transports and handlers did not limit request body size or JSON-RPC batch length",
                &["@modelcontextprotocol/sdk", "@modelcontextprotocol/node"],
            ),
            &[],
        ),
        (
            "Node.js feed",
            advisory("Wednesday, November 11, 2026 Security Releases", &[]),
            &[],
        ),
    ];
    for (case, event, expected) in cases {
        let tags: Vec<String> = taxonomy.tag(&event).into_iter().collect();
        assert_eq!(tags, expected, "{case}");
    }
}

#[test]
fn entities_set_by_the_source_are_not_repeated_as_core_tags() {
    // taxonomy.md: tags added by the core are recorded separately from tags set by the source.
    let taxonomy = repository_taxonomy();
    let mut event = advisory("pnpm: path traversal", &["pnpm"]);
    event.entities.technologies = vec!["tech:pnpm".to_string()];
    assert!(taxonomy.tag(&event).is_empty());
}

/// The first line of a reply: the outcome, before the updated list.
async fn outcome(instance: &Instance, text: &str) -> String {
    let reply = instance.send("alice", text).await.unwrap();
    reply.lines().next().unwrap_or_default().to_string()
}

/// The watched list of `/watching`, without the hint and the buttons.
async fn watched(instance: &Instance) -> String {
    let reply = instance.send("alice", "/watching").await.unwrap();
    reply
        .lines()
        .take_while(|l| !l.starts_with("Tap ✕"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn watching_by_name_alias_or_id() {
    let instance = Instance::with_admin().await;
    assert_eq!(
        outcome(&instance, "/watch node.js").await,
        "You now watch Node.js."
    );
    assert_eq!(
        outcome(&instance, "/watch tech:pnpm").await,
        "You now watch pnpm."
    );
    assert_eq!(
        outcome(&instance, "/watch TS").await,
        "You now watch TypeScript."
    );
    assert_eq!(
        outcome(&instance, "/watch Node").await,
        "You already watch Node.js."
    );
    let unknown = instance.send("alice", "/watch cobol").await.unwrap();
    assert!(
        unknown.starts_with("“cobol” is not in the catalog."),
        "{unknown}"
    );
    assert_eq!(
        watched(&instance).await,
        "👀 You watch 3 things:\n• Node.js\n• pnpm\n• TypeScript"
    );
    assert_eq!(
        outcome(&instance, "/unwatch pnpm").await,
        "You no longer watch pnpm."
    );
    assert_eq!(
        outcome(&instance, "/unwatch pnpm").await,
        "You do not watch pnpm."
    );
}

#[tokio::test]
async fn derived_watches_never_replace_manual_ones() {
    let instance = Instance::with_admin().await;
    let watches = &instance.conversation.core().watches;
    let alice = instance.conversation.subscribers().list().await.unwrap()[0]
        .subscriber
        .id;
    instance.send("alice", "/watch npm").await.unwrap();
    watches
        .derive(alice, &["tech:npm".to_string(), "tech:node".to_string()])
        .await
        .unwrap();
    assert_eq!(
        watched(&instance).await,
        "👀 You watch 2 things:\n• Node.js · from your uploads\n• npm"
    );
    // Watching a derived entity makes it manual.
    instance.send("alice", "/watch node.js").await.unwrap();
    assert_eq!(
        watched(&instance).await,
        "👀 You watch 2 things:\n• Node.js\n• npm"
    );
}

#[tokio::test]
async fn the_catalog_is_paged_and_unknown_names_get_suggestions() {
    // platforms.md#conversation-layer: lists are paged; the catalog is never sent whole.
    let instance = Instance::with_admin().await;
    instance.send("alice", "/watch npm").await.unwrap();
    let catalog = instance.send("alice", "/watch").await.unwrap();
    assert!(catalog.contains("[➕ Bun] /watch tech:bun"), "{catalog}");
    assert!(
        !catalog.contains("➕ npm"),
        "watched entries are left out: {catalog}"
    );
    let watching = instance.send("alice", "/watching").await.unwrap();
    assert!(watching.contains("[✕ npm] /unwatch tech:npm"), "{watching}");
    assert!(watching.contains("[➕ Watch more] /watch"), "{watching}");
    let unknown = instance.send("alice", "/watch type").await.unwrap();
    assert!(
        unknown.starts_with("“type” is not in the catalog. Did you mean:"),
        "{unknown}"
    );
    assert!(
        unknown.contains("[➕ TypeScript] /watch tech:typescript"),
        "{unknown}"
    );
    assert!(!unknown.contains("Bun"), "only similar names: {unknown}");
}

#[test]
fn cpe_components_and_vendor_keywords_use_the_repository_taxonomy() {
    // taxonomy.md#tagging: CPE → product and vendor, from the CPE dictionary names in the files.
    let taxonomy = repository_taxonomy();
    let mut event = advisory("Heap overflow in the SSL VPN daemon", &[]);
    event.affected = vec![Affected {
        component: Component {
            purl: None,
            cpe: Some("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*".to_string()),
        },
        ranges: Vec::new(),
        fixed: Vec::new(),
    }];
    let tags: Vec<String> = taxonomy.tag(&event).into_iter().collect();
    assert_eq!(tags, ["product:fortinet/fortios", "vendor:fortinet"]);
    // Vendors without a product entry are tagged by CPE vendor alone.
    event.affected[0].component.cpe =
        Some("cpe:2.3:a:splunk:splunk_enterprise:*:*:*:*:*:*:*:*".to_string());
    let tags: Vec<String> = taxonomy.tag(&event).into_iter().collect();
    assert_eq!(tags, ["vendor:splunk"]);
    // News text: whole-word vendor names tag; ambiguous names do not.
    let news = |title: &str| {
        let mut event = advisory(title, &[]);
        event.kind = EventKind::News;
        taxonomy.tag(&event).into_iter().collect::<Vec<String>>()
    };
    assert_eq!(
        news("Fortinet patches a FortiOS flaw"),
        ["product:fortinet/fortios", "vendor:fortinet"]
    );
    assert_eq!(
        news("WordPress core 6.9.1 ships security fixes"),
        ["tech:wordpress"]
    );
    assert!(news("An apple a day and an oracle of doom").is_empty());
    assert!(news("Plugin flaw lets WordPress sites be taken over").is_empty());
}

#[tokio::test]
async fn vendors_products_and_organizations_are_watched_by_name() {
    let instance = Instance::with_admin().await;
    assert_eq!(
        outcome(&instance, "/watch fortinet").await,
        "You now watch Fortinet."
    );
    assert_eq!(
        outcome(&instance, "/watch FortiOS").await,
        "You now watch FortiOS."
    );
    assert_eq!(
        outcome(&instance, "/watch Cisco Systems").await,
        "You now watch Cisco."
    );
    // `org <name or domain>` watches a free-form organization; a domain and a name are
    // different entities, and corporate suffixes do not matter.
    assert_eq!(
        outcome(&instance, "/watch org adobe.com").await,
        "You now watch adobe.com."
    );
    assert_eq!(
        outcome(&instance, "/watch org Adobe Inc").await,
        "You now watch Adobe Inc."
    );
    assert_eq!(
        outcome(&instance, "/watch org:adobe.com").await,
        "You already watch adobe.com."
    );
    assert_eq!(
        outcome(&instance, "/watch org WWW.Adobe.com").await,
        "You already watch WWW.Adobe.com."
    );
    assert_eq!(
        watched(&instance).await,
        "👀 You watch 5 things:\n• 🏢 adobe\n• 🏢 adobe.com\n• FortiOS\n• Cisco\n• Fortinet"
    );
    assert_eq!(
        outcome(&instance, "/unwatch org adobe.com").await,
        "You no longer watch adobe.com."
    );
    assert_eq!(
        outcome(&instance, "/unwatch org:adobe").await,
        "You no longer watch adobe."
    );
    assert_eq!(
        outcome(&instance, "/unwatch fortinet").await,
        "You no longer watch Fortinet."
    );
    let watching = instance.send("alice", "/watching").await.unwrap();
    assert!(
        watching.contains("[✕ FortiOS] /unwatch product:fortinet/fortios"),
        "{watching}"
    );
}

#[tokio::test]
async fn unknown_names_offer_to_watch_them_as_organizations() {
    let instance = Instance::with_admin().await;
    let unknown = instance.send("alice", "/watch Acme Corp").await.unwrap();
    assert!(
        unknown.starts_with(
            "“Acme Corp” is not in the catalog. If it is a company or service, send \
             /watch org <name or domain>."
        ),
        "{unknown}"
    );
    assert!(
        unknown.contains("[🏢 Watch “Acme Corp” as an organization] /watch org Acme Corp"),
        "{unknown}"
    );
    assert_eq!(
        outcome(&instance, "/watch org Acme Corp").await,
        "You now watch Acme Corp."
    );
    // The same in Spanish.
    instance.send("alice", "/language es").await.unwrap();
    let unknown = instance.send("alice", "/watch Globex").await.unwrap();
    assert!(
        unknown.contains("[🏢 Seguir “Globex” como organización] /watch org Globex"),
        "{unknown}"
    );
    let rules = instance.send("alice", "/rules").await.unwrap();
    assert!(
        rules.contains("Noticias de algo que seguís: siempre"),
        "{rules}"
    );
}
