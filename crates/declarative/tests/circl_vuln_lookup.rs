// SPDX-License-Identifier: MIT

//! The `circl-vuln-lookup-last` source against its recorded fixture, which mixes every record
//! shape of the endpoint (content/feeds/fixtures/circl-vuln-lookup-last/README.md).

#![allow(clippy::unwrap_used)]

use cybersecurity_notify_bot_core::sources::{RawItem, normalize_items};
use cybersecurity_notify_bot_declarative::FeedSource;
use cybersecurity_notify_bot_model::load_declarative_source;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../content/feeds");

#[test]
fn every_record_shape_of_the_endpoint_becomes_an_event() {
    let text = std::fs::read_to_string(format!("{ROOT}/circl-vuln-lookup-last.toml")).unwrap();
    let source =
        FeedSource::new(load_declarative_source("circl-vuln-lookup-last", &text).unwrap()).unwrap();
    let body = std::fs::read(format!(
        "{ROOT}/fixtures/circl-vuln-lookup-last/response-0.body"
    ))
    .unwrap();
    let records: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    let items: Vec<RawItem> = records
        .into_iter()
        .enumerate()
        .map(|(i, data)| RawItem {
            id: i.to_string(),
            data,
        })
        .collect();
    let (events, dropped) = normalize_items(&source, &items);
    assert_eq!(dropped, 0);
    let ids: Vec<&str> = events.iter().map(|e| e.source_item_id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "PYSEC-2025-19",
            "CVE-2026-101717",
            "MAL-2026-5582",
            "DHI-zsyc-3d2f-nvjw-53pp",
            "RHSA-2026:99956"
        ]
    );
    let csaf = &events[4];
    assert!(
        csaf.title.starts_with("Red Hat Security Advisory:"),
        "{}",
        csaf.title
    );
    assert_eq!(
        csaf.published_at.unwrap().to_string(),
        "2026-11-12T23:48:41Z"
    );
}
