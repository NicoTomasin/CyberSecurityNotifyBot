// SPDX-License-Identifier: MIT

//! The OSV mirrors of the other ecosystems against real records (each plugin's
//! `fixtures/README.md`). Expected values were read by hand from the records.

#![allow(clippy::unwrap_used)]

use std::sync::Mutex;

use cybersecurity_notify_bot_core::ports::{HttpError, HttpRequest, HttpResponse};
use cybersecurity_notify_bot_core::sources::{
    BoxFuture, Download, RawItem, Source, SourceHttp, SourceState, normalize_items,
};
use cybersecurity_notify_bot_model::{EventKind, NormalizedEvent, RangeEvent, validate_purl};
use cybersecurity_notify_bot_source_osv::OsvSource;

const BUCKET: &str = "https://osv-vulnerabilities.storage.googleapis.com";

/// One mirrored ecosystem and what is known about its fixtures.
struct Case {
    id: &'static str,
    folder: &'static str,
    purl_type: &'static str,
    /// Record IDs of the fixtures, newest first.
    records: [&'static str; 3],
}

const CASES: [Case; 7] = [
    Case {
        id: "osv-pypi",
        folder: "PyPI",
        purl_type: "pypi",
        records: [
            "PYSEC-2026-2946",
            "GHSA-2vj2-hwgx-6f23",
            "GHSA-8xwq-xv2x-853r",
        ],
    },
    Case {
        id: "osv-crates-io",
        folder: "crates.io",
        purl_type: "cargo",
        records: [
            "RUSTSEC-2026-0625",
            "GHSA-qh76-45cr-8xrc",
            "RUSTSEC-2026-0624",
        ],
    },
    Case {
        id: "osv-go",
        folder: "Go",
        purl_type: "golang",
        records: ["GO-2026-6608", "GO-2026-6607", "GO-2026-6611"],
    },
    Case {
        id: "osv-rubygems",
        folder: "RubyGems",
        purl_type: "gem",
        records: [
            "GHSA-3m6g-2423-7cp3",
            "GHSA-frgf-8jr5-j2jv",
            "MAL-2026-20686",
        ],
    },
    Case {
        id: "osv-packagist",
        folder: "Packagist",
        purl_type: "composer",
        records: [
            "GHSA-3q6c-wfxw-7hj6",
            "DRUPAL-CORE-2026-019",
            "GHSA-cp55-wmv6-wxpp",
        ],
    },
    Case {
        id: "osv-maven",
        folder: "Maven",
        purl_type: "maven",
        records: [
            "GHSA-crf3-v9rr-v7hj",
            "GHSA-2rgg-r783-mrx4",
            "GHSA-p83c-4wj9-p6w9",
        ],
    },
    Case {
        id: "osv-nuget",
        folder: "NuGet",
        purl_type: "nuget",
        records: [
            "GHSA-5v8v-66v8-mwm7",
            "GHSA-x6w4-f264-3vvr",
            "GHSA-p32v-8v8j-j534",
        ],
    },
];

/// Serves one plugin's fixtures by URL and records the requested URLs.
struct Fixtures {
    dir: String,
    folder: &'static str,
    requested: Mutex<Vec<String>>,
}

impl Fixtures {
    fn new(case: &Case) -> Self {
        Self {
            dir: format!("{}/../{}/fixtures", env!("CARGO_MANIFEST_DIR"), case.id),
            folder: case.folder,
            requested: Mutex::new(Vec::new()),
        }
    }

    fn path(&self, url: &str) -> Result<String, HttpError> {
        self.requested.lock().unwrap().push(url.to_string());
        let name = url
            .strip_prefix(&format!("{BUCKET}/{}/", self.folder))
            .ok_or_else(|| HttpError::Refused(format!("no fixture for {url}")))?;
        let file = match name {
            "all.zip" | "modified_id.csv" => name.to_string(),
            record => format!("entries/{record}"),
        };
        Ok(format!("{}/{file}", self.dir))
    }
}

impl SourceHttp for Fixtures {
    fn get(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move {
            let body = std::fs::read(self.path(&request.url)?).unwrap();
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            })
        })
    }

    fn download(&self, request: HttpRequest, _: u64) -> BoxFuture<'_, Result<Download, HttpError>> {
        Box::pin(async move {
            let file = std::fs::File::open(self.path(&request.url)?).unwrap();
            let len = file.metadata().unwrap().len();
            let headers = vec![(
                "last-modified".to_string(),
                "Tue, 01 Dec 2026 12:00:00 GMT".to_string(),
            )];
            Ok(Download {
                status: 200,
                headers,
                file,
                len,
            })
        })
    }
}

async fn bulk(case: &Case) -> (Vec<NormalizedEvent>, SourceState) {
    let source = OsvSource::for_id(case.id).unwrap();
    let http = Fixtures::new(case);
    let mut state = SourceState::new();
    let output = source.fetch(&http, &mut state).await.unwrap();
    assert!(output.withdrawn.is_empty());
    let items: Vec<RawItem> = output.batches.flat_map(Result::unwrap).collect();
    let (events, dropped) = normalize_items(&source, &items);
    assert_eq!(dropped, 0, "{}", case.id);
    (events, state)
}

fn event<'a>(events: &'a [NormalizedEvent], id: &str) -> &'a NormalizedEvent {
    events.iter().find(|e| e.source_item_id == id).unwrap()
}

#[tokio::test]
async fn the_bulk_synchronization_of_each_ecosystem_yields_its_records_with_its_purls() {
    for case in &CASES {
        let (events, state) = bulk(case).await;
        let mut ids: Vec<&str> = events.iter().map(|e| e.source_item_id.as_str()).collect();
        let mut expected = case.records.to_vec();
        ids.sort_unstable();
        expected.sort_unstable();
        assert_eq!(ids, expected, "{}", case.id);
        let prefix = format!("pkg:{}/", case.purl_type);
        for event in &events {
            assert_eq!(event.source, case.id);
            assert!(!event.affected.is_empty(), "{}", event.source_item_id);
            for affected in &event.affected {
                let purl = affected.component.purl.as_deref().unwrap();
                assert!(
                    purl.starts_with(&prefix),
                    "{purl} is not {}",
                    case.purl_type
                );
                assert_eq!(validate_purl(purl), Ok(()), "{purl}");
                // The ranges are stored as OSV states them, whatever the ecosystem's ordering.
                assert!(!affected.ranges.is_empty(), "{purl}");
            }
        }
        assert_eq!(
            state.get("cursor").map(String::as_str),
            Some("2026-12-01T12:00:00Z"),
            "{}",
            case.id
        );
    }
}

#[tokio::test]
async fn purls_equal_the_ones_osv_states_in_its_records() {
    for case in &CASES {
        let (events, _) = bulk(case).await;
        for event in &events {
            let text = std::fs::read_to_string(format!(
                "{}/../{}/fixtures/entries/{}.json",
                env!("CARGO_MANIFEST_DIR"),
                case.id,
                event.source_item_id
            ))
            .unwrap();
            let record: serde_json::Value = serde_json::from_str(&text).unwrap();
            let stated: Vec<&str> = record["affected"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|a| a["package"]["ecosystem"] == case.folder)
                .filter_map(|a| a["package"]["purl"].as_str())
                .collect();
            let ours: Vec<&str> = event
                .affected
                .iter()
                .filter_map(|a| a.component.purl.as_deref())
                .collect();
            assert_eq!(ours, stated, "{}", event.source_item_id);
        }
    }
}

#[tokio::test]
async fn incremental_runs_read_the_ecosystems_own_index_and_records() {
    for case in &CASES {
        let source = OsvSource::for_id(case.id).unwrap();
        let http = Fixtures::new(case);
        let mut state = SourceState::new();
        // Before every fixture record was modified.
        state.insert("cursor".to_string(), "2026-01-01T00:00:00Z".to_string());
        let output = source.fetch(&http, &mut state).await.unwrap();
        let ids: Vec<String> = output
            .batches
            .flat_map(Result::unwrap)
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, case.records, "{}", case.id);
        let requested = http.requested.lock().unwrap().clone();
        let folder = format!("{BUCKET}/{}/", case.folder);
        assert!(
            requested.iter().all(|u| u.starts_with(&folder)),
            "{requested:?}"
        );
        assert!(requested.iter().all(|u| !u.ends_with("all.zip")));
    }
}

#[tokio::test]
async fn records_are_normalized_as_read_by_hand() {
    let find = |id: &str| CASES.iter().find(|c| c.id == id).unwrap();

    let (events, _) = bulk(find("osv-crates-io")).await;
    let rustsec = event(&events, "RUSTSEC-2026-0625");
    assert_eq!(rustsec.identifiers.osv, ["RUSTSEC-2026-0625"]);
    assert_eq!(rustsec.affected.len(), 1);
    assert_eq!(
        rustsec.affected[0].component.purl.as_deref(),
        Some("pkg:cargo/libcrux-ecdsa")
    );
    assert_eq!(rustsec.affected[0].fixed, ["0.0.10"]);
    assert_eq!(
        rustsec.affected[0].ranges[0].events,
        [
            RangeEvent::Introduced("0.0.0-0".to_string()),
            RangeEvent::Fixed("0.0.10".to_string())
        ]
    );

    // The Go standard library is a package named `stdlib`; one record has an entry per branch.
    let (events, _) = bulk(find("osv-go")).await;
    let go = event(&events, "GO-2026-6611");
    let purls: Vec<&str> = go
        .affected
        .iter()
        .filter_map(|a| a.component.purl.as_deref())
        .collect();
    assert_eq!(
        purls,
        [
            "pkg:golang/stdlib",
            "pkg:golang/stdlib",
            "pkg:golang/golang.org/x/net"
        ]
    );
    assert_eq!(go.affected[0].fixed, ["1.26.9"]);
    assert_eq!(go.affected[1].fixed, ["1.27.2"]);

    let (events, _) = bulk(find("osv-maven")).await;
    let maven = event(&events, "GHSA-crf3-v9rr-v7hj");
    assert_eq!(
        maven.affected[0].component.purl.as_deref(),
        Some("pkg:maven/com.alibaba/fastjson")
    );
    assert_eq!(maven.affected[0].fixed, ["1.2.84"]);

    let (events, _) = bulk(find("osv-packagist")).await;
    let drupal = event(&events, "DRUPAL-CORE-2026-019");
    assert_eq!(
        drupal.affected[0].component.purl.as_deref(),
        Some("pkg:composer/drupal/core")
    );
    assert_eq!(drupal.affected[0].fixed, ["10.6.23", "11.3.23", "11.4.14"]);

    let (events, _) = bulk(find("osv-rubygems")).await;
    let gem = event(&events, "MAL-2026-20686");
    assert_eq!(gem.kind, EventKind::MaliciousPackage);
    assert_eq!(
        gem.affected[0].component.purl.as_deref(),
        Some("pkg:gem/git_credential_manager")
    );

    // NuGet names keep their case.
    let (events, _) = bulk(find("osv-nuget")).await;
    let nuget = event(&events, "GHSA-x6w4-f264-3vvr");
    assert_eq!(
        nuget.affected[0].component.purl.as_deref(),
        Some("pkg:nuget/Refitter")
    );
    assert_eq!(nuget.affected[0].fixed, ["2.1.1"]);

    // A record of several ecosystems keeps only the ones of the mirror: this PyPI mirror drops
    // the npm package of the same advisory.
    let (events, _) = bulk(find("osv-pypi")).await;
    let pypi = event(&events, "GHSA-2vj2-hwgx-6f23");
    assert!(
        pypi.affected
            .iter()
            .all(|a| a.component.purl.as_deref() == Some("pkg:pypi/codebase-memory-mcp"))
    );
}

#[test]
fn a_record_of_another_ecosystem_is_not_part_of_the_mirror() {
    let record = serde_json::json!({
        "id": "GHSA-xxxx-xxxx-xxxx",
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}]
    });
    let error = cybersecurity_notify_bot_source_osv::normalize("osv-pypi", &record).unwrap_err();
    assert!(error.contains("no PyPI package"), "{error}");
    assert!(cybersecurity_notify_bot_source_osv::normalize("osv", &record).is_ok());
}

#[test]
fn a_maven_name_without_a_group_is_not_a_package() {
    let record = serde_json::json!({
        "id": "GHSA-xxxx-xxxx-xxxx",
        "affected": [{"package": {"ecosystem": "Maven", "name": "fastjson"}}]
    });
    assert!(cybersecurity_notify_bot_source_osv::normalize("osv-maven", &record).is_err());
}

#[test]
fn explicit_version_lists_of_other_ecosystems_are_ecosystem_ranges() {
    use cybersecurity_notify_bot_model::RangeType;
    let record = serde_json::json!({
        "id": "PYSEC-0000-0",
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "Example_Pkg"},
            "versions": ["1.0", "1.1"]
        }]
    });
    let event = cybersecurity_notify_bot_source_osv::normalize("osv-pypi", &record).unwrap();
    let affected = &event.affected[0];
    assert_eq!(
        affected.component.purl.as_deref(),
        Some("pkg:pypi/example-pkg")
    );
    assert_eq!(affected.ranges.len(), 2);
    assert!(
        affected
            .ranges
            .iter()
            .all(|r| r.kind == RangeType::Ecosystem)
    );
    assert_eq!(
        affected.ranges[1].events,
        [
            RangeEvent::Introduced("1.1".to_string()),
            RangeEvent::LastAffected("1.1".to_string())
        ]
    );
}

#[test]
fn aliases_lose_stray_punctuation_and_malformed_ones_are_left_out() {
    let record = serde_json::json!({
        "id": "PYSEC-2026-1",
        "aliases": [
            "GHSA-jf66-3q76-h5p5,", " CVE-2026-12345; ", "GHSA-bad,", "CVE-26-1", ".", "OSV-2026-7."
        ],
        "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}}]
    });
    let event = cybersecurity_notify_bot_source_osv::normalize("osv-pypi", &record).unwrap();
    event.validate().unwrap();
    assert_eq!(event.identifiers.ghsa, ["GHSA-jf66-3q76-h5p5"]);
    assert_eq!(event.identifiers.cve, ["CVE-2026-12345"]);
    assert_eq!(event.identifiers.osv, ["PYSEC-2026-1", "OSV-2026-7"]);
}

#[tokio::test]
async fn records_of_other_ecosystems_are_skipped_without_being_dropped() {
    use std::io::Write as _;
    let dir = std::env::temp_dir().join(format!("osv-foreign-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    let write_zip = |records: &[(&str, &str)]| {
        let mut zip = zip::ZipWriter::new(std::fs::File::create(dir.join("all.zip")).unwrap());
        for (id, ecosystem) in records {
            zip.start_file(
                format!("{id}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            let record = serde_json::json!({
                "id": id,
                "affected": [{"package": {"ecosystem": ecosystem, "name": "acme/pkg"}}]
            });
            zip.write_all(record.to_string().as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    };
    write_zip(&[
        ("GHSA-aaaa-bbbb-cccc", "Packagist"),
        ("DRUPAL-CONTRIB-2017-082", "Drupal"),
    ]);
    std::fs::write(dir.join("modified_id.csv"), "").unwrap();
    let case = &CASES[4];
    let source = OsvSource::for_id(case.id).unwrap();
    let http = Fixtures {
        dir: dir.to_string_lossy().into_owned(),
        folder: case.folder,
        requested: Mutex::new(Vec::new()),
    };
    let mut state = SourceState::new();
    let output = source.fetch(&http, &mut state).await.unwrap();
    let items: Vec<RawItem> = output.batches.flat_map(Result::unwrap).collect();
    let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["GHSA-aaaa-bbbb-cccc"]);
    std::fs::remove_dir_all(&dir).unwrap();
}
