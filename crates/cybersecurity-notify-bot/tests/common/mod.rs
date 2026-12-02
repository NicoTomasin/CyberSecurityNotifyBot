// SPDX-License-Identifier: MIT

//! A test instance: the real conversation layer and core services on real SQLite with the real
//! migrations and the repository's content, with a controllable clock.

#![allow(clippy::unwrap_used, dead_code, unreachable_pub)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use cybersecurity_notify_bot_conversation::{
    About, Attachment, ChatKind, Conversation, I18n, Incoming, render_plain,
};
use cybersecurity_notify_bot_core::app::Core;
use cybersecurity_notify_bot_core::correlation::Correlator;
use cybersecurity_notify_bot_core::health::SourceEntry;
use cybersecurity_notify_bot_core::inventory::Parser;
use cybersecurity_notify_bot_core::ports::{Clock, Random};
use cybersecurity_notify_bot_core::scan::Mirror;
use cybersecurity_notify_bot_core::sources::{RawItem, Source};
use cybersecurity_notify_bot_core::subscribers::EndpointRef;
use cybersecurity_notify_bot_core::taxonomy::Taxonomy;
use cybersecurity_notify_bot_parser_bun::BunParser;
use cybersecurity_notify_bot_parser_cargo::CargoParser;
use cybersecurity_notify_bot_parser_dotnet::DotnetParser;
use cybersecurity_notify_bot_parser_go::GoParser;
use cybersecurity_notify_bot_parser_java::JavaParser;
use cybersecurity_notify_bot_parser_npm::NpmParser;
use cybersecurity_notify_bot_parser_php::PhpParser;
use cybersecurity_notify_bot_parser_pnpm::PnpmParser;
use cybersecurity_notify_bot_parser_python::PythonParser;
use cybersecurity_notify_bot_parser_ruby::RubyParser;
use cybersecurity_notify_bot_source_osv::OsvSource;
use cybersecurity_notify_bot_storage::{Database, OpenOptions};
use jiff::{SignedDuration, Timestamp};

pub struct TestClock(pub Mutex<Timestamp>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

/// Deterministic bytes, so generated codes differ but are reproducible.
pub struct CountingRandom(pub Mutex<u8>);

impl Random for CountingRandom {
    fn fill(&self, buf: &mut [u8]) {
        let mut next = self.0.lock().unwrap();
        for byte in buf {
            *byte = *next;
            *next = next.wrapping_add(7);
        }
    }
}

/// The built-in parsers, as the binary wires them.
pub fn parsers() -> Arc<[Arc<dyn Parser>]> {
    Arc::new([
        Arc::new(NpmParser) as Arc<dyn Parser>,
        Arc::new(PnpmParser),
        Arc::new(BunParser),
        Arc::new(PythonParser),
        Arc::new(CargoParser),
        Arc::new(GoParser),
        Arc::new(RubyParser),
        Arc::new(PhpParser),
        Arc::new(JavaParser),
        Arc::new(DotnetParser),
    ])
}

/// The taxonomy files of the repository's `content/` directory.
pub fn repository_taxonomy() -> Taxonomy {
    fn walk(dir: &Path, root: &Path, files: &mut Vec<(String, String)>) {
        for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                walk(&path, root, files);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                files.push((relative, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../content/taxonomy");
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    Taxonomy::load(&files).unwrap()
}

pub struct Instance {
    pub conversation: Conversation<Database>,
    pub database: Database,
    pub clock: Arc<TestClock>,
    temp_dir: tempfile::TempDir,
}

impl Instance {
    pub fn new() -> Self {
        Self::with_mirrors(Vec::new())
    }

    /// An instance whose enabled mirror sources are `mirrors`.
    pub fn with_mirrors(mirrors: Vec<Mirror>) -> Self {
        Self::with_sources(
            mirrors
                .into_iter()
                .map(|m| SourceEntry {
                    name: m.source.clone(),
                    id: m.source,
                    enabled: true,
                    mirror: true,
                    ecosystems: m.ecosystems,
                    missing_secret: None,
                })
                .collect(),
        )
    }

    /// An instance with these sources.
    pub fn with_sources(sources: Vec<SourceEntry>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let options = OpenOptions {
            path: dir.path().join("db.sqlite3"),
            backup_dir: dir.path().join("backups"),
            now: "2026-11-27T12:00:00Z".parse().unwrap(),
            readers: 2,
        };
        let database = Database::open(&options).unwrap().0;
        let clock = Arc::new(TestClock(Mutex::new(
            "2026-11-27T12:00:00Z".parse().unwrap(),
        )));
        let core = Core::new(
            database.clone(),
            Arc::new(repository_taxonomy()),
            clock.clone(),
            Arc::new(CountingRandom(Mutex::new(1))),
            parsers(),
            sources.into(),
        );
        let about = About {
            version: "0.0.0-test".to_string(),
            source_url: "https://example.org/source".to_string(),
        };
        Self {
            conversation: Conversation::new(core, I18n::load().unwrap(), about),
            database,
            clock,
            temp_dir: dir,
        }
    }

    /// The data directory of the instance.
    pub fn dir(&self) -> &Path {
        self.temp_dir.path()
    }

    pub async fn pairing_code(&self) -> String {
        self.conversation
            .subscribers()
            .ensure_pairing_code()
            .await
            .unwrap()
            .unwrap()
    }

    /// An instance where `alice` is the admin.
    pub async fn with_admin() -> Self {
        Self::new().paired().await
    }

    /// This instance after `alice` paired as its admin.
    pub async fn paired(self) -> Self {
        let code = self.pairing_code().await;
        self.send("alice", &format!("/start {code}")).await.unwrap();
        self
    }

    pub async fn send(&self, user: &str, text: &str) -> Option<String> {
        self.send_from(user, ChatKind::Private, text, None).await
    }

    pub async fn send_from(
        &self,
        address: &str,
        chat_kind: ChatKind,
        text: &str,
        language_hint: Option<&str>,
    ) -> Option<String> {
        let incoming = Incoming {
            endpoint: EndpointRef {
                platform: "test".to_string(),
                address: address.to_string(),
            },
            chat_kind,
            text: text.to_string(),
            language_hint: language_hint.map(str::to_string),
            attachment: None,
        };
        self.conversation
            .handle(&incoming)
            .await
            .map(|m| render_plain(&m))
    }

    /// Sends a file from a private chat and, when the bot asks what to add, answers "all".
    pub async fn upload(&self, user: &str, filename: &str, bytes: Vec<u8>) -> Option<String> {
        let reply = self.upload_raw(user, filename, bytes).await?;
        if reply.contains("/upload all") {
            return self.send(user, "/upload all").await;
        }
        Some(reply)
    }

    /// Sends a file from a private chat and returns the first reply.
    pub async fn upload_raw(&self, user: &str, filename: &str, bytes: Vec<u8>) -> Option<String> {
        let incoming = Incoming {
            endpoint: EndpointRef {
                platform: "test".to_string(),
                address: user.to_string(),
            },
            chat_kind: ChatKind::Private,
            text: String::new(),
            language_hint: None,
            attachment: Some(Attachment {
                filename: filename.to_string(),
                bytes,
            }),
        };
        self.conversation
            .handle(&incoming)
            .await
            .map(|m| render_plain(&m))
    }

    pub async fn invite(&self, admin: &str) -> String {
        let reply = self.send(admin, "/invite").await.unwrap();
        // "Invite code: XXXXXXXXXX" is the first line.
        reply
            .lines()
            .next()
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_string()
    }

    pub fn advance(&self, by: SignedDuration) {
        let mut now = self.clock.0.lock().unwrap();
        *now = now.checked_add(by).unwrap();
    }
}

/// Real OSV records affecting `npm-shrinkwrap-v2.json` (tests/fixtures/osv/README.md).
pub const OSV_FIXTURES: [&str; 3] = [
    "GHSA-fjxv-7rqg-78g4",
    "GHSA-jchw-25xp-jwwc",
    "GHSA-74fj-2j2h-c42q",
];

/// The npm parser's real `npm-shrinkwrap-v2.json` fixture (follow-redirects 1.14.9, form-data
/// 4.0.0, axios 0.27.2, and their dependencies).
pub fn shrinkwrap() -> Vec<u8> {
    let path = format!(
        "{}/../../plugins/parsers/npm/fixtures/npm-shrinkwrap-v2.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

impl Instance {
    /// Ingests the OSV record `tests/fixtures/osv/<id>.json`, normalized by the mirror `source`
    /// (`osv-crates-io`, `osv-pypi`, ...), as that mirror's backfill.
    pub async fn backfill_osv_record(&self, source: &str, id: &str) {
        let path = format!(
            "{}/tests/fixtures/osv/{id}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let data = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let event = cybersecurity_notify_bot_source_osv::normalize(source, &data).unwrap();
        let correlator = Correlator::new(
            self.database.clone(),
            Arc::new(repository_taxonomy()),
            self.clock.clone(),
            SignedDuration::from_mins(5),
        );
        correlator
            .ingest_events(true, true, vec![event], true)
            .await
            .unwrap();
    }

    /// Ingests [`OSV_FIXTURES`], normalized by the OSV source, as the OSV mirror's backfill.
    pub async fn backfill_osv_fixtures(&self) {
        let source = OsvSource::new().unwrap();
        let mut events = Vec::new();
        for id in OSV_FIXTURES {
            let path = format!(
                "{}/tests/fixtures/osv/{id}.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let data = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            let item = RawItem {
                id: id.to_string(),
                data,
            };
            events.push(source.normalize(&item).unwrap());
        }
        let correlator = Correlator::new(
            self.database.clone(),
            Arc::new(repository_taxonomy()),
            self.clock.clone(),
            SignedDuration::from_mins(5),
        );
        correlator
            .ingest_events(true, true, events, true)
            .await
            .unwrap();
    }
}
