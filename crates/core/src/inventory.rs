// SPDX-License-Identifier: MIT

//! Inventory: the parser contract, the upload flow, and manual entries
//! (docs/architecture/inventory.md, docs/architecture/plugins.md#parsers).
//!
//! Uploaded files are parsed in memory and discarded; only flat component and version pairs are
//! stored, with no grouping per upload (docs/architecture/inventory.md#privacy).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;

use crate::ports::{Clock, StoreError};
use crate::scan::{Mirror, ScanStore, syncing_ecosystems, waits};
use crate::sources::SourceStateStore;
use crate::subscribers::SubscriberId;
use crate::taxonomy::Taxonomy;
use crate::watches::{WatchStore, Watches};

/// Largest accepted upload.
pub const MAX_UPLOAD_BYTES: usize = 20 * 1024 * 1024;
/// Most components one upload may produce.
pub const MAX_COMPONENTS: usize = 100_000;
/// Longest a parser may run.
pub const PARSE_TIMEOUT: Duration = Duration::from_secs(10);

/// A component found in a file: a purl without version, and the exact version when the file
/// gives one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ParsedComponent {
    /// Package URL without version.
    pub purl: String,
    /// Exact version; `None` when the file gives only a range.
    pub version: Option<String>,
}

/// What a parser extracts from a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Components, possibly with duplicates.
    pub components: Vec<ParsedComponent>,
    /// Technologies the file shows (`tech:npm` for an npm lock file).
    pub technologies: Vec<String>,
    /// Purls (without version) of the project's direct dependencies, when the file tells them
    /// apart from transitive ones; empty when it does not.
    pub direct: Vec<String>,
}

/// Why a parser could not read a file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The file is not valid for its format. The message never quotes file content.
    #[error("malformed file: {0}")]
    Malformed(String),
    /// Bun's binary lockfile, which is not parsed (docs/architecture/inventory.md).
    #[error("binary Bun lockfile")]
    BunBinaryLockfile,
}

/// The parser contract. Parsers receive bytes and the file name only; they never execute
/// content, reach the network or the file system, or keep state.
pub trait Parser: Send + Sync {
    /// Plugin ID.
    fn id(&self) -> &'static str;
    /// Whether the parser handles files with this name.
    fn accepts(&self, filename: &str) -> bool;
    /// The file names the parser supports, as shown in help texts (a pattern such as
    /// `requirements.txt` stands for its variants).
    fn files(&self) -> &'static [&'static str];
    /// Parses a file.
    fn parse(&self, filename: &str, bytes: &[u8]) -> Result<Parsed, ParseError>;
}

/// An inventory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    /// Package URL without version.
    pub component: String,
    /// Exact version, if known.
    pub version: Option<String>,
    /// When it was last seen in an upload or added.
    pub last_seen_at: Timestamp,
}

/// Counts of a merge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeCounts {
    /// New entries.
    pub added: usize,
    /// Existing entries whose `last_seen_at` was refreshed.
    pub refreshed: usize,
}

/// Persistence for inventories.
pub trait InventoryStore: Send + Sync {
    /// Adds new pairs and refreshes `last_seen_at` of existing ones; removes nothing.
    fn merge_inventory(
        &self,
        subscriber: SubscriberId,
        entries: Vec<ParsedComponent>,
        now: Timestamp,
    ) -> impl Future<Output = Result<MergeCounts, StoreError>> + Send;

    /// Entries of a subscriber, sorted by component and version.
    fn inventory(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Vec<InventoryEntry>, StoreError>> + Send;

    /// Removes entries of a component: one version (`Some(Some(v))`), the entry without version
    /// (`Some(None)`), or every version (`None`). Returns how many were removed.
    fn remove_inventory(
        &self,
        subscriber: SubscriberId,
        component: &str,
        version: Option<Option<String>>,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;

    /// Whether any inventory has a component of the purl type (`pypi`): a cheap, indexed check
    /// the scheduler runs before every run of a mirror ([`crate::mirror_gate`]).
    fn inventory_has_ecosystem(
        &self,
        purl_type: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes every entry of a subscriber. Returns how many were removed.
    fn clear_inventory(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// Result of an upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadOutcome {
    /// Entries merged.
    Merged {
        /// Counts.
        counts: MergeCounts,
        /// Technologies detected, added as derived watches.
        technologies: Vec<String>,
        /// The distinct components and versions of the file, for the initial scan.
        components: Vec<ParsedComponent>,
        /// Whether the initial scan waits for a mirror's first synchronization.
        deferred: bool,
    },
    /// No parser handles this file name.
    Unsupported,
    /// Larger than [`MAX_UPLOAD_BYTES`].
    TooLarge,
    /// More than [`MAX_COMPONENTS`] components.
    TooManyComponents,
    /// The parser did not finish within [`PARSE_TIMEOUT`].
    TimedOut,
    /// The file could not be parsed.
    Malformed,
    /// Bun's binary lockfile.
    BunBinaryLockfile,
    /// The file tells direct dependencies apart: nothing is merged until the subscriber chooses
    /// what to add with [`Inventory::choose`].
    Choose {
        /// Distinct components of the file.
        total: usize,
        /// Distinct components that are direct dependencies.
        direct: usize,
    },
    /// The subscriber cancelled a pending upload.
    Cancelled,
}

/// What to add from a pending upload (docs/architecture/inventory.md#upload-flow).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadChoice {
    /// Every component of the file.
    All,
    /// Only the project's direct dependencies.
    Direct,
    /// Nothing; the parsed file is dropped.
    Cancel,
}

/// How long a parsed upload waits for the subscriber's choice; it is kept in memory only.
pub const PENDING_UPLOAD_TTL: Duration = Duration::from_mins(30);

/// A parsed file waiting for the subscriber's choice. Memory only: a restart drops it.
struct PendingUpload {
    components: Vec<ParsedComponent>,
    direct: Vec<ParsedComponent>,
    technologies: Vec<String>,
    created_at: Timestamp,
}

/// Result of `/inventory add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    /// Added or refreshed.
    Added,
    /// The component is not a valid purl.
    InvalidComponent(String),
}

/// Inventory operations.
pub struct Inventory<S> {
    store: S,
    parsers: Arc<[Arc<dyn Parser>]>,
    mirrors: Arc<[Mirror]>,
    taxonomy: Arc<Taxonomy>,
    clock: Arc<dyn Clock>,
    pending: Mutex<HashMap<SubscriberId, PendingUpload>>,
}

/// The base name of an uploaded file, without any directory part.
fn base_name(filename: &str) -> &str {
    filename.rsplit(['/', '\\']).next().unwrap_or(filename)
}

impl<S: InventoryStore + WatchStore + ScanStore + SourceStateStore> Inventory<S> {
    /// Creates the service; `mirrors` are the enabled mirror sources.
    pub fn new(
        store: S,
        parsers: Arc<[Arc<dyn Parser>]>,
        mirrors: Arc<[Mirror]>,
        taxonomy: Arc<Taxonomy>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            parsers,
            mirrors,
            taxonomy,
            clock,
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<SubscriberId, PendingUpload>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// File names the parsers support, for help texts, in parser order.
    pub fn supported_files(&self) -> Vec<&'static str> {
        self.parsers
            .iter()
            .flat_map(|p| p.files())
            .copied()
            .collect()
    }

    /// The upload flow: select the parser by name, enforce limits, and parse off the async
    /// executor with a timeout. When the file tells direct dependencies apart, the parsed result
    /// waits in memory for [`Self::choose`]; otherwise it is merged as a union and derived watches
    /// are added. The bytes are dropped when this returns.
    pub async fn upload(
        &self,
        subscriber: SubscriberId,
        watches: &Watches<S>,
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<UploadOutcome, StoreError> {
        let name = base_name(filename).to_string();
        let Some(parser) = self.parsers.iter().find(|p| p.accepts(&name)).cloned() else {
            return Ok(UploadOutcome::Unsupported);
        };
        if bytes.len() > MAX_UPLOAD_BYTES {
            return Ok(UploadOutcome::TooLarge);
        }
        let parse = tokio::task::spawn_blocking(move || parser.parse(&name, &bytes));
        let parsed = match tokio::time::timeout(PARSE_TIMEOUT, parse).await {
            Err(_) => return Ok(UploadOutcome::TimedOut),
            Ok(Err(join_error)) => {
                tracing::error!(error = %join_error, "parser panicked");
                return Ok(UploadOutcome::Malformed);
            }
            Ok(Ok(Err(ParseError::BunBinaryLockfile))) => {
                return Ok(UploadOutcome::BunBinaryLockfile);
            }
            Ok(Ok(Err(ParseError::Malformed(_)))) => return Ok(UploadOutcome::Malformed),
            Ok(Ok(Ok(parsed))) => parsed,
        };
        let components: Vec<ParsedComponent> = parsed
            .components
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if components.len() > MAX_COMPONENTS {
            return Ok(UploadOutcome::TooManyComponents);
        }
        let direct_names: BTreeSet<String> = parsed.direct.into_iter().collect();
        let direct: Vec<ParsedComponent> = components
            .iter()
            .filter(|c| direct_names.contains(&c.purl))
            .cloned()
            .collect();
        // Ask only when the choice changes something.
        if !direct.is_empty() && direct.len() < components.len() {
            let outcome = UploadOutcome::Choose {
                total: components.len(),
                direct: direct.len(),
            };
            self.pending().insert(
                subscriber,
                PendingUpload {
                    components,
                    direct,
                    technologies: parsed.technologies,
                    created_at: self.clock.now(),
                },
            );
            return Ok(outcome);
        }
        self.pending().remove(&subscriber);
        self.merge(subscriber, watches, components, parsed.technologies)
            .await
    }

    /// Completes a pending upload with the subscriber's choice; `None` when there is none or it
    /// expired after [`PENDING_UPLOAD_TTL`].
    pub async fn choose(
        &self,
        subscriber: SubscriberId,
        watches: &Watches<S>,
        choice: UploadChoice,
    ) -> Result<Option<UploadOutcome>, StoreError> {
        let Some(pending) = self.pending().remove(&subscriber) else {
            return Ok(None);
        };
        let age = self.clock.now().duration_since(pending.created_at);
        if age.unsigned_abs() > PENDING_UPLOAD_TTL {
            return Ok(None);
        }
        let components = match choice {
            UploadChoice::Cancel => return Ok(Some(UploadOutcome::Cancelled)),
            UploadChoice::All => pending.components,
            UploadChoice::Direct => pending.direct,
        };
        self.merge(subscriber, watches, components, pending.technologies)
            .await
            .map(Some)
    }

    /// Merges components as a union, adds derived watches, and records the initial scan.
    async fn merge(
        &self,
        subscriber: SubscriberId,
        watches: &Watches<S>,
        components: Vec<ParsedComponent>,
        file_technologies: Vec<String>,
    ) -> Result<UploadOutcome, StoreError> {
        let mut technologies: BTreeSet<String> = file_technologies.into_iter().collect();
        for component in &components {
            technologies.extend(
                self.taxonomy
                    .entities_for_purl(&component.purl)
                    .map(str::to_string),
            );
        }
        let technologies: Vec<String> = technologies
            .into_iter()
            .filter(|id| self.taxonomy.get(id).is_some())
            .collect();
        let counts = self
            .store
            .merge_inventory(subscriber, components.clone(), self.clock.now())
            .await?;
        watches.derive(subscriber, &technologies).await?;
        // The initial scan runs in the pipeline, now or after the mirror's first synchronization.
        let syncing = syncing_ecosystems(&self.store, &self.mirrors).await?;
        let deferred = components.iter().any(|c| waits(c, &syncing));
        self.store
            .add_pending_scans(subscriber, components.clone(), self.clock.now())
            .await?;
        Ok(UploadOutcome::Merged {
            counts,
            technologies,
            components,
            deferred,
        })
    }

    /// `/inventory`.
    pub async fn list(&self, subscriber: SubscriberId) -> Result<Vec<InventoryEntry>, StoreError> {
        self.store.inventory(subscriber).await
    }

    /// `/inventory add <purl or npm name> [version]`; the entry gets an initial scan like an upload
    /// (docs/architecture/inventory.md#manual-entries).
    pub async fn add(
        &self,
        subscriber: SubscriberId,
        component: &str,
        version: Option<&str>,
    ) -> Result<AddOutcome, StoreError> {
        if let Err(reason) = cybersecurity_notify_bot_model::validate_purl(component) {
            return Ok(AddOutcome::InvalidComponent(reason));
        }
        let entry = ParsedComponent {
            purl: component.to_string(),
            version: version.map(str::to_string),
        };
        self.store
            .merge_inventory(subscriber, vec![entry.clone()], self.clock.now())
            .await?;
        self.store
            .add_pending_scans(subscriber, vec![entry], self.clock.now())
            .await?;
        Ok(AddOutcome::Added)
    }

    /// `/inventory remove <component>[@version]`. Returns how many entries were removed.
    pub async fn remove(&self, subscriber: SubscriberId, spec: &str) -> Result<usize, StoreError> {
        // In a purl, a scope's `@` is percent-encoded, so an `@` after the last `/` separates
        // the version.
        let (component, version) = match spec.rsplit_once('@') {
            Some((component, version)) if !component.ends_with(':') && !version.contains('/') => {
                (component, Some(Some(version.to_string())))
            }
            _ => (spec, None),
        };
        self.store
            .remove_inventory(subscriber, component, version)
            .await
    }

    /// `/inventory clear`.
    pub async fn clear(&self, subscriber: SubscriberId) -> Result<usize, StoreError> {
        self.store.clear_inventory(subscriber).await
    }
}

/// What a person types after `/inventory add`, as a component and an optional version
/// (docs/architecture/inventory.md#manual-entries): a package URL with an optional version, or an
/// npm name written as `name version`, `name@version`, `@scope/name@version`, or without version.
pub fn parse_manual_entry(args: &[&str]) -> Option<(String, Option<String>)> {
    let (first, rest) = args.split_first()?;
    let version = match rest {
        [] => None,
        [version] => Some((*version).to_string()),
        _ => return None,
    };
    if first.starts_with("pkg:") {
        return Some(((*first).to_string(), version));
    }
    // An `@` after the first character separates the version (`@scope/name@1.0.0`).
    let (name, inline) = match first[1..].rfind('@') {
        Some(at) => (&first[..=at], Some(first[at + 2..].to_string())),
        None => (*first, None),
    };
    let version = match (inline, version) {
        (Some(_), Some(_)) => return None,
        (inline, version) => inline.or(version).filter(|v| !v.is_empty()),
    };
    if name.is_empty() || name.ends_with('/') || name == "@" {
        return None;
    }
    Some((
        cybersecurity_notify_bot_model::npm_purl(&name.to_lowercase()),
        version,
    ))
}

#[cfg(test)]
mod manual_entry_tests {
    use super::parse_manual_entry;

    fn parsed(input: &str) -> Option<(String, Option<String>)> {
        parse_manual_entry(&input.split_whitespace().collect::<Vec<_>>())
    }

    #[test]
    fn npm_names_and_package_urls_are_accepted() {
        let entry = |purl: &str, version: Option<&str>| {
            Some((purl.to_string(), version.map(str::to_string)))
        };
        assert_eq!(parsed("lodash"), entry("pkg:npm/lodash", None));
        assert_eq!(
            parsed("lodash 4.17.21"),
            entry("pkg:npm/lodash", Some("4.17.21"))
        );
        assert_eq!(
            parsed("Lodash@4.17.21"),
            entry("pkg:npm/lodash", Some("4.17.21"))
        );
        assert_eq!(
            parsed("@babel/core@7.0.0"),
            entry("pkg:npm/%40babel/core", Some("7.0.0"))
        );
        assert_eq!(parsed("@babel/core"), entry("pkg:npm/%40babel/core", None));
        assert_eq!(
            parsed("pkg:npm/lodash 1.0.0"),
            entry("pkg:npm/lodash", Some("1.0.0"))
        );
        assert_eq!(parsed("lodash@1.0.0 2.0.0"), None);
        assert_eq!(parsed("a b c"), None);
        assert_eq!(parsed(""), None);
    }
}
