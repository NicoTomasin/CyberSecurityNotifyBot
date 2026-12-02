// SPDX-License-Identifier: MIT

//! Watched entities (docs/architecture/taxonomy.md, docs/architecture/platforms.md#command-set).

use std::future::Future;
use std::sync::Arc;

use cybersecurity_notify_bot_model::{Mappings, TaxonomyEntity, org_id};
use jiff::Timestamp;

use crate::ports::{Clock, StoreError};
use crate::subscribers::SubscriberId;
use crate::taxonomy::Taxonomy;

/// How a watch was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOrigin {
    /// With `/watch`.
    Manual,
    /// Derived from an upload (docs/architecture/inventory.md#upload-flow).
    Derived,
}

impl WatchOrigin {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Derived => "derived",
        }
    }
}

/// Persistence for watches.
pub trait WatchStore: Send + Sync {
    /// Adds a watch. A manual watch replaces a derived one; a derived watch never replaces a
    /// manual one. Returns whether the subscriber already had a manual watch for the entity.
    fn add_watch(
        &self,
        subscriber: SubscriberId,
        entity: &str,
        origin: WatchOrigin,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes a watch, whatever its origin. Returns whether it existed.
    fn remove_watch(
        &self,
        subscriber: SubscriberId,
        entity: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The subscriber's watches, sorted by entity ID.
    fn watches(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Vec<(String, WatchOrigin)>, StoreError>> + Send;
}

/// Result of `/watch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchOutcome {
    /// Now watched.
    Added(TaxonomyEntity),
    /// Already watched manually.
    AlreadyWatched(TaxonomyEntity),
    /// Not in the taxonomy.
    Unknown,
}

/// Result of `/unwatch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnwatchOutcome {
    /// No longer watched.
    Removed(TaxonomyEntity),
    /// It was not watched.
    NotWatched(TaxonomyEntity),
    /// Not in the taxonomy.
    Unknown,
}

/// The shown name of a watch that is not in the taxonomy: a free-form organization without its
/// prefix, anything else by ID.
fn free_form_name(id: &str) -> String {
    id.strip_prefix("org:").unwrap_or(id).to_string()
}

/// Watch operations.
pub struct Watches<S> {
    store: S,
    taxonomy: Arc<Taxonomy>,
    clock: Arc<dyn Clock>,
}

impl<S: WatchStore> Watches<S> {
    /// Creates the service.
    pub fn new(store: S, taxonomy: Arc<Taxonomy>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            taxonomy,
            clock,
        }
    }

    /// The taxonomy.
    pub fn taxonomy(&self) -> &Taxonomy {
        &self.taxonomy
    }

    /// What a subscriber means by `query` (docs/architecture/platforms.md#command-set): a
    /// taxonomy entity by ID, name, or alias; `org <name or domain>` or an `org:` ID for an
    /// organization, which is a taxonomy organization when one matches and otherwise the
    /// free-form entity of the domain or name (docs/architecture/taxonomy.md#free-form-organizations).
    pub fn resolve(&self, query: &str) -> Option<TaxonomyEntity> {
        let query = query.trim();
        let organization = query
            .split_once(char::is_whitespace)
            .filter(|(word, _)| word.eq_ignore_ascii_case("org"))
            .map(|(_, rest)| rest.trim());
        if let Some(rest) = organization {
            return self.organization(rest);
        }
        if let Some(entity) = self.taxonomy.resolve(query) {
            return Some(entity.clone());
        }
        query
            .to_lowercase()
            .starts_with("org:")
            .then(|| self.organization(query))
            .flatten()
    }

    fn organization(&self, query: &str) -> Option<TaxonomyEntity> {
        if let Some(entity) = self
            .taxonomy
            .resolve(query)
            .filter(|e| e.id.starts_with("org:"))
        {
            return Some(entity.clone());
        }
        let id = org_id(query)?;
        let name = query
            .trim()
            .strip_prefix("org:")
            .unwrap_or(query.trim())
            .trim()
            .to_string();
        Some(TaxonomyEntity {
            name: if name.is_empty() {
                free_form_name(&id)
            } else {
                name
            },
            id,
            parent: None,
            aliases: Vec::new(),
            keywords: Vec::new(),
            requires_any: Vec::new(),
            mappings: Mappings::default(),
        })
    }

    /// `/watch <query>`.
    pub async fn watch(
        &self,
        subscriber: SubscriberId,
        query: &str,
    ) -> Result<WatchOutcome, StoreError> {
        let Some(entity) = self.resolve(query) else {
            return Ok(WatchOutcome::Unknown);
        };
        let already = self
            .store
            .add_watch(
                subscriber,
                &entity.id,
                WatchOrigin::Manual,
                self.clock.now(),
            )
            .await?;
        Ok(if already {
            WatchOutcome::AlreadyWatched(entity)
        } else {
            WatchOutcome::Added(entity)
        })
    }

    /// Adds watches derived from an upload; existing manual watches are kept.
    pub async fn derive(
        &self,
        subscriber: SubscriberId,
        entities: &[String],
    ) -> Result<(), StoreError> {
        let now = self.clock.now();
        for entity in entities {
            if self.taxonomy.get(entity).is_some() {
                self.store
                    .add_watch(subscriber, entity, WatchOrigin::Derived, now)
                    .await?;
            }
        }
        Ok(())
    }

    /// `/unwatch <query>`.
    pub async fn unwatch(
        &self,
        subscriber: SubscriberId,
        query: &str,
    ) -> Result<UnwatchOutcome, StoreError> {
        let Some(entity) = self.resolve(query) else {
            return Ok(UnwatchOutcome::Unknown);
        };
        Ok(if self.store.remove_watch(subscriber, &entity.id).await? {
            UnwatchOutcome::Removed(entity)
        } else {
            UnwatchOutcome::NotWatched(entity)
        })
    }

    /// `/watching`: watched entities with their origin. Watches of entities no longer in the
    /// taxonomy are shown by ID.
    pub async fn list(
        &self,
        subscriber: SubscriberId,
    ) -> Result<Vec<(String, String, WatchOrigin)>, StoreError> {
        let watches = self.store.watches(subscriber).await?;
        Ok(watches
            .into_iter()
            .map(|(id, origin)| {
                let name = self
                    .taxonomy
                    .get(&id)
                    .map_or_else(|| free_form_name(&id), |e| e.name.clone());
                (id, name, origin)
            })
            .collect())
    }
}
