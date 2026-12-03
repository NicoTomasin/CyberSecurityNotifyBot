// SPDX-License-Identifier: MIT

//! The core services, built over one storage adapter.

use std::sync::Arc;

use crate::delivery::DetailsStore;
use crate::delivery::{DeliveryPrefsStore, DeliverySettings, QueueRescheduleStore};
use crate::health::{HealthStore, SourceEntry, Status, mirrors};
use crate::history::{History, HistoryStore};
use crate::inventory::{Inventory, InventoryStore, Parser};
use crate::mutes::{MuteStore, Mutes};
use crate::ports::{Clock, InstanceStore, Random};
use crate::rules::{RuleStore, Rules};
use crate::scan::{Reports, ScanStore};
use crate::search::SearchStore;
use crate::sources::SourceStateStore;
use crate::subscribers::{SubscriberStore, Subscribers};
use crate::taxonomy::Taxonomy;
use crate::watches::{WatchStore, Watches};

/// Everything the core needs from storage.
pub trait Store:
    SubscriberStore
    + InstanceStore
    + WatchStore
    + InventoryStore
    + RuleStore
    + DeliveryPrefsStore
    + QueueRescheduleStore
    + MuteStore
    + DetailsStore
    + ScanStore
    + SourceStateStore
    + HealthStore
    + HistoryStore
    + SearchStore
    + Clone
    + Send
    + Sync
    + 'static
{
}

impl<T> Store for T where
    T: SubscriberStore
        + InstanceStore
        + WatchStore
        + InventoryStore
        + RuleStore
        + DeliveryPrefsStore
        + QueueRescheduleStore
        + MuteStore
        + DetailsStore
        + ScanStore
        + SourceStateStore
        + HealthStore
        + HistoryStore
        + SearchStore
        + Clone
        + Send
        + Sync
        + 'static
{
}

/// The core services.
pub struct Core<S> {
    /// Subscribers, pairing, and invites.
    pub subscribers: Subscribers<S>,
    /// Watched entities.
    pub watches: Watches<S>,
    /// Inventories and uploads.
    pub inventory: Inventory<S>,
    /// Rules and the minimum severity.
    pub rules: Rules<S>,
    /// Delivery modes and quiet hours.
    pub delivery: DeliverySettings<S>,
    /// Mutes.
    pub mutes: Mutes<S>,
    /// On-demand reports (`/report`).
    pub reports: Reports<S>,
    /// Source health and instance counters.
    pub status: Status<S>,
    /// What subscribers received (`/history`).
    pub history: History<S>,
    clock: Arc<dyn Clock>,
}

impl<S: Store> Core<S> {
    /// The current time from the injected clock.
    pub fn now(&self) -> jiff::Timestamp {
        self.clock.now()
    }

    /// Builds the services over `store`.
    pub fn new(
        store: S,
        taxonomy: Arc<Taxonomy>,
        clock: Arc<dyn Clock>,
        random: Arc<dyn Random>,
        parsers: Arc<[Arc<dyn Parser>]>,
        sources: Arc<[SourceEntry]>,
    ) -> Self {
        Self {
            subscribers: Subscribers::new(store.clone(), clock.clone(), random),
            inventory: Inventory::new(
                store.clone(),
                parsers,
                mirrors(&sources),
                taxonomy.clone(),
                clock.clone(),
            ),
            rules: Rules::new(store.clone()),
            delivery: DeliverySettings::new(store.clone(), clock.clone()),
            reports: Reports::new(store.clone(), clock.clone()),
            mutes: Mutes::new(store.clone(), clock.clone()),
            status: Status::new(store.clone(), sources),
            history: History::new(store.clone()),
            clock: clock.clone(),
            watches: Watches::new(store, taxonomy, clock),
        }
    }
}
