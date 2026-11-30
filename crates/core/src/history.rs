// SPDX-License-Identifier: MIT

//! What a subscriber has received: the delivery ledger read back for `/history`, the last initial
//! scan, and the time of the last alert (docs/architecture/platforms.md#command-set).

use jiff::Timestamp;

use crate::delivery::StoryView;
use crate::matching::Reason;
use crate::ports::StoreError;
use crate::subscribers::SubscriberId;

/// How a story reached the subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryKind {
    /// A new-story notification.
    New,
    /// An update notice.
    Update,
    /// Part of an initial scan report.
    Scan,
}

impl DeliveryKind {
    /// The ledger value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "new" => Some(Self::New),
            "update" => Some(Self::Update),
            "scan" => Some(Self::Scan),
            _ => None,
        }
    }
}

/// One row of the delivery ledger with the story as it is now.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    /// Ledger row ID.
    pub id: i64,
    /// The story, current.
    pub story: StoryView,
    /// How it was delivered.
    pub kind: DeliveryKind,
    /// When.
    pub sent_at: Timestamp,
    /// Why it was relevant when sent; `None` for rows written before reasons were recorded.
    pub reason: Option<Reason>,
}

/// Persistence for the history.
pub trait HistoryStore: Send + Sync {
    /// Deliveries to `subscriber` whose story still exists, newest first, and how many there are.
    fn deliveries(
        &self,
        subscriber: SubscriberId,
        limit: usize,
        offset: usize,
    ) -> impl Future<Output = Result<(Vec<Delivery>, usize), StoreError>> + Send;

    /// One delivery to `subscriber`.
    fn delivery(
        &self,
        subscriber: SubscriberId,
        id: i64,
    ) -> impl Future<Output = Result<Option<Delivery>, StoreError>> + Send;

    /// The stories of the subscriber's last initial scan report (the `scan` rows sent last).
    fn last_scan(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Vec<Delivery>, StoreError>> + Send;

    /// When the subscriber last got a notification or update notice.
    fn last_alert(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Option<Timestamp>, StoreError>> + Send;
}

/// Reads the history.
pub struct History<S> {
    store: S,
}

impl<S: HistoryStore> History<S> {
    /// Creates the service.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// A page of deliveries, newest first, and the total.
    pub async fn page(
        &self,
        subscriber: SubscriberId,
        page: usize,
        size: usize,
    ) -> Result<(Vec<Delivery>, usize), StoreError> {
        let offset = page.saturating_sub(1) * size;
        self.store.deliveries(subscriber, size, offset).await
    }

    /// One delivery.
    pub async fn get(
        &self,
        subscriber: SubscriberId,
        id: i64,
    ) -> Result<Option<Delivery>, StoreError> {
        self.store.delivery(subscriber, id).await
    }

    /// The last initial scan report.
    pub async fn last_scan(&self, subscriber: SubscriberId) -> Result<Vec<Delivery>, StoreError> {
        self.store.last_scan(subscriber).await
    }

    /// When the last alert was sent.
    pub async fn last_alert(
        &self,
        subscriber: SubscriberId,
    ) -> Result<Option<Timestamp>, StoreError> {
        self.store.last_alert(subscriber).await
    }
}
