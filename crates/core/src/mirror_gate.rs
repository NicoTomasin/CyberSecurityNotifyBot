// SPDX-License-Identifier: MIT

//! When a mirror may run (docs/architecture/inventory.md#inventory-stays-local).
//!
//! Bulk databases are mirrored only for the ecosystems present in at least one inventory. The
//! scheduler asks the gate before every run, so a mirror starts when the first inventory entry
//! of its ecosystem arrives. Ecosystems the instance supports for uploads from the first start
//! ([`FIRST_START_ECOSYSTEMS`]) are mirrored without waiting for an entry.

use std::future::Future;

use crate::inventory::InventoryStore;
use crate::ports::StoreError;
use crate::sources::{BoxFuture, SourceInfo};

/// Purl types mirrored from the first start, so their data is ready before the first upload.
pub const FIRST_START_ECOSYSTEMS: &[&str] = &["npm"];

/// Decides whether a source may run now.
pub trait MirrorGate: Send + Sync {
    /// Whether `source` runs now. Evaluated before every run.
    fn is_open<'a>(&'a self, source: &'a SourceInfo) -> BoxFuture<'a, Result<bool, StoreError>>;
}

/// A gate that never holds a source back.
#[derive(Debug, Clone, Copy, Default)]
pub struct AlwaysOpen;

impl MirrorGate for AlwaysOpen {
    fn is_open<'a>(&'a self, _: &'a SourceInfo) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }
}

/// Opens a mirror when an ecosystem it covers is mirrored from the first start or is present in
/// at least one inventory. Sources that are not mirrors are never held back.
#[derive(Debug, Clone)]
pub struct InventoryGate<S> {
    store: S,
}

impl<S: InventoryStore> InventoryGate<S> {
    /// Creates the gate over the inventories in `store`.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    fn open(&self, source: &SourceInfo) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let covered = source.mirror.then(|| source.ecosystems.clone());
        async move {
            let Some(ecosystems) = covered else {
                return Ok(true);
            };
            for ecosystem in &ecosystems {
                if FIRST_START_ECOSYSTEMS.contains(&ecosystem.as_str())
                    || self.store.inventory_has_ecosystem(ecosystem).await?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

impl<S: InventoryStore> MirrorGate for InventoryGate<S> {
    fn is_open<'a>(&'a self, source: &'a SourceInfo) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(self.open(source))
    }
}
