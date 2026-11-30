// SPDX-License-Identifier: MIT

//! `/search`: stored stories by identifier, package, or title
//! (docs/architecture/platforms.md#command-set).

use crate::delivery::StoryView;
use crate::ports::StoreError;

/// Persistence for searches.
pub trait SearchStore: Send + Sync {
    /// Stories whose identifier equals `query` (any case), that affect a package named `query`,
    /// or whose title contains it; identifier matches first, then the most recently updated.
    fn search_stories(
        &self,
        query: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<StoryView>, StoreError>> + Send;
}
