// SPDX-License-Identifier: MIT

//! `/rules`: the subscriber's rules and minimum severity
//! (docs/architecture/matching-and-rules.md#rules, #minimum-severity).

use std::future::Future;

use cybersecurity_notify_bot_model::{EventKind, SeverityLevel};

use crate::matching::{Rule, RuleAction, RuleMatch, default_rules};
use crate::ports::StoreError;
use crate::subscribers::SubscriberId;

/// Persistence for rules.
pub trait RuleStore: Send + Sync {
    /// Custom rules in order; empty when the subscriber uses the defaults.
    fn custom_rules(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Vec<Rule>, StoreError>> + Send;

    /// Replaces the custom rules, in order.
    fn set_rules(
        &self,
        subscriber: SubscriberId,
        rules: Vec<Rule>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes custom rules, so the defaults apply again.
    fn reset_rules(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The minimum severity.
    fn min_severity(
        &self,
        subscriber: SubscriberId,
    ) -> impl Future<Output = Result<Option<SeverityLevel>, StoreError>> + Send;

    /// Sets or removes the minimum severity.
    fn set_min_severity(
        &self,
        subscriber: SubscriberId,
        level: Option<SeverityLevel>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// The rule that switches a whole kind of alert off: `ignore` for that kind alone.
fn kind_off_rule(kind: EventKind) -> Rule {
    Rule {
        conditions: RuleMatch {
            kind: vec![kind],
            ..RuleMatch::default()
        },
        action: RuleAction::Ignore,
        min_severity: None,
    }
}

/// Whether `rules` switch `kind` off with a rule of its own (see [`Rules::set_kind`]).
pub fn kind_is_off(rules: &[Rule], kind: EventKind) -> bool {
    rules.contains(&kind_off_rule(kind))
}

/// Rule operations.
pub struct Rules<S> {
    store: S,
}

impl<S: RuleStore> Rules<S> {
    /// Creates the service.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// The rules that apply (custom or default), and whether they are the defaults.
    pub async fn effective(
        &self,
        subscriber: SubscriberId,
    ) -> Result<(Vec<Rule>, bool), StoreError> {
        let custom = self.store.custom_rules(subscriber).await?;
        Ok(if custom.is_empty() {
            (default_rules(), true)
        } else {
            (custom, false)
        })
    }

    /// `/rules kind <kind> on|off`: switches a kind of alert (news, breach, attack, ...) on or
    /// off. Off adds an `ignore` rule for the kind in front of the rules that apply, which become
    /// the subscriber's own; on removes it, and the defaults apply again when nothing else
    /// differs from them (docs/architecture/matching-and-rules.md#rules).
    pub async fn set_kind(
        &self,
        subscriber: SubscriberId,
        kind: EventKind,
        enabled: bool,
    ) -> Result<(), StoreError> {
        let (mut rules, _) = self.effective(subscriber).await?;
        let off = kind_off_rule(kind);
        rules.retain(|r| *r != off);
        if !enabled {
            rules.insert(0, off);
        }
        if rules == default_rules() {
            self.store.reset_rules(subscriber).await
        } else {
            self.store.set_rules(subscriber, rules).await
        }
    }

    /// `/rules reset`.
    pub async fn reset(&self, subscriber: SubscriberId) -> Result<(), StoreError> {
        self.store.reset_rules(subscriber).await
    }

    /// The minimum severity.
    pub async fn min_severity(
        &self,
        subscriber: SubscriberId,
    ) -> Result<Option<SeverityLevel>, StoreError> {
        self.store.min_severity(subscriber).await
    }

    /// `/rules severity <level>` and `/rules severity off`. `unknown` is not a threshold.
    pub async fn set_min_severity(
        &self,
        subscriber: SubscriberId,
        level: Option<SeverityLevel>,
    ) -> Result<(), StoreError> {
        self.store.set_min_severity(subscriber, level).await
    }
}
