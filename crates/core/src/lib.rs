// SPDX-License-Identifier: MIT

//! Domain logic of cybersecurity-notify-bot: pipeline, scheduler, correlation, matching, and delivery, with
//! the ports adapters implement (docs/architecture/overview.md).
//!
//! The core holds the domain logic and defines traits ([`ports`]) for everything it needs from the
//! outside world; other crates implement them and only the binary wires them together.

pub mod app;
pub mod correlation;
pub mod delivery;
pub mod enrichers;
pub mod health;
pub mod history;
pub mod identifiers;
pub mod inventory;
pub mod matching;
pub mod mirror_gate;
pub mod mutes;
pub mod ports;
pub mod retention;
pub mod rules;
pub mod scan;
pub mod schedule;
pub mod search;
pub mod secret;
pub mod secret_http;
pub mod severity;
pub mod sources;
pub mod subscribers;
pub mod taxonomy;
pub mod time;
pub mod watches;

pub use secret::Secret;
