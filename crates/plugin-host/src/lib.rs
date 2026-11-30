// SPDX-License-Identifier: MIT

//! Plugin host services and capability enforcement for CyberSecurityNotifyBot plugins: the shared HTTP
//! client, restricted per plugin to its declared hosts (docs/architecture/plugins.md#source-context).
//! The WASM component host joins this crate after the MVP.

mod http;
mod ssrf;

pub use http::{HttpSettings, ScopedHttp, SharedHttpClient};
