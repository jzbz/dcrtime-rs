// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust Decred timestamping daemon (`dcrtimed`) library and admin
//! subcommands.

pub mod config;
pub mod logging;
pub mod server;
pub mod subcommands;

/// Semantic version string reported by `dcrtimed --version`.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
