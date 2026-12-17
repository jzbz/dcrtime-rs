// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust TLS configuration, P-521 self-signed certificate generation,
//! synchronous and asynchronous HTTP/1.1 clients, and `dcrdata` OP_RETURN
//! anchor verification for `dcrtime-rs`.

pub mod cert;
pub mod dcrdata;
pub mod http_client;
pub mod tls;
