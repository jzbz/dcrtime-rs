// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust ACID `redb` storage backend, hourly anchor flusher, Go-compatible
//! `dumpdb` journal dump/restore, 3-phase `fsck`, and `unflush` tools for
//! `dcrtimed`.

pub mod dump;
pub mod fsck;
pub mod redb_store;

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use dcroxide_chainhash::Hash;
use dcrtime_merkle::{Branch, Digest};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Default backend result code indicating an invalid operation.
pub const ERROR_INVALID: u32 = 0;
/// Operation succeeded.
pub const ERROR_OK: u32 = 1;
/// Digest already exists in the backend.
pub const ERROR_EXISTS: u32 = 2;
/// Digest or timestamp collection was not found.
pub const ERROR_NOT_FOUND: u32 = 3;
/// Operation is disallowed (e.g. collection queries disabled).
pub const ERROR_NOT_ALLOWED: u32 = 4;

/// Default hourly bucket duration in seconds (`3600`).
pub const DEFAULT_BUCKET_DURATION_SECS: i64 = 3600;

/// Default offset past the hour in seconds (`10`, matching upstream `"10 0 * * * *"`).
pub const DEFAULT_FLUSH_OFFSET_SECS: i64 = 10;

/// Errors returned by [`Backend`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Transient contention error while flushing (HTTP 503).
    TryAgainLater,
    /// Invalid caller parameter (e.g. `n > max_digests`).
    InvalidRequest(String),
    /// Persistent storage, wallet, or serialization error.
    Internal(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TryAgainLater => f.write_str("busy, try again later"),
            Self::InvalidRequest(msg) | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for StoreError {}

/// Resolves a data root path to the `dcrtime.redb` database file path.
///
/// If `root` already ends with `.redb`, returns `root` directly; otherwise
/// returns `root.join("dcrtime.redb")`.
#[must_use]
pub fn resolve_db_file(root: &Path) -> PathBuf {
    if root.extension().and_then(|s| s.to_str()) == Some("redb") {
        root.to_path_buf()
    } else {
        root.join("dcrtime.redb")
    }
}

/// Serializes `dcroxide_chainhash::Hash` as its raw 32-byte array matching Go
/// `encoding/json`'s encoding of `type Hash [32]byte`.
pub(crate) fn serialize_hash_bytes<S: Serializer>(
    hash: &Hash,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    hash.0.serialize(serializer)
}

/// Deserializes `dcroxide_chainhash::Hash` from either a 32-element integer
/// array (Go `encoding/json` wire format) or a 64-character hex string.
pub(crate) fn deserialize_hash_flexible<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Hash, D::Error> {
    struct HashVisitor;

    impl<'de> Visitor<'de> for HashVisitor {
        type Value = Hash;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a 32-byte array or 64-character hex tx hash")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Hash::from_str(value).map_err(|err| E::custom(format!("invalid tx hash: {err}")))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = [0u8; 32];
            for (idx, slot) in out.iter_mut().enumerate() {
                *slot = seq
                    .next_element::<u8>()?
                    .ok_or_else(|| de::Error::invalid_length(idx, &"32 bytes"))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(de::Error::custom("hash array exceeds 32 bytes"));
            }
            Ok(Hash(out))
        }
    }

    deserializer.deserialize_any(HashVisitor)
}

/// Anchored collection flush metadata stored in `FLUSH_RECORDS`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushRecord {
    /// SHA-256 Merkle root committed on-chain.
    #[serde(rename = "Root")]
    pub root: Digest,
    /// All sorted digests anchored in this collection.
    #[serde(rename = "Hashes")]
    pub hashes: Vec<Digest>,
    /// Decred transaction hash that anchored the Merkle root.
    #[serde(
        rename = "Tx",
        serialize_with = "serialize_hash_bytes",
        deserialize_with = "deserialize_hash_flexible"
    )]
    pub tx: Hash,
    /// Anchored block timestamp in UNIX seconds (`0` until confirmed).
    #[serde(rename = "ChainTimestamp")]
    pub chain_timestamp: i64,
    /// Wall-clock UNIX timestamp when the flush occurred.
    #[serde(rename = "FlushTimestamp")]
    pub flush_timestamp: i64,
    /// Optional confirmation count snapshot.
    #[serde(
        rename = "Confirmations",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub confirmations: Option<i32>,
    /// Hourly server collection bucket timestamp.
    #[serde(rename = "ServerTimestamp", default)]
    pub server_timestamp: i64,
}

/// Per-digest outcome returned by [`Backend::put`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutResult {
    /// Submitted 32-byte SHA-256 digest.
    pub digest: Digest,
    /// Backend result code (`ERROR_OK` or `ERROR_EXISTS`).
    pub error_code: u32,
}

/// Per-timestamp outcome returned by [`Backend::get_timestamps`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimestampResult {
    /// Hourly collection bucket timestamp.
    pub timestamp: i64,
    /// Wall-clock timestamp when the bucket was flushed (`0` if unflushed).
    pub flush_timestamp: i64,
    /// Backend result code (`ERROR_OK`, `ERROR_NOT_FOUND`, or `ERROR_NOT_ALLOWED`).
    pub error_code: u32,
    /// Current confirmations while confirming (`None` if not confirming or finalized).
    pub confirmations: Option<i32>,
    /// Minimum confirmations required before finalizing `anchored_timestamp`.
    pub min_confirmations: i32,
    /// Confirmed blockchain block timestamp (`0` until finalized).
    pub anchored_timestamp: i64,
    /// Anchor transaction hash (`Hash::default()` until flushed).
    pub tx: Hash,
    /// Anchored SHA-256 Merkle root (all zeroes until flushed).
    pub merkle_root: Digest,
    /// All digests in the collection.
    pub digests: Vec<Digest>,
}

/// Per-digest outcome returned by [`Backend::get`] and [`Backend::last_digests`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetResult {
    /// Queried 32-byte SHA-256 digest.
    pub digest: Digest,
    /// Backend result code (`ERROR_OK` or `ERROR_NOT_FOUND`).
    pub error_code: u32,
    /// Hourly server collection bucket timestamp.
    pub timestamp: i64,
    /// Current confirmations while confirming.
    pub confirmations: Option<i32>,
    /// Minimum confirmations required before finalizing `anchored_timestamp`.
    pub min_confirmations: i32,
    /// Confirmed blockchain block timestamp (`0` until finalized).
    pub anchored_timestamp: i64,
    /// Wall-clock timestamp when the bucket was flushed (`0` if unflushed).
    pub flush_timestamp: i64,
    /// Anchor transaction hash (`Hash::default()` until flushed).
    pub tx: Hash,
    /// Anchored SHA-256 Merkle root (all zeroes until flushed).
    pub merkle_root: Digest,
    /// Partial Merkle authentication branch (empty until flushed).
    pub merkle_path: Branch,
}

/// Wallet balance result returned by [`Backend::get_balance`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GetBalanceResult {
    /// Total wallet balance in atoms.
    pub total: i64,
    /// Spendable wallet balance in atoms.
    pub spendable: i64,
    /// Unconfirmed wallet balance in atoms.
    pub unconfirmed: i64,
}

/// Details of the most recent flushed anchor transaction returned by
/// [`Backend::last_anchor`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LastAnchorResult {
    /// Confirmed block timestamp (`0` if still confirming).
    pub chain_timestamp: i64,
    /// Anchor transaction hash.
    pub tx: Hash,
    /// Block hash string (empty if unmined).
    pub block_hash: String,
    /// Block height (`0` if unmined).
    pub block_height: i32,
}

/// Options controlling [`Backend::fsck`].
#[derive(Debug, Clone, Default)]
pub struct FsckOptions {
    /// Verbose per-bucket progress and flush record printing.
    pub verbose: bool,
    /// Print every hash encountered during verification.
    pub print_hashes: bool,
    /// Repair fixable anomalies (empty buckets, stale unflushed copies, duplicates).
    pub fix: bool,
    /// Base `dcrdata` `/api/tx/` URL used to verify on-chain `OP_RETURN` anchors.
    pub url: String,
    /// Skip remote `dcrdata` HTTP anchor verification when `true`.
    pub offline: bool,
    /// Optional path to write the NDJSON action journal.
    pub file: Option<PathBuf>,
    /// Optional custom CA PEM for HTTPS `dcrdata` verification.
    pub ca_pem: Option<Vec<u8>>,
}

/// Storage backend trait implemented by [`redb_store::RedbBackend`].
pub trait Backend: Send + Sync {
    /// Looks up timestamp and anchor proof details for `digests`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or wallet I/O failure.
    fn get(&self, digests: &[Digest]) -> Result<Vec<GetResult>, StoreError>;

    /// Looks up collection membership and anchor details for `timestamps`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or wallet I/O failure.
    fn get_timestamps(&self, timestamps: &[i64]) -> Result<Vec<TimestampResult>, StoreError>;

    /// Returns the `n` most recent digests (newest bucket first).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRequest`] if `n < 0` or `n > max_digests`.
    fn last_digests(&self, n: i32) -> Result<Vec<GetResult>, StoreError>;

    /// Stores a batch of digests into the current hourly bucket, returning
    /// `(server_timestamp, results)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database error.
    fn put(&self, hashes: &[Digest]) -> Result<(i64, Vec<PutResult>), StoreError>;

    /// Flushes all completed (past) unflushed buckets into `GLOBAL_DIGESTS`
    /// and broadcasts anchor transactions, returning the number of buckets
    /// flushed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database error.
    fn do_flush(&self) -> Result<usize, StoreError>;

    /// Dumps the database to `writer` either as a Go-compatible NDJSON stream
    /// (`verbose == false`) or human-readable report (`verbose == true`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or I/O failure.
    fn dump(&self, writer: &mut dyn Write, verbose: bool) -> Result<(), StoreError>;

    /// Runs the 3-phase integrity verification and optional repair against the
    /// database.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on fatal corruption or verification failure.
    fn fsck(&self, options: &FsckOptions) -> Result<(), StoreError>;

    /// Queries the backing wallet's account balance in atoms.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if no wallet is configured or the query fails.
    fn get_balance(&self) -> Result<GetBalanceResult, StoreError>;

    /// Returns metadata for the most recent flushed anchor transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or wallet lookup failure.
    fn last_anchor(&self) -> Result<LastAnchorResult, StoreError>;

    /// Performs graceful shutdown (stops background tasks and closes wallet).
    fn close(&self);
}
