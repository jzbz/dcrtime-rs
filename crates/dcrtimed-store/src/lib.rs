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
    /// Requested response would exceed the configured size limit (HTTP 413).
    PayloadTooLarge,
    /// Persistent storage, wallet, or serialization error.
    Internal(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TryAgainLater => f.write_str("busy, try again later"),
            Self::PayloadTooLarge => f.write_str("response exceeds maximum allowed size"),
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

/// Leading version byte for compact binary `FLUSH_RECORDS` values (distinct
/// from JSON's leading `{` = `0x7b`, allowing seamless backward-compatible
/// reading of legacy JSON records).
pub(crate) const FLUSH_RECORD_BIN_V1: u8 = 0x01;
const FLUSH_RECORD_BIN_HEADER_LEN: usize = 1 + 32 + 32 + 8 + 8 + 8 + 1 + 4 + 4;

/// Encodes a [`FlushRecord`] in compact binary v1 format (`98 + 32 * n` bytes).
pub(crate) fn encode_flush_record(fr: &FlushRecord) -> Result<Vec<u8>, StoreError> {
    let count = u32::try_from(fr.hashes.len())
        .map_err(|_| StoreError::Internal("flush record exceeds u32 digest limit".to_string()))?;
    let hashes_bytes = fr
        .hashes
        .len()
        .checked_mul(32)
        .and_then(|n| n.checked_add(FLUSH_RECORD_BIN_HEADER_LEN))
        .ok_or_else(|| StoreError::Internal("flush record size overflow".to_string()))?;
    let mut out = Vec::with_capacity(hashes_bytes);
    out.push(FLUSH_RECORD_BIN_V1);
    out.extend_from_slice(&fr.root);
    out.extend_from_slice(&fr.tx.0);
    out.extend_from_slice(&fr.chain_timestamp.to_le_bytes());
    out.extend_from_slice(&fr.flush_timestamp.to_le_bytes());
    out.extend_from_slice(&fr.server_timestamp.to_le_bytes());
    match fr.confirmations {
        Some(c) => {
            out.push(1);
            out.extend_from_slice(&c.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0i32.to_le_bytes());
        }
    }
    out.extend_from_slice(&count.to_le_bytes());
    for h in &fr.hashes {
        out.extend_from_slice(h);
    }
    Ok(out)
}

/// Decodes a [`FlushRecord`] from either compact binary v1 format or legacy
/// JSON format.
pub(crate) fn decode_flush_record(raw: &[u8]) -> Result<FlushRecord, StoreError> {
    if raw.first() != Some(&FLUSH_RECORD_BIN_V1) {
        return serde_json::from_slice::<FlushRecord>(raw)
            .map_err(|err| StoreError::Internal(format!("decode flush_record: {err}")));
    }
    if raw.len() < FLUSH_RECORD_BIN_HEADER_LEN {
        return Err(StoreError::Internal(
            "decode flush_record: truncated binary header".to_string(),
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&raw[1..33]);
    let mut tx_bytes = [0u8; 32];
    tx_bytes.copy_from_slice(&raw[33..65]);
    let chain_timestamp =
        i64::from_le_bytes(raw[65..73].try_into().map_err(|_| {
            StoreError::Internal("decode flush_record: chain_timestamp".to_string())
        })?);
    let flush_timestamp =
        i64::from_le_bytes(raw[73..81].try_into().map_err(|_| {
            StoreError::Internal("decode flush_record: flush_timestamp".to_string())
        })?);
    let server_timestamp =
        i64::from_le_bytes(raw[81..89].try_into().map_err(|_| {
            StoreError::Internal("decode flush_record: server_timestamp".to_string())
        })?);
    let has_conf = raw[89];
    if has_conf > 1 {
        return Err(StoreError::Internal(
            "decode flush_record: invalid confirmations tag".to_string(),
        ));
    }
    let conf_val = i32::from_le_bytes(
        raw[90..94]
            .try_into()
            .map_err(|_| StoreError::Internal("decode flush_record: confirmations".to_string()))?,
    );
    let confirmations = if has_conf == 1 { Some(conf_val) } else { None };
    let count = u32::from_le_bytes(
        raw[94..98]
            .try_into()
            .map_err(|_| StoreError::Internal("decode flush_record: hash count".to_string()))?,
    );
    let count_usize = usize::try_from(count).map_err(|_| {
        StoreError::Internal("decode flush_record: hash count overflow".to_string())
    })?;
    let expected_len = count_usize
        .checked_mul(32)
        .and_then(|n| n.checked_add(FLUSH_RECORD_BIN_HEADER_LEN))
        .ok_or_else(|| {
            StoreError::Internal("decode flush_record: expected size overflow".to_string())
        })?;
    if raw.len() != expected_len {
        return Err(StoreError::Internal(format!(
            "decode flush_record: length mismatch (got {}, expected {expected_len})",
            raw.len()
        )));
    }
    let mut hashes = Vec::with_capacity(count_usize);
    let mut pos = FLUSH_RECORD_BIN_HEADER_LEN;
    for _ in 0..count_usize {
        let end = pos.saturating_add(32);
        let mut d = [0u8; 32];
        d.copy_from_slice(&raw[pos..end]);
        hashes.push(d);
        pos = end;
    }
    Ok(FlushRecord {
        root,
        hashes,
        tx: Hash(tx_bytes),
        chain_timestamp,
        flush_timestamp,
        confirmations,
        server_timestamp,
    })
}

/// Returns the digest count of a binary v1 `FLUSH_RECORDS` entry in `O(1)`
/// without decoding its digest array (returns `None` for legacy JSON entries).
pub(crate) fn peek_flush_record_digest_count(raw: &[u8]) -> Option<usize> {
    if raw.first() != Some(&FLUSH_RECORD_BIN_V1) || raw.len() < FLUSH_RECORD_BIN_HEADER_LEN {
        return None;
    }
    let count = u32::from_le_bytes(raw[94..98].try_into().ok()?);
    usize::try_from(count).ok()
}

/// Outcome of [`finalize_flush_record_bytes`].
pub(crate) enum FinalizeFlushOutcome {
    /// Stored record's transaction hash did not match `expected_tx`.
    TxMismatch,
    /// Record was already finalized with the returned `chain_timestamp`.
    AlreadyFinalized(i64),
    /// Record was updated in place; persist the returned bytes and timestamp.
    Updated(Vec<u8>, i64),
}

/// Updates `chain_timestamp` on a stored `FLUSH_RECORDS` payload if its `tx`
/// matches `expected_tx` and its current `chain_timestamp == 0`.
///
/// For binary v1 records this updates the 8-byte header field directly without
/// decoding or re-encoding the digest list.
pub(crate) fn finalize_flush_record_bytes(
    raw: &[u8],
    expected_tx: Hash,
    chain_timestamp: i64,
) -> Result<FinalizeFlushOutcome, StoreError> {
    if raw.first() == Some(&FLUSH_RECORD_BIN_V1) && raw.len() >= FLUSH_RECORD_BIN_HEADER_LEN {
        if &raw[33..65] != expected_tx.0.as_slice() {
            return Ok(FinalizeFlushOutcome::TxMismatch);
        }
        let existing_ts = i64::from_le_bytes(
            raw[65..73]
                .try_into()
                .map_err(|_| StoreError::Internal("decode flush_record: chain_ts".to_string()))?,
        );
        if existing_ts != 0 {
            return Ok(FinalizeFlushOutcome::AlreadyFinalized(existing_ts));
        }
        let mut updated = raw.to_vec();
        updated[65..73].copy_from_slice(&chain_timestamp.to_le_bytes());
        return Ok(FinalizeFlushOutcome::Updated(updated, chain_timestamp));
    }

    let mut fr = decode_flush_record(raw)?;
    if fr.tx != expected_tx {
        return Ok(FinalizeFlushOutcome::TxMismatch);
    }
    if fr.chain_timestamp != 0 {
        return Ok(FinalizeFlushOutcome::AlreadyFinalized(fr.chain_timestamp));
    }
    fr.chain_timestamp = chain_timestamp;
    let payload = encode_flush_record(&fr)?;
    Ok(FinalizeFlushOutcome::Updated(payload, chain_timestamp))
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

    /// Looks up collection membership and anchor details for `timestamps`,
    /// failing fast with [`StoreError::PayloadTooLarge`] before cloning or
    /// loading digests once the estimated JSON response size exceeds
    /// `max_response_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::PayloadTooLarge`] when the response would exceed
    /// `max_response_bytes`, or another [`StoreError`] on database or wallet
    /// failure.
    fn get_timestamps_bounded(
        &self,
        timestamps: &[i64],
        max_response_bytes: usize,
    ) -> Result<Vec<TimestampResult>, StoreError> {
        let _ = max_response_bytes;
        self.get_timestamps(timestamps)
    }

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
