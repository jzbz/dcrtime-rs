// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust ACID `redb` implementation of [`crate::Backend`].

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dcroxide_chainhash::Hash;
use dcrtime_api::format_bucket_dir;
use dcrtime_merkle::{Branch, Digest, auth_path, tree as merkle_tree};
use dcrtimed_wallet::{AnchorWallet, TxLookupResult};
use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};

use crate::{
    Backend, DEFAULT_BUCKET_DURATION_SECS, DEFAULT_FLUSH_OFFSET_SECS, ERROR_EXISTS,
    ERROR_NOT_ALLOWED, ERROR_NOT_FOUND, ERROR_OK, FlushRecord, FsckOptions, GetBalanceResult,
    GetResult, LastAnchorResult, PutResult, StoreError, TimestampResult, resolve_db_file,
};

/// All existing hourly bucket timestamps (`bucket_ts -> ()`).
pub(crate) const BUCKETS: TableDefinition<i64, ()> = TableDefinition::new("buckets");
/// All digests per bucket (`(bucket_ts, digest) -> received_ts`).
pub(crate) const BUCKET_DIGESTS: TableDefinition<(i64, &[u8; 32]), i64> =
    TableDefinition::new("bucket_digests");
/// JSON-encoded [`FlushRecord`] per flushed bucket (`bucket_ts -> json_bytes`).
pub(crate) const FLUSH_RECORDS: TableDefinition<i64, &[u8]> = TableDefinition::new("flush_records");
/// Global reverse index of flushed digests (`digest -> bucket_ts`).
pub(crate) const GLOBAL_DIGESTS: TableDefinition<&[u8; 32], i64> =
    TableDefinition::new("global_digests");

/// Injectable clock returning current UTC UNIX seconds.
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Optional callback invoked when `RedbBackend` logs operational events.
pub type LogFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Configuration for [`RedbBackend`].
#[derive(Clone)]
pub struct RedbBackendConfig {
    /// Allow clients to query timestamp collections and `/v2/last-digests`.
    pub enable_collections: bool,
    /// Minimum confirmations required before finalizing `chaintimestamp`.
    pub confirmations: i32,
    /// Maximum number of digests returned by `/v2/last-digests`.
    pub max_digests: i32,
    /// Bucket rounding duration in seconds (defaults to `3600` = 1 hour).
    pub bucket_duration_secs: i64,
    /// Optional wallet used for anchoring, confirmation lookup, and balance.
    pub wallet: Option<Arc<dyn AnchorWallet>>,
    /// Injectable clock (defaults to `SystemTime::now`).
    pub clock: ClockFn,
    /// Optional info logger callback.
    pub log_info: Option<LogFn>,
    /// Optional error logger callback.
    pub log_error: Option<LogFn>,
}

impl Default for RedbBackendConfig {
    fn default() -> Self {
        Self {
            enable_collections: false,
            confirmations: 6,
            max_digests: 20,
            bucket_duration_secs: DEFAULT_BUCKET_DURATION_SECS,
            wallet: None,
            clock: Arc::new(system_now_secs),
            log_info: None,
            log_error: None,
        }
    }
}

fn system_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Computes the exact delay until the next scheduled flush (`HH:00:10 UTC` by
/// default, matching upstream `"10 0 * * * *"`).
#[must_use]
pub fn next_flush_delay(now: SystemTime, interval_secs: i64, offset_secs: i64) -> Duration {
    let interval = interval_secs.max(1);
    let offset = offset_secs.rem_euclid(interval);
    let elapsed = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let now_secs = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
    let now_nanos = elapsed.subsec_nanos();

    let bucket_start = now_secs.div_euclid(interval).saturating_mul(interval);
    let candidate = bucket_start.saturating_add(offset);
    let target_secs = if now_secs < candidate {
        candidate
    } else {
        candidate.saturating_add(interval)
    };

    let diff_secs = u64::try_from(target_secs.saturating_sub(now_secs)).unwrap_or(1);
    if now_nanos == 0 {
        Duration::from_secs(diff_secs)
    } else if diff_secs > 0 {
        Duration::new(
            diff_secs.saturating_sub(1),
            1_000_000_000u32.saturating_sub(now_nanos),
        )
    } else {
        Duration::from_secs(u64::try_from(interval).unwrap_or(DEFAULT_BUCKET_DURATION_SECS as u64))
    }
}

/// Computes the next default hourly flush delay (`:00:10 UTC`).
#[must_use]
pub fn next_hourly_flush_delay(now: SystemTime) -> Duration {
    next_flush_delay(now, DEFAULT_BUCKET_DURATION_SECS, DEFAULT_FLUSH_OFFSET_SECS)
}

enum LazyFlushError {
    NotEnoughConfirmations(TxLookupResult),
    InvalidConfirmations,
    Other(String),
}

/// Pure-Rust ACID `redb` timestamp store backend.
pub struct RedbBackend {
    lock: RwLock<()>,
    lazy_write_lock: Mutex<()>,
    db: Database,
    cfg: RedbBackendConfig,
}

impl RedbBackend {
    /// Opens or creates `dcrtime.redb` under `root` and initializes all tables.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the directory or database cannot be created or
    /// opened.
    pub fn open(root: &Path, cfg: RedbBackendConfig) -> Result<Self, StoreError> {
        let db_path = resolve_db_file(root);
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                StoreError::Internal(format!("create data dir {}: {err}", parent.display()))
            })?;
        }
        let db = Database::create(&db_path).map_err(|err| {
            StoreError::Internal(format!("open redb {}: {err}", db_path.display()))
        })?;
        init_tables(&db)?;
        Ok(Self {
            lock: RwLock::new(()),
            lazy_write_lock: Mutex::new(()),
            db,
            cfg,
        })
    }

    /// Opens an existing `dcrtime.redb` under `root` (failing if it does not
    /// exist), used by `dcrtimed dumpdb`, `fsck`, and `unflush`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the database file does not exist or cannot be
    /// opened.
    pub fn open_existing(root: &Path) -> Result<Self, StoreError> {
        let db_path = resolve_db_file(root);
        if !db_path.is_file() {
            return Err(StoreError::Internal(format!(
                "database does not exist: {}",
                db_path.display()
            )));
        }
        let db = Database::open(&db_path).map_err(|err| {
            StoreError::Internal(format!("open redb {}: {err}", db_path.display()))
        })?;
        init_tables(&db)?;
        Ok(Self {
            lock: RwLock::new(()),
            lazy_write_lock: Mutex::new(()),
            db,
            cfg: RedbBackendConfig::default(),
        })
    }

    /// Creates a brand-new `dcrtime.redb` under `root` (failing if it already
    /// exists), used by `dcrtimed dumpdb --restore`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the destination already exists or cannot be
    /// created.
    pub fn create_new(root: &Path) -> Result<Self, StoreError> {
        let db_path = resolve_db_file(root);
        if db_path.exists() {
            return Err(StoreError::Internal(format!(
                "destination database already exists: {}",
                db_path.display()
            )));
        }
        Self::open(root, RedbBackendConfig::default())
    }

    pub(crate) fn db(&self) -> &Database {
        &self.db
    }

    fn log_info(&self, msg: &str) {
        if let Some(ref f) = self.cfg.log_info {
            f(msg);
        }
    }

    fn log_error(&self, msg: &str) {
        if let Some(ref f) = self.cfg.log_error {
            f(msg);
        }
    }

    /// Returns the current collection bucket timestamp (UTC rounded down to
    /// `bucket_duration_secs`).
    #[must_use]
    pub fn now_bucket(&self) -> i64 {
        let dur = self.cfg.bucket_duration_secs.max(1);
        let now = (self.cfg.clock)();
        now.div_euclid(dur).saturating_mul(dur)
    }

    /// Returns `true` if `ts` already has a [`FlushRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database read error.
    pub fn is_flushed(&self, ts: i64) -> Result<bool, StoreError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
        let flush_tbl = rtx
            .open_table(FLUSH_RECORDS)
            .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
        Ok(flush_tbl
            .get(ts)
            .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
            .is_some())
    }

    /// Flushes a single bucket `ts` directly (also used by tests).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if anchoring or database commit fails.
    pub fn flush_bucket(&self, ts: i64) -> Result<bool, StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.flush_bucket_locked(ts)
    }

    fn flush_bucket_locked(&self, ts: i64) -> Result<bool, StoreError> {
        let (already_flushed, hashes) = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            if flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                .is_some()
            {
                return Ok(false);
            }
            let bd_tbl = rtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
            let mut hashes = Vec::new();
            let lo = (ts, &[0u8; 32]);
            let hi = (ts, &[0xffu8; 32]);
            for entry in bd_tbl
                .range(lo..=hi)
                .map_err(|err| StoreError::Internal(format!("range bucket_digests: {err}")))?
            {
                let (k, _) = entry
                    .map_err(|err| StoreError::Internal(format!("read bucket_digest: {err}")))?;
                let (_, hash) = k.value();
                hashes.push(*hash);
            }
            (false, hashes)
        };
        let _ = already_flushed;

        if hashes.is_empty() {
            return Ok(false);
        }

        let mt = merkle_tree(&hashes);
        let root = mt
            .last()
            .copied()
            .flatten()
            .ok_or_else(|| StoreError::Internal("empty merkle tree".to_string()))?;
        let sorted_hashes: Vec<Digest> = mt[..hashes.len()].iter().filter_map(|opt| *opt).collect();

        let tx = if let Some(ref wallet) = self.cfg.wallet {
            let tx_hash = wallet
                .construct_and_publish(root)
                .map_err(|err| StoreError::Internal(format!("flush Construct tx: {err}")))?;
            self.log_info(&format!(
                "Flush timestamp: {} digests {} merkle: {} tx: {}",
                format_bucket_dir(ts),
                sorted_hashes.len(),
                dcrtime_api::encode_hex_lower(&root),
                tx_hash
            ));
            tx_hash
        } else {
            Hash::default()
        };

        let fr = FlushRecord {
            root,
            hashes: sorted_hashes.clone(),
            tx,
            chain_timestamp: 0,
            flush_timestamp: (self.cfg.clock)(),
            confirmations: None,
            server_timestamp: ts,
        };
        let payload = serde_json::to_vec(&fr)
            .map_err(|err| StoreError::Internal(format!("encode flush record: {err}")))?;

        let wtx = self
            .db
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin flush write: {err}")))?;
        {
            let mut global_tbl = wtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;
            let mut flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;

            for h in &sorted_hashes {
                global_tbl
                    .insert(h, ts)
                    .map_err(|err| StoreError::Internal(format!("insert global_digest: {err}")))?;
            }
            flush_tbl
                .insert(ts, payload.as_slice())
                .map_err(|err| StoreError::Internal(format!("insert flush_record: {err}")))?;
        }
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit flush write: {err}")))?;

        Ok(true)
    }

    fn lazy_flush(
        &self,
        dbts: i64,
        fr: &mut FlushRecord,
    ) -> Result<Option<TxLookupResult>, LazyFlushError> {
        let Some(ref wallet) = self.cfg.wallet else {
            return Ok(None);
        };
        let res = wallet.lookup_tx(fr.tx).map_err(LazyFlushError::Other)?;
        if res.confirmations == -1 {
            return Err(LazyFlushError::InvalidConfirmations);
        }
        if res.confirmations < self.cfg.confirmations {
            return Err(LazyFlushError::NotEnoughConfirmations(res));
        }

        fr.chain_timestamp = res.timestamp;
        let payload = serde_json::to_vec(fr)
            .map_err(|err| LazyFlushError::Other(format!("encode flush record: {err}")))?;

        let _lw = self
            .lazy_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let wtx = self
            .db
            .begin_write()
            .map_err(|err| LazyFlushError::Other(format!("begin lazy_flush write: {err}")))?;
        {
            let mut flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| LazyFlushError::Other(format!("open flush_records: {err}")))?;
            flush_tbl
                .insert(dbts, payload.as_slice())
                .map_err(|err| LazyFlushError::Other(format!("update flush_record: {err}")))?;
        }
        wtx.commit()
            .map_err(|err| LazyFlushError::Other(format!("commit lazy_flush write: {err}")))?;

        self.log_info(&format!(
            "Flushed anchor timestamp: {} {}",
            fr.tx, res.timestamp
        ));

        Ok(Some(res))
    }

    fn get_timestamp_internal(&self, ts: i64) -> Result<TimestampResult, StoreError> {
        let mut res = TimestampResult {
            timestamp: ts,
            error_code: ERROR_NOT_FOUND,
            ..TimestampResult::default()
        };

        let (bucket_exists, maybe_fr, unflushed_digests) = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let buckets_tbl = rtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let exists = buckets_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get bucket: {err}")))?
                .is_some();
            if !exists {
                return Ok(res);
            }
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            if let Some(raw) = flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
            {
                let fr: FlushRecord = serde_json::from_slice(raw.value())
                    .map_err(|err| StoreError::Internal(format!("decode flush_record: {err}")))?;
                (true, Some(fr), Vec::new())
            } else {
                let bd_tbl = rtx
                    .open_table(BUCKET_DIGESTS)
                    .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
                let mut digests = Vec::new();
                let lo = (ts, &[0u8; 32]);
                let hi = (ts, &[0xffu8; 32]);
                for entry in bd_tbl
                    .range(lo..=hi)
                    .map_err(|err| StoreError::Internal(format!("range bucket_digests: {err}")))?
                {
                    let (k, _) = entry.map_err(|err| {
                        StoreError::Internal(format!("read bucket_digest: {err}"))
                    })?;
                    let (_, h) = k.value();
                    digests.push(*h);
                }
                (true, None, digests)
            }
        };

        if !bucket_exists {
            return Ok(res);
        }

        if let Some(mut fr) = maybe_fr {
            res.error_code = ERROR_OK;
            res.tx = fr.tx;
            res.merkle_root = fr.root;
            res.digests = fr.hashes.clone();
            res.flush_timestamp = fr.flush_timestamp;

            if fr.chain_timestamp == 0 {
                match self.lazy_flush(ts, &mut fr) {
                    Ok(_) => {}
                    Err(LazyFlushError::NotEnoughConfirmations(lfr)) => {
                        res.confirmations = Some(lfr.confirmations);
                        res.min_confirmations = self.cfg.confirmations;
                    }
                    Err(LazyFlushError::InvalidConfirmations) => {
                        self.log_error(&format!("{}: Confirmations = -1", fr.tx));
                        return Err(StoreError::Internal("invalid confirmations".to_string()));
                    }
                    Err(LazyFlushError::Other(msg)) => {
                        return Err(StoreError::Internal(msg));
                    }
                }
            }
            res.anchored_timestamp = fr.chain_timestamp;
            return Ok(res);
        }

        res.error_code = ERROR_OK;
        res.digests = unflushed_digests;
        Ok(res)
    }

    fn get_digest_internal(&self, now_ts: i64, digest: Digest) -> Result<GetResult, StoreError> {
        let mut res = GetResult {
            digest,
            ..GetResult::default()
        };

        // 1. Check global database (flushed digests).
        let global_hit: Option<(i64, FlushRecord)> = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let global_tbl = rtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;
            if let Some(v) = global_tbl
                .get(&digest)
                .map_err(|err| StoreError::Internal(format!("get global_digest: {err}")))?
            {
                let dbts = v.value();
                let flush_tbl = rtx
                    .open_table(FLUSH_RECORDS)
                    .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
                let raw = flush_tbl
                    .get(dbts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                    .ok_or_else(|| {
                        StoreError::Internal(format!(
                            "missing flush record for flushed bucket {dbts}"
                        ))
                    })?;
                let fr: FlushRecord = serde_json::from_slice(raw.value())
                    .map_err(|err| StoreError::Internal(format!("decode flush_record: {err}")))?;
                Some((dbts, fr))
            } else {
                None
            }
        };

        if let Some((dbts, mut fr)) = global_hit {
            res.error_code = ERROR_OK;
            res.tx = fr.tx;
            res.merkle_root = fr.root;
            res.merkle_path = auth_path(&fr.hashes, &digest).unwrap_or_default();
            res.timestamp = if fr.server_timestamp != 0 {
                fr.server_timestamp
            } else {
                dbts
            };
            res.flush_timestamp = fr.flush_timestamp;

            if fr.chain_timestamp == 0 {
                match self.lazy_flush(dbts, &mut fr) {
                    Ok(_) => {}
                    Err(LazyFlushError::NotEnoughConfirmations(lfr)) => {
                        res.confirmations = Some(lfr.confirmations);
                        res.min_confirmations = self.cfg.confirmations;
                    }
                    Err(LazyFlushError::InvalidConfirmations) => {
                        self.log_error(&format!("{}: Confirmations = -1", fr.tx));
                        return Err(StoreError::Internal("invalid confirmations".to_string()));
                    }
                    Err(LazyFlushError::Other(msg)) => {
                        return Err(StoreError::Internal(msg));
                    }
                }
            }
            res.anchored_timestamp = fr.chain_timestamp;
            return Ok(res);
        }

        // 2. Check current bucket and any other unflushed buckets.
        let found_unflushed: Option<i64> = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let bd_tbl = rtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
            if bd_tbl
                .get((now_ts, &digest))
                .map_err(|err| StoreError::Internal(format!("get current bucket digest: {err}")))?
                .is_some()
            {
                Some(now_ts)
            } else {
                let buckets_tbl = rtx
                    .open_table(BUCKETS)
                    .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
                let flush_tbl = rtx
                    .open_table(FLUSH_RECORDS)
                    .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
                let mut found = None;
                for entry in buckets_tbl
                    .iter()
                    .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                    .rev()
                {
                    let (k, _) =
                        entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                    let b_ts = k.value();
                    if b_ts == now_ts {
                        continue;
                    }
                    let is_flushed = flush_tbl
                        .get(b_ts)
                        .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                        .is_some();
                    if is_flushed {
                        continue;
                    }
                    if bd_tbl
                        .get((b_ts, &digest))
                        .map_err(|err| {
                            StoreError::Internal(format!("get previous bucket digest: {err}"))
                        })?
                        .is_some()
                    {
                        found = Some(b_ts);
                        break;
                    }
                }
                found
            }
        };

        if let Some(bucket_ts) = found_unflushed {
            res.error_code = ERROR_OK;
            res.timestamp = bucket_ts;
            res.anchored_timestamp = 0;
            return Ok(res);
        }

        res.error_code = ERROR_NOT_FOUND;
        Ok(res)
    }
}

impl Backend for RedbBackend {
    fn get(&self, digests: &[Digest]) -> Result<Vec<GetResult>, StoreError> {
        let _rguard = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ts = self.now_bucket();
        let mut results = Vec::with_capacity(digests.len());
        for &d in digests {
            results.push(self.get_digest_internal(now_ts, d)?);
        }
        Ok(results)
    }

    fn get_timestamps(&self, timestamps: &[i64]) -> Result<Vec<TimestampResult>, StoreError> {
        let _rguard = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut results = Vec::with_capacity(timestamps.len());
        for &ts in timestamps {
            if self.cfg.enable_collections {
                results.push(self.get_timestamp_internal(ts)?);
            } else {
                results.push(TimestampResult {
                    timestamp: ts,
                    error_code: ERROR_NOT_ALLOWED,
                    ..TimestampResult::default()
                });
            }
        }
        Ok(results)
    }

    fn last_digests(&self, n: i32) -> Result<Vec<GetResult>, StoreError> {
        if n < 0 || n > self.cfg.max_digests {
            return Err(StoreError::InvalidRequest(format!(
                "invalid number {n} of digests requested. Max is: {}",
                self.cfg.max_digests
            )));
        }
        let target = usize::try_from(n).unwrap_or(0);
        if target == 0 || !self.cfg.enable_collections {
            return Ok(Vec::new());
        }

        let _rguard = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let bucket_timestamps: Vec<i64> = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let buckets_tbl = rtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let mut out = Vec::new();
            for entry in buckets_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                .rev()
            {
                let (k, _) =
                    entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                out.push(k.value());
            }
            out
        };

        let mut results = Vec::with_capacity(target);
        for ts in bucket_timestamps {
            if results.len() >= target {
                break;
            }
            let res = self.get_timestamp_internal(ts)?;
            let is_flushed = res.flush_timestamp != 0;
            for &digest in &res.digests {
                let merkle_path = if is_flushed {
                    auth_path(&res.digests, &digest).unwrap_or_default()
                } else {
                    Branch::default()
                };
                results.push(GetResult {
                    digest,
                    error_code: res.error_code,
                    timestamp: res.timestamp,
                    confirmations: res.confirmations,
                    min_confirmations: res.min_confirmations,
                    anchored_timestamp: res.anchored_timestamp,
                    flush_timestamp: res.flush_timestamp,
                    tx: res.tx,
                    merkle_root: res.merkle_root,
                    merkle_path,
                });
                if results.len() >= target {
                    break;
                }
            }
        }
        Ok(results)
    }

    fn put(&self, hashes: &[Digest]) -> Result<(i64, Vec<PutResult>), StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let ts = self.now_bucket();
        let mut results = Vec::with_capacity(hashes.len());
        let mut seen_in_batch: HashSet<Digest> = HashSet::with_capacity(hashes.len());

        let wtx = self
            .db
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin put write: {err}")))?;
        {
            let mut buckets_tbl = wtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let mut bd_tbl = wtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
            let flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let global_tbl = wtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;

            // Pre-collect other unflushed buckets once per batch.
            let mut other_unflushed_buckets = Vec::new();
            for entry in buckets_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                .rev()
            {
                let (k, _) =
                    entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                let b_ts = k.value();
                if b_ts == ts {
                    continue;
                }
                if flush_tbl
                    .get(b_ts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                    .is_none()
                {
                    other_unflushed_buckets.push(b_ts);
                }
            }

            let mut any_inserted = false;
            for &hash in hashes {
                if !seen_in_batch.insert(hash) {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                // 1. Check current bucket
                if bd_tbl
                    .get((ts, &hash))
                    .map_err(|err| StoreError::Internal(format!("check current bucket: {err}")))?
                    .is_some()
                {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                // 2. Check global database
                if global_tbl
                    .get(&hash)
                    .map_err(|err| StoreError::Internal(format!("check global db: {err}")))?
                    .is_some()
                {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                // 3. Check previous unflushed buckets
                let mut found_prev = false;
                for &b_ts in &other_unflushed_buckets {
                    if bd_tbl
                        .get((b_ts, &hash))
                        .map_err(|err| {
                            StoreError::Internal(format!("check previous bucket: {err}"))
                        })?
                        .is_some()
                    {
                        found_prev = true;
                        break;
                    }
                }
                if found_prev {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                // Accept digest into current bucket
                bd_tbl
                    .insert((ts, &hash), ts)
                    .map_err(|err| StoreError::Internal(format!("insert bucket_digest: {err}")))?;
                any_inserted = true;
                results.push(PutResult {
                    digest: hash,
                    error_code: ERROR_OK,
                });
            }

            if any_inserted {
                buckets_tbl
                    .insert(ts, ())
                    .map_err(|err| StoreError::Internal(format!("insert bucket: {err}")))?;
            }
        }
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit put write: {err}")))?;

        Ok((ts, results))
    }

    fn do_flush(&self) -> Result<usize, StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ts = self.now_bucket();

        let candidates: Vec<i64> = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let buckets_tbl = rtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let mut out = Vec::new();
            for entry in buckets_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                .rev()
            {
                let (k, _) =
                    entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                let b_ts = k.value();
                if b_ts >= now_ts {
                    continue;
                }
                if flush_tbl
                    .get(b_ts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                    .is_none()
                {
                    out.push(b_ts);
                }
            }
            out
        };

        let mut flushed = 0usize;
        for ts in candidates {
            match self.flush_bucket_locked(ts) {
                Ok(true) => flushed = flushed.saturating_add(1),
                Ok(false) => {}
                Err(err) => {
                    self.log_error(&format!("flush {}: {err}", format_bucket_dir(ts)));
                }
            }
        }
        Ok(flushed)
    }

    fn dump(&self, writer: &mut dyn Write, verbose: bool) -> Result<(), StoreError> {
        let _rguard = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.dump_to_writer(writer, verbose)
    }

    fn fsck(&self, options: &FsckOptions) -> Result<(), StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.run_fsck(options)
    }

    fn get_balance(&self) -> Result<GetBalanceResult, StoreError> {
        let Some(ref wallet) = self.cfg.wallet else {
            return Err(StoreError::Internal("no wallet configured".to_string()));
        };
        let b = wallet.get_balance().map_err(StoreError::Internal)?;
        Ok(GetBalanceResult {
            total: b.total,
            spendable: b.spendable,
            unconfirmed: b.unconfirmed,
        })
    }

    fn last_anchor(&self) -> Result<LastAnchorResult, StoreError> {
        let _rguard = self
            .lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ts = self.now_bucket();

        let latest: Option<(i64, FlushRecord)> = {
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let buckets_tbl = rtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let mut found = None;
            for entry in buckets_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                .rev()
            {
                let (k, _) =
                    entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                let b_ts = k.value();
                if b_ts == now_ts {
                    continue;
                }
                if let Some(raw) = flush_tbl
                    .get(b_ts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                {
                    let fr: FlushRecord = serde_json::from_slice(raw.value()).map_err(|err| {
                        StoreError::Internal(format!("decode flush_record: {err}"))
                    })?;
                    found = Some((b_ts, fr));
                    break;
                }
            }
            found
        };

        let Some((flushed_ts, mut fr)) = latest else {
            return Ok(LastAnchorResult::default());
        };

        let mut out = LastAnchorResult {
            tx: fr.tx,
            chain_timestamp: fr.chain_timestamp,
            block_hash: String::new(),
            block_height: 0,
        };

        if self.cfg.wallet.is_some() {
            match self.lazy_flush(flushed_ts, &mut fr) {
                Ok(Some(info)) => {
                    out.chain_timestamp = fr.chain_timestamp;
                    out.block_hash = info.block_hash.to_string();
                    out.block_height = info.block_height;
                }
                Ok(None) => {}
                Err(LazyFlushError::NotEnoughConfirmations(info)) => {
                    out.chain_timestamp = fr.chain_timestamp;
                    out.block_hash = info.block_hash.to_string();
                    out.block_height = info.block_height;
                }
                Err(LazyFlushError::InvalidConfirmations) => {
                    return Err(StoreError::Internal("invalid confirmations".to_string()));
                }
                Err(LazyFlushError::Other(msg)) => {
                    return Err(StoreError::Internal(msg));
                }
            }
        }

        Ok(out)
    }

    fn close(&self) {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref wallet) = self.cfg.wallet {
            wallet.close();
        }
    }
}

fn init_tables(db: &Database) -> Result<(), StoreError> {
    let wtx = db
        .begin_write()
        .map_err(|err| StoreError::Internal(format!("init tables write tx: {err}")))?;
    {
        let _ = wtx
            .open_table(BUCKETS)
            .map_err(|err| StoreError::Internal(format!("init buckets table: {err}")))?;
        let _ = wtx
            .open_table(BUCKET_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("init bucket_digests table: {err}")))?;
        let _ = wtx
            .open_table(FLUSH_RECORDS)
            .map_err(|err| StoreError::Internal(format!("init flush_records table: {err}")))?;
        let _ = wtx
            .open_table(GLOBAL_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("init global_digests table: {err}")))?;
    }
    wtx.commit()
        .map_err(|err| StoreError::Internal(format!("commit init tables: {err}")))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "bounded test counters")]
mod tests {
    use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};

    use dcrtime_merkle::verify_digest_inclusion;
    use dcrtimed_wallet::WalletBalance;

    use super::*;

    struct MockWallet {
        tx_counter: AtomicI64,
        confirmations: AtomicI32,
        block_timestamp: AtomicI64,
    }

    impl MockWallet {
        fn new() -> Self {
            Self {
                tx_counter: AtomicI64::new(1),
                confirmations: AtomicI32::new(0),
                block_timestamp: AtomicI64::new(1_700_005_000),
            }
        }
    }

    impl AnchorWallet for MockWallet {
        fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
            let n = self.tx_counter.fetch_add(1, Ordering::SeqCst);
            let mut h = merkle_root;
            h[0] ^= (n & 0xff) as u8;
            Ok(Hash(h))
        }

        fn lookup_tx(&self, _tx: Hash) -> Result<TxLookupResult, String> {
            let confs = self.confirmations.load(Ordering::SeqCst);
            Ok(TxLookupResult {
                block_hash: Hash([0x77u8; 32]),
                timestamp: self.block_timestamp.load(Ordering::SeqCst),
                confirmations: confs,
                block_height: if confs > 0 { 42 } else { 0 },
            })
        }

        fn get_balance(&self) -> Result<WalletBalance, String> {
            Ok(WalletBalance {
                total: 100_000_000,
                spendable: 90_000_000,
                unconfirmed: 10_000_000,
            })
        }

        fn close(&self) {}
    }

    fn make_hashes(start: u8, count: usize) -> Vec<Digest> {
        (0..count)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = start.wrapping_add(i as u8);
                h[1] = 0xAA;
                h
            })
            .collect()
    }

    #[test]
    fn put_get_flush_lazy_flush_and_bug_fixes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_123)); // inside bucket 1_699_999_200
        let clock_c = Arc::clone(&clock_val);
        let wallet = Arc::new(MockWallet::new());

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                max_digests: 20,
                bucket_duration_secs: 3600,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clock_c.load(Ordering::SeqCst)),
                log_info: None,
                log_error: None,
            },
        )
        .expect("open store");

        let b0 = store.now_bucket();
        let h1 = make_hashes(0, 5);

        // Intra-batch duplicate returns [OK, Exists] instead of [OK, OK].
        let (ts_dup, pr_dup) = store.put(&[h1[0], h1[0]]).expect("put dup");
        assert_eq!(ts_dup, b0);
        assert_eq!(pr_dup[0].error_code, ERROR_OK);
        assert_eq!(pr_dup[1].error_code, ERROR_EXISTS);

        let (ts0, pr0) = store.put(&h1).expect("put batch");
        assert_eq!(ts0, b0);
        assert_eq!(pr0[0].error_code, ERROR_EXISTS);
        for p in &pr0[1..] {
            assert_eq!(p.error_code, ERROR_OK);
        }

        // Unflushed Get returns real servertimestamp (not 0).
        let grs = store.get(&h1).expect("get unflushed");
        for g in &grs {
            assert_eq!(g.error_code, ERROR_OK);
            assert_eq!(g.timestamp, b0);
            assert_eq!(g.anchored_timestamp, 0);
            assert!(g.merkle_path.is_empty());
        }

        // Unflushed LastDigests must emit empty MerklePath and not fail verification.
        let ld_unflushed = store.last_digests(3).expect("last digests unflushed");
        assert_eq!(ld_unflushed.len(), 3);
        for d in &ld_unflushed {
            assert_eq!(d.flush_timestamp, 0);
            assert!(d.merkle_path.is_empty());
        }

        // Advance time 1 hour without flushing yet.
        clock_val.fetch_add(3600, Ordering::SeqCst);
        let b1 = store.now_bucket();
        assert_eq!(b1, b0 + 3600);

        // Put mixed [existing_from_prev, brand_new]: batch ts must stay b1 (not overwritten by b0!).
        let brand_new = make_hashes(100, 1)[0];
        let (ts_mix, pr_mix) = store.put(&[h1[0], brand_new]).expect("put mixed");
        assert_eq!(ts_mix, b1);
        assert_eq!(pr_mix[0].error_code, ERROR_EXISTS);
        assert_eq!(pr_mix[1].error_code, ERROR_OK);

        // Flush flushes b0 and skips current b1.
        let flushed = store.do_flush().expect("do_flush");
        assert_eq!(flushed, 1);
        assert!(store.is_flushed(b0).expect("is_flushed b0"));
        assert!(!store.is_flushed(b1).expect("is_flushed b1"));

        // Confirming state (confirmations = 2 < 6): exposes Confirmations + MinConfirmations.
        wallet.confirmations.store(2, Ordering::SeqCst);
        let grs_conf = store.get(&h1).expect("get confirming");
        for g in &grs_conf {
            assert_eq!(g.error_code, ERROR_OK);
            assert_eq!(g.timestamp, b0);
            assert_ne!(g.flush_timestamp, 0);
            assert_eq!(g.anchored_timestamp, 0);
            assert_eq!(g.confirmations, Some(2));
            assert_eq!(g.min_confirmations, 6);
            verify_digest_inclusion(&g.merkle_path, &g.digest, &g.merkle_root)
                .expect("valid merkle branch");
        }

        // Finalize confirmations (6 >= 6): lazy_flush persists chain_timestamp.
        wallet.confirmations.store(6, Ordering::SeqCst);
        let grs_final = store.get(&h1).expect("get finalized");
        for g in &grs_final {
            assert_eq!(g.anchored_timestamp, 1_700_005_000);
            assert_eq!(g.confirmations, None);
        }

        // LastDigests returns flush_timestamp and valid MerklePath for flushed bucket.
        let ld = store.last_digests(10).expect("last digests");
        assert_eq!(ld.len(), 6); // 1 in b1 (unflushed) + 5 in b0 (flushed)
        assert_eq!(ld[0].timestamp, b1);
        assert!(ld[0].merkle_path.is_empty());
        for d in &ld[1..] {
            assert_eq!(d.timestamp, b0);
            assert_ne!(d.flush_timestamp, 0);
            verify_digest_inclusion(&d.merkle_path, &d.digest, &d.merkle_root)
                .expect("valid last_digests branch");
        }

        // LastAnchor & GetBalance
        let la = store.last_anchor().expect("last anchor");
        assert_eq!(la.chain_timestamp, 1_700_005_000);
        assert_eq!(la.block_height, 42);
        let bal = store.get_balance().expect("balance");
        assert_eq!(bal.spendable, 90_000_000);
    }

    #[test]
    fn dump_restore_fsck_and_unflush_roundtrip() {
        let tmp1 = tempfile::tempdir().expect("tmp1");
        let tmp2 = tempfile::tempdir().expect("tmp2");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clock_c = Arc::clone(&clock_val);

        let store = RedbBackend::open(
            tmp1.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                max_digests: 20,
                bucket_duration_secs: 3600,
                wallet: None,
                clock: Arc::new(move || clock_c.load(Ordering::SeqCst)),
                log_info: None,
                log_error: None,
            },
        )
        .expect("open store");

        let b0 = store.now_bucket();
        let hashes = make_hashes(10, 4);
        store.put(&hashes).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        // Dump JSON stream with simulated Go `=== Root:` header prepended.
        let mut dump_bytes = b"=== Root: /var/lib/dcrtimed/data/mainnet\n".to_vec();
        store.dump(&mut dump_bytes, false).expect("dump json");

        // Restore into a brand-new RedbBackend and verify full fidelity.
        let restored = RedbBackend::create_new(tmp2.path()).expect("create_new");
        let count = restored
            .restore_from_reader(&dump_bytes[..], false)
            .expect("restore");
        assert!(count >= 9); // 1 flush + 4 bucket digests + 4 global digests

        let grs = restored.get(&hashes).expect("get from restored");
        for g in &grs {
            assert_eq!(g.error_code, ERROR_OK);
            assert_eq!(g.timestamp, b0);
            verify_digest_inclusion(&g.merkle_path, &g.digest, &g.merkle_root)
                .expect("restored merkle proof");
        }

        // Offline fsck on clean restored DB succeeds.
        let journal_path = tmp2.path().join("fsck-journal.json");
        restored
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: false,
                url: String::new(),
                offline: true,
                file: Some(journal_path.clone()),
                ca_pem: None,
            })
            .expect("clean fsck");
        assert!(journal_path.is_file());

        // Inject anomalies: empty bucket + duplicate unflushed digest across two buckets.
        let empty_ts = b0 + 7200;
        let dup_ts1 = b0 + 10800;
        let dup_ts2 = b0 + 14400;
        let dup_hash = [0xEEu8; 32];
        {
            let wtx = restored.db().begin_write().expect("wtx");
            {
                let mut bt = wtx.open_table(BUCKETS).expect("bt");
                let mut bd = wtx.open_table(BUCKET_DIGESTS).expect("bd");
                bt.insert(empty_ts, ()).expect("empty");
                bt.insert(dup_ts1, ()).expect("dup1");
                bt.insert(dup_ts2, ()).expect("dup2");
                bd.insert((dup_ts1, &dup_hash), dup_ts1).expect("ins1");
                bd.insert((dup_ts2, &dup_hash), dup_ts2).expect("ins2");
            }
            wtx.commit().expect("commit");
        }

        // Fix anomalies via fsck --fix
        restored
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: true,
                url: String::new(),
                offline: true,
                file: Some(journal_path.clone()),
                ca_pem: None,
            })
            .expect("fsck fix");

        let journal_text = std::fs::read_to_string(&journal_path).expect("read journal");
        assert!(journal_text.contains("deletetimestamp"));
        assert!(journal_text.contains("deleteduplicate"));

        // Unflush b0: removes flush record + global index entries cleanly, and fsck stays clean!
        assert_eq!(
            restored.unflush_bucket(b0, false).expect("unflush"),
            "unflushed"
        );
        assert!(!restored.is_flushed(b0).expect("not flushed"));
        restored
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: false,
                url: String::new(),
                offline: true,
                file: None,
                ca_pem: None,
            })
            .expect("fsck after unflush");
    }

    #[test]
    fn hourly_flush_delay_hits_00_10_utc() {
        // 12:00:05 UTC -> 5 seconds until 12:00:10 UTC
        let t1 = UNIX_EPOCH + Duration::from_secs(3600 * 12 + 5);
        assert_eq!(next_hourly_flush_delay(t1), Duration::from_secs(5));

        // 12:00:10 UTC -> 3600 seconds until 13:00:10 UTC
        let t2 = UNIX_EPOCH + Duration::from_secs(3600 * 12 + 10);
        assert_eq!(next_hourly_flush_delay(t2), Duration::from_secs(3600));

        // 12:30:00 UTC -> 1810 seconds until 13:00:10 UTC
        let t3 = UNIX_EPOCH + Duration::from_secs(3600 * 12 + 1800);
        assert_eq!(next_hourly_flush_delay(t3), Duration::from_secs(1810));
    }
}
