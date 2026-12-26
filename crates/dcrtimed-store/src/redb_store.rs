// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust ACID `redb` implementation of [`crate::Backend`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcroxide_chainhash::Hash;
use dcrtime_api::format_bucket_dir;
use dcrtime_merkle::{Branch, Digest, MAX_MERKLE_LEAVES, MerkleTree};
use dcrtimed_wallet::{AnchorWallet, TxLookupResult};
use redb::{
    Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _,
    TableDefinition,
};

use crate::{
    Backend, DEFAULT_BUCKET_DURATION_SECS, DEFAULT_FLUSH_OFFSET_SECS, ERROR_EXISTS,
    ERROR_NOT_ALLOWED, ERROR_NOT_FOUND, ERROR_OK, FinalizeFlushOutcome, FlushRecord, FsckOptions,
    GetBalanceResult, GetResult, LastAnchorResult, PutResult, StoreError, TimestampResult,
    decode_flush_record, encode_flush_record, finalize_flush_record_bytes,
    peek_flush_record_digest_count, resolve_db_file,
};

/// Default TTL for caching unconfirmed/confirming wallet transaction lookups.
pub const DEFAULT_TX_LOOKUP_CACHE_TTL: Duration = Duration::from_secs(10);
/// Default maximum digests allowed in a single hourly bucket, matching
/// [`dcrtime_merkle::MAX_MERKLE_LEAVES`] so every flushed bucket remains
/// verifiable by all clients.
pub const DEFAULT_MAX_BUCKET_DIGESTS: usize = MAX_MERKLE_LEAVES as usize;

const MAX_CACHED_BUCKETS: usize = 32;
const MAX_CACHED_DIGESTS: usize = DEFAULT_MAX_BUCKET_DIGESTS;
const MAX_TX_LOOKUP_CACHE_ENTRIES: usize = 256;
const MAX_ERROR_CACHE_TTL: Duration = Duration::from_secs(2);

/// All existing hourly bucket timestamps (`bucket_ts -> ()`).
pub(crate) const BUCKETS: TableDefinition<i64, ()> = TableDefinition::new("buckets");
/// All digests per bucket (`(bucket_ts, digest) -> received_ts`).
pub(crate) const BUCKET_DIGESTS: TableDefinition<(i64, &[u8; 32]), i64> =
    TableDefinition::new("bucket_digests");
/// Compact binary v1 (or legacy JSON) encoded [`FlushRecord`] per flushed bucket.
pub(crate) const FLUSH_RECORDS: TableDefinition<i64, &[u8]> = TableDefinition::new("flush_records");
/// Global reverse index of flushed digests (`digest -> bucket_ts`).
pub(crate) const GLOBAL_DIGESTS: TableDefinition<&[u8; 32], i64> =
    TableDefinition::new("global_digests");
/// Reverse index of unflushed digests (`digest -> bucket_ts`) for O(1) duplicate
/// and pending-digest lookups regardless of unflushed bucket backlog.
pub(crate) const UNFLUSHED_DIGESTS: TableDefinition<&[u8; 32], i64> =
    TableDefinition::new("unflushed_digests");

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
    /// Maximum number of digests accepted in a single hourly bucket (clamped to
    /// `1..=DEFAULT_MAX_BUCKET_DIGESTS`).
    pub max_bucket_digests: usize,
    /// Cache TTL for confirming wallet transaction lookups (set to
    /// [`Duration::ZERO`] to disable confirming TTL caching in tests).
    pub tx_lookup_cache_ttl: Duration,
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
            max_bucket_digests: DEFAULT_MAX_BUCKET_DIGESTS,
            tx_lookup_cache_ttl: DEFAULT_TX_LOOKUP_CACHE_TTL,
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

type FlushCacheEntry = (Arc<FlushRecord>, Option<Arc<MerkleTree>>);

struct CachedFlush {
    fr: Arc<FlushRecord>,
    tree: Option<Arc<MerkleTree>>,
    last_used: u64,
}

#[derive(Default)]
struct FlushCache {
    clock: u64,
    total_digests: usize,
    entries: HashMap<i64, CachedFlush>,
}

impl FlushCache {
    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    fn get(&mut self, ts: i64) -> Option<FlushCacheEntry> {
        let tick = self.next_tick();
        let entry = self.entries.get_mut(&ts)?;
        entry.last_used = tick;
        Some((Arc::clone(&entry.fr), entry.tree.as_ref().map(Arc::clone)))
    }

    fn insert(&mut self, ts: i64, fr: Arc<FlushRecord>, tree: Option<Arc<MerkleTree>>) {
        let count = fr.hashes.len();
        if count > MAX_CACHED_DIGESTS {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&ts)
            && existing.fr.tx == fr.tx
            && existing.fr.root == fr.root
            && existing.fr.chain_timestamp != 0
            && fr.chain_timestamp == 0
        {
            if existing.tree.is_none() && tree.is_some() {
                existing.tree = tree;
            }
            self.clock = self.clock.saturating_add(1);
            existing.last_used = self.clock;
            return;
        }
        self.remove(ts);
        while !self.entries.is_empty()
            && (self.entries.len() >= MAX_CACHED_BUCKETS
                || self.total_digests.saturating_add(count) > MAX_CACHED_DIGESTS)
        {
            let Some((&oldest_ts, _)) = self.entries.iter().min_by_key(|(_, v)| v.last_used) else {
                break;
            };
            self.remove(oldest_ts);
        }
        let tick = self.next_tick();
        self.total_digests = self.total_digests.saturating_add(count);
        self.entries.insert(
            ts,
            CachedFlush {
                fr,
                tree,
                last_used: tick,
            },
        );
    }

    fn set_tree(&mut self, ts: i64, expected_root: Digest, tree: Arc<MerkleTree>) {
        if let Some(entry) = self.entries.get_mut(&ts)
            && entry.fr.root == expected_root
        {
            entry.tree = Some(tree);
        }
    }

    fn update_chain_timestamp(&mut self, ts: i64, expected_tx: Hash, chain_timestamp: i64) {
        if let Some(entry) = self.entries.get_mut(&ts)
            && entry.fr.tx == expected_tx
        {
            let mut updated = (*entry.fr).clone();
            updated.chain_timestamp = chain_timestamp;
            entry.fr = Arc::new(updated);
        }
    }

    fn remove(&mut self, ts: i64) {
        if let Some(old) = self.entries.remove(&ts) {
            self.total_digests = self.total_digests.saturating_sub(old.fr.hashes.len());
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_digests = 0;
    }
}

struct InFlightSlot {
    result: Mutex<Option<Result<TxLookupResult, String>>>,
    cv: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: Option<Result<TxLookupResult, String>>) {
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(outcome.unwrap_or_else(|| Err("wallet lookup aborted".to_string())));
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<TxLookupResult, String> {
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.is_none() {
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        guard
            .clone()
            .unwrap_or_else(|| Err("wallet lookup aborted".to_string()))
    }
}

#[derive(Clone)]
struct CachedTxEntry {
    outcome: Result<TxLookupResult, String>,
    fetched_at: Instant,
    finalized: bool,
    last_used: u64,
}

#[derive(Default)]
struct TxLookupState {
    clock: u64,
    cache: HashMap<Hash, CachedTxEntry>,
    in_flight: HashMap<Hash, Arc<InFlightSlot>>,
}

#[derive(Default)]
struct TxLookupCoalescer {
    state: Mutex<TxLookupState>,
}

struct TxInFlightCleanup<'a> {
    coalescer: &'a TxLookupCoalescer,
    tx: Hash,
    slot: Arc<InFlightSlot>,
    completed: bool,
}

impl Drop for TxInFlightCleanup<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let mut st = self
                .coalescer
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.in_flight.remove(&self.tx);
            drop(st);
            self.slot.complete(None);
        }
    }
}

impl TxLookupCoalescer {
    fn is_valid_outcome(outcome: &Result<TxLookupResult, String>) -> bool {
        matches!(outcome, Ok(info) if info.confirmations >= 0)
    }

    fn lookup(
        &self,
        wallet: &dyn AnchorWallet,
        tx: Hash,
        min_confirmations: i32,
        ttl: Duration,
    ) -> Result<TxLookupResult, String> {
        let slot = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = st.cache.get(&tx).cloned() {
                let fresh = if entry.finalized {
                    true
                } else {
                    let effective_ttl = if Self::is_valid_outcome(&entry.outcome) {
                        ttl
                    } else {
                        ttl.min(MAX_ERROR_CACHE_TTL)
                    };
                    !effective_ttl.is_zero() && entry.fetched_at.elapsed() < effective_ttl
                };
                if fresh {
                    st.clock = st.clock.saturating_add(1);
                    let tick = st.clock;
                    if let Some(e) = st.cache.get_mut(&tx) {
                        e.last_used = tick;
                    }
                    return entry.outcome;
                }
            }

            if let Some(existing_slot) = st.in_flight.get(&tx).cloned() {
                drop(st);
                return existing_slot.wait();
            }

            let new_slot = Arc::new(InFlightSlot::new());
            st.in_flight.insert(tx, Arc::clone(&new_slot));
            new_slot
        };

        let mut guard = TxInFlightCleanup {
            coalescer: self,
            tx,
            slot: Arc::clone(&slot),
            completed: false,
        };

        let outcome = wallet.lookup_tx(tx);
        let finalized = matches!(
            &outcome,
            Ok(info) if info.confirmations >= 0 && info.confirmations >= min_confirmations
        );
        let should_cache = finalized
            || if Self::is_valid_outcome(&outcome) {
                !ttl.is_zero()
            } else {
                !ttl.min(MAX_ERROR_CACHE_TTL).is_zero()
            };

        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.in_flight.remove(&tx);
            if should_cache {
                if !st.cache.contains_key(&tx)
                    && st.cache.len() >= MAX_TX_LOOKUP_CACHE_ENTRIES
                    && let Some((&oldest_tx, _)) = st.cache.iter().min_by_key(|(_, v)| v.last_used)
                {
                    st.cache.remove(&oldest_tx);
                }
                st.clock = st.clock.saturating_add(1);
                let tick = st.clock;
                st.cache.insert(
                    tx,
                    CachedTxEntry {
                        outcome: outcome.clone(),
                        fetched_at: Instant::now(),
                        finalized,
                        last_used: tick,
                    },
                );
            }
        }

        guard.completed = true;
        slot.complete(Some(outcome.clone()));
        outcome
    }

    fn evict(&self, tx: &Hash) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.cache.remove(tx);
    }

    fn clear(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.cache.clear();
    }
}

struct InFlightFlushGuard<'a> {
    set: &'a Mutex<HashSet<i64>>,
    ts: i64,
}

impl Drop for InFlightFlushGuard<'_> {
    fn drop(&mut self) {
        let mut g = self
            .set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.remove(&self.ts);
    }
}

enum BucketConfirmStatus {
    Finalized(i64),
    Confirming(i32),
}

/// Pure-Rust ACID `redb` timestamp store backend.
pub struct RedbBackend {
    lock: RwLock<()>,
    unflushed_buckets: RwLock<BTreeSet<i64>>,
    bucket_counts: Mutex<HashMap<i64, usize>>,
    flush_cache: Mutex<FlushCache>,
    tx_lookup: TxLookupCoalescer,
    in_flight_flushes: Mutex<HashSet<i64>>,
    pending_anchors: Mutex<HashMap<(i64, Digest), Hash>>,
    db: Database,
    cfg: RedbBackendConfig,
    #[cfg(test)]
    fail_next_flush_commit: std::sync::atomic::AtomicBool,
}

impl RedbBackend {
    fn from_db(db: Database, cfg: RedbBackendConfig) -> Result<Self, StoreError> {
        init_tables(&db)?;
        let unflushed = load_unflushed_buckets(&db)?;
        backfill_unflushed_digests_if_needed(&db, &unflushed)?;
        Ok(Self {
            lock: RwLock::new(()),
            unflushed_buckets: RwLock::new(unflushed),
            bucket_counts: Mutex::new(HashMap::new()),
            flush_cache: Mutex::new(FlushCache::default()),
            tx_lookup: TxLookupCoalescer::default(),
            in_flight_flushes: Mutex::new(HashSet::new()),
            pending_anchors: Mutex::new(HashMap::new()),
            db,
            cfg,
            #[cfg(test)]
            fail_next_flush_commit: std::sync::atomic::AtomicBool::new(false),
        })
    }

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
        Self::from_db(db, cfg)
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
        Self::from_db(db, RedbBackendConfig::default())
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

    pub(crate) fn read_lock(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn write_lock(&self) -> std::sync::RwLockWriteGuard<'_, ()> {
        self.lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Rebuilds in-memory indexes and clears caches after offline or bulk
    /// database mutations (`fsck`, `restore`).
    pub(crate) fn sync_indexes_and_caches(&self) -> Result<(), StoreError> {
        let fresh = load_unflushed_buckets(&self.db)?;
        sync_unflushed_digests(&self.db, &fresh)?;
        {
            let mut idx = self
                .unflushed_buckets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *idx = fresh;
        }
        {
            let mut counts = self
                .bucket_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts.clear();
        }
        {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.clear();
        }
        self.tx_lookup.clear();
        Ok(())
    }

    /// Updates in-memory index and caches after `unflush_bucket`.
    pub(crate) fn note_bucket_unflushed(&self, ts: i64, tx: &Hash, reset_only: bool) {
        {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.remove(ts);
        }
        self.tx_lookup.evict(tx);
        {
            let mut counts = self
                .bucket_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts.remove(&ts);
        }
        if !reset_only {
            let mut idx = self
                .unflushed_buckets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.insert(ts);
        }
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
    /// Performs wallet transaction construction and broadcast outside the
    /// global store lock under a per-bucket in-flight guard, and caches any
    /// broadcast transaction hash across failed commits so retries never
    /// broadcast a duplicate anchor transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if anchoring or database commit fails.
    pub fn flush_bucket(&self, ts: i64) -> Result<bool, StoreError> {
        let _in_flight = {
            let mut set = self
                .in_flight_flushes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !set.insert(ts) {
                return Ok(false);
            }
            InFlightFlushGuard {
                set: &self.in_flight_flushes,
                ts,
            }
        };

        // Phase 1: short read lock to verify unflushed state and snapshot digests.
        let hashes = {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            hashes
        };

        if hashes.is_empty() {
            return Ok(false);
        }

        // Phase 2 (no store lock held): build Merkle tree and broadcast anchor tx.
        let mt = MerkleTree::from_leaves(&hashes)
            .ok_or_else(|| StoreError::Internal("empty merkle tree".to_string()))?;
        let root = mt.root();
        let sorted_hashes = mt.sorted_leaves().to_vec();

        let tx = if let Some(ref wallet) = self.cfg.wallet {
            let existing_tx = {
                let pending = self
                    .pending_anchors
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                pending.get(&(ts, root)).copied()
            };
            if let Some(reused_tx) = existing_tx {
                reused_tx
            } else {
                let tx_hash = wallet
                    .construct_and_publish(root)
                    .map_err(|err| StoreError::Internal(format!("flush Construct tx: {err}")))?;
                {
                    let mut pending = self
                        .pending_anchors
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    pending.insert((ts, root), tx_hash);
                }
                self.log_info(&format!(
                    "Flush timestamp: {} digests {} merkle: {} tx: {}",
                    format_bucket_dir(ts),
                    sorted_hashes.len(),
                    dcrtime_api::encode_hex_lower(&root),
                    tx_hash
                ));
                tx_hash
            }
        } else {
            Hash::default()
        };

        let fr = FlushRecord {
            root,
            hashes: sorted_hashes,
            tx,
            chain_timestamp: 0,
            flush_timestamp: (self.cfg.clock)(),
            confirmations: None,
            server_timestamp: ts,
        };
        let payload = encode_flush_record(&fr)?;

        // Phase 3: short write lock to re-verify state and commit atomically.
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        #[cfg(test)]
        if self
            .fail_next_flush_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StoreError::Internal(
                "injected flush commit failure".to_string(),
            ));
        }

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
            let mut ud_tbl = wtx
                .open_table(UNFLUSHED_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;

            if flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                .is_some()
            {
                let mut pending = self
                    .pending_anchors
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                pending.remove(&(ts, root));
                return Ok(false);
            }

            for h in &fr.hashes {
                global_tbl
                    .insert(h, ts)
                    .map_err(|err| StoreError::Internal(format!("insert global_digest: {err}")))?;
                ud_tbl.remove(h).map_err(|err| {
                    StoreError::Internal(format!("remove unflushed_digest: {err}"))
                })?;
            }
            flush_tbl
                .insert(ts, payload.as_slice())
                .map_err(|err| StoreError::Internal(format!("insert flush_record: {err}")))?;
        }
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit flush write: {err}")))?;

        {
            let mut pending = self
                .pending_anchors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.remove(&(ts, root));
        }
        {
            let mut counts = self
                .bucket_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts.remove(&ts);
        }
        {
            let mut idx = self
                .unflushed_buckets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.remove(&ts);
        }
        {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(ts, Arc::new(fr), Some(Arc::new(mt)));
        }

        Ok(true)
    }

    fn lookup_tx_coalesced(&self, tx: Hash) -> Result<Option<TxLookupResult>, StoreError> {
        let Some(ref wallet) = self.cfg.wallet else {
            return Ok(None);
        };
        self.tx_lookup
            .lookup(
                wallet.as_ref(),
                tx,
                self.cfg.confirmations,
                self.cfg.tx_lookup_cache_ttl,
            )
            .map(Some)
            .map_err(StoreError::Internal)
    }

    fn finalize_flush_record_if_needed(
        &self,
        dbts: i64,
        expected_tx: Hash,
        chain_timestamp: i64,
    ) -> Result<(), StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let wtx = self
            .db
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin lazy_flush write: {err}")))?;
        let mut persisted = false;
        let mut final_chain_ts: Option<i64> = None;
        {
            let mut flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let existing_raw = flush_tbl
                .get(dbts)
                .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                .map(|v| v.value().to_vec());
            if let Some(raw) = existing_raw {
                match finalize_flush_record_bytes(&raw, expected_tx, chain_timestamp)? {
                    FinalizeFlushOutcome::TxMismatch => {}
                    FinalizeFlushOutcome::AlreadyFinalized(ts_val) => {
                        final_chain_ts = Some(ts_val);
                    }
                    FinalizeFlushOutcome::Updated(payload, ts_val) => {
                        flush_tbl.insert(dbts, payload.as_slice()).map_err(|err| {
                            StoreError::Internal(format!("update flush_record: {err}"))
                        })?;
                        persisted = true;
                        final_chain_ts = Some(ts_val);
                    }
                }
            }
        }
        if persisted {
            wtx.commit()
                .map_err(|err| StoreError::Internal(format!("commit lazy_flush write: {err}")))?;
        }
        if let Some(ts_val) = final_chain_ts {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.update_chain_timestamp(dbts, expected_tx, ts_val);
        }
        if persisted {
            self.log_info(&format!(
                "Flushed anchor timestamp: {expected_tx} {chain_timestamp}"
            ));
        }
        Ok(())
    }

    fn resolve_confirming_buckets(
        &self,
        confirming: &BTreeMap<i64, Hash>,
    ) -> Result<HashMap<i64, BucketConfirmStatus>, StoreError> {
        let mut resolved = HashMap::with_capacity(confirming.len());
        if self.cfg.wallet.is_none() || confirming.is_empty() {
            return Ok(resolved);
        }
        for (&dbts, &tx) in confirming {
            let Some(info) = self.lookup_tx_coalesced(tx)? else {
                continue;
            };
            if info.confirmations < 0 {
                self.log_error(&format!("{tx}: Confirmations = {}", info.confirmations));
                return Err(StoreError::Internal("invalid confirmations".to_string()));
            }
            if info.confirmations < self.cfg.confirmations {
                resolved.insert(dbts, BucketConfirmStatus::Confirming(info.confirmations));
            } else {
                self.finalize_flush_record_if_needed(dbts, tx, info.timestamp)?;
                resolved.insert(dbts, BucketConfirmStatus::Finalized(info.timestamp));
            }
        }
        Ok(resolved)
    }

    /// Loads and decodes a [`FlushRecord`] without holding `self.lock.read()`,
    /// using `redb`'s MVCC snapshot reader on cache misses so writers are never
    /// starved by decoding large flush records.
    fn load_flush_record_unlocked(&self, ts: i64) -> Result<Option<FlushCacheEntry>, StoreError> {
        let cached = {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.get(ts)
        };
        if let Some(hit) = cached {
            return Ok(Some(hit));
        }

        let rtx = self
            .db
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read flush_record: {err}")))?;
        let flush_tbl = rtx
            .open_table(FLUSH_RECORDS)
            .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
        let Some(raw) = flush_tbl
            .get(ts)
            .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
        else {
            return Ok(None);
        };
        let fr = Arc::new(decode_flush_record(raw.value())?);
        drop(raw);
        drop(flush_tbl);
        drop(rtx);

        {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(ts, Arc::clone(&fr), None);
        }
        Ok(Some((fr, None)))
    }

    /// Returns a cached or freshly built [`MerkleTree`] for a flushed bucket
    /// outside the store lock and caches it in [`FlushCache`].
    fn ensure_merkle_tree(
        &self,
        ts: i64,
        fr: &FlushRecord,
        cached_tree: Option<Arc<MerkleTree>>,
    ) -> Option<Arc<MerkleTree>> {
        if cached_tree.is_some() {
            return cached_tree;
        }
        let built = MerkleTree::from_sorted_leaves(&fr.hashes).map(Arc::new);
        if let Some(ref mt) = built {
            let mut cache = self
                .flush_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.set_tree(ts, fr.root, Arc::clone(mt));
        }
        built
    }

    fn cached_flush_digest_count(&self, ts: i64) -> Option<usize> {
        let cache = self
            .flush_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.entries.get(&ts).map(|e| e.fr.hashes.len())
    }
}

impl Backend for RedbBackend {
    fn get(&self, digests: &[Digest]) -> Result<Vec<GetResult>, StoreError> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }

        // Deduplicate requested digests while preserving output positions.
        let mut unique_digests: Vec<Digest> = Vec::with_capacity(digests.len());
        let mut seen: HashMap<Digest, usize> = HashMap::with_capacity(digests.len());
        let mut orig_map: Vec<usize> = Vec::with_capacity(digests.len());
        for &d in digests {
            if let Some(&idx) = seen.get(&d) {
                orig_map.push(idx);
            } else {
                let idx = unique_digests.len();
                seen.insert(d, idx);
                unique_digests.push(d);
                orig_map.push(idx);
            }
        }

        let mut unique_results: Vec<GetResult> = unique_digests
            .iter()
            .map(|&digest| GetResult {
                digest,
                ..GetResult::default()
            })
            .collect();
        let mut flushed_groups: BTreeMap<i64, Vec<usize>> = BTreeMap::new();

        // Phase 1: short store read lock — look up index entries only (no
        // FlushRecord decoding, no Merkle tree builds, no per-bucket probing).
        {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let global_tbl = rtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;
            let ud_tbl = rtx
                .open_table(UNFLUSHED_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;

            for (idx, &digest) in unique_digests.iter().enumerate() {
                if let Some(v) = global_tbl
                    .get(&digest)
                    .map_err(|err| StoreError::Internal(format!("get global_digest: {err}")))?
                {
                    flushed_groups.entry(v.value()).or_default().push(idx);
                } else if let Some(v) = ud_tbl
                    .get(&digest)
                    .map_err(|err| StoreError::Internal(format!("get unflushed_digest: {err}")))?
                {
                    unique_results[idx].error_code = ERROR_OK;
                    unique_results[idx].timestamp = v.value();
                    unique_results[idx].anchored_timestamp = 0;
                } else {
                    unique_results[idx].error_code = ERROR_NOT_FOUND;
                }
            }
        }

        // Phase 2 (no store lock held): process one flushed bucket at a time so
        // peak memory never pins more than one active bucket per request.
        let mut confirming_buckets: BTreeMap<i64, Hash> = BTreeMap::new();
        let mut pending_indices: Vec<(usize, i64)> = Vec::new();
        for (dbts, indices) in flushed_groups {
            let Some((fr, tree_opt)) = self.load_flush_record_unlocked(dbts)? else {
                return Err(StoreError::Internal(format!(
                    "missing flush record for flushed bucket {dbts}"
                )));
            };
            let tree = self.ensure_merkle_tree(dbts, &fr, tree_opt);
            let server_ts = if fr.server_timestamp != 0 {
                fr.server_timestamp
            } else {
                dbts
            };
            let is_confirming =
                fr.chain_timestamp == 0 && fr.tx != Hash::default() && self.cfg.wallet.is_some();
            if is_confirming {
                confirming_buckets.insert(dbts, fr.tx);
            }
            for idx in indices {
                let res = &mut unique_results[idx];
                res.error_code = ERROR_OK;
                res.tx = fr.tx;
                res.merkle_root = fr.root;
                res.timestamp = server_ts;
                res.flush_timestamp = fr.flush_timestamp;
                res.anchored_timestamp = fr.chain_timestamp;
                res.merkle_path = tree
                    .as_ref()
                    .map(|mt| mt.auth_path(&res.digest))
                    .unwrap_or_default();
                if is_confirming {
                    pending_indices.push((idx, dbts));
                }
            }
        }

        let resolved = self.resolve_confirming_buckets(&confirming_buckets)?;
        for (idx, dbts) in pending_indices {
            if let Some(status) = resolved.get(&dbts) {
                match *status {
                    BucketConfirmStatus::Finalized(chain_ts) => {
                        unique_results[idx].anchored_timestamp = chain_ts;
                    }
                    BucketConfirmStatus::Confirming(confs) => {
                        unique_results[idx].confirmations = Some(confs);
                        unique_results[idx].min_confirmations = self.cfg.confirmations;
                    }
                }
            }
        }

        // Phase 3: restore caller order without cloning when all inputs are unique.
        if unique_results.len() == orig_map.len() {
            Ok(unique_results)
        } else {
            let mut out = Vec::with_capacity(orig_map.len());
            for idx in orig_map {
                out.push(unique_results[idx].clone());
            }
            Ok(out)
        }
    }

    fn get_timestamps(&self, timestamps: &[i64]) -> Result<Vec<TimestampResult>, StoreError> {
        self.get_timestamps_bounded(timestamps, usize::MAX)
    }

    fn get_timestamps_bounded(
        &self,
        timestamps: &[i64],
        max_response_bytes: usize,
    ) -> Result<Vec<TimestampResult>, StoreError> {
        const ENTRY_OVERHEAD_BYTES: usize = 220;
        const DIGEST_JSON_BYTES: usize = 67;

        if timestamps.is_empty() {
            return Ok(Vec::new());
        }
        if !self.cfg.enable_collections {
            return Ok(timestamps
                .iter()
                .map(|&ts| TimestampResult {
                    timestamp: ts,
                    error_code: ERROR_NOT_ALLOWED,
                    ..TimestampResult::default()
                })
                .collect());
        }

        let mut unique_ts: Vec<i64> = Vec::with_capacity(timestamps.len());
        let mut occurrences: Vec<usize> = Vec::with_capacity(timestamps.len());
        let mut seen: HashMap<i64, usize> = HashMap::with_capacity(timestamps.len());
        let mut orig_map: Vec<usize> = Vec::with_capacity(timestamps.len());
        for &ts in timestamps {
            if let Some(&idx) = seen.get(&ts) {
                occurrences[idx] = occurrences[idx].saturating_add(1);
                orig_map.push(idx);
            } else {
                let idx = unique_ts.len();
                seen.insert(ts, idx);
                unique_ts.push(ts);
                occurrences.push(1);
                orig_map.push(idx);
            }
        }

        #[derive(Clone, Copy)]
        enum TsBucketState {
            Missing,
            Flushed,
            Unflushed,
        }

        // Phase 1: short read lock to classify buckets and fail fast on binary
        // or cached flush records whose digest counts already exceed the limit.
        let mut states: Vec<TsBucketState> = Vec::with_capacity(unique_ts.len());
        {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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

            let mut pre_est: usize = 64;
            for (u_idx, &ts) in unique_ts.iter().enumerate() {
                let mult = occurrences[u_idx];
                pre_est = pre_est.saturating_add(ENTRY_OVERHEAD_BYTES.saturating_mul(mult));
                if pre_est > max_response_bytes {
                    return Err(StoreError::PayloadTooLarge);
                }

                let exists = buckets_tbl
                    .get(ts)
                    .map_err(|err| StoreError::Internal(format!("get bucket: {err}")))?
                    .is_some();
                if !exists {
                    states.push(TsBucketState::Missing);
                    continue;
                }

                if let Some(raw) = flush_tbl
                    .get(ts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                {
                    if let Some(count) = self
                        .cached_flush_digest_count(ts)
                        .or_else(|| peek_flush_record_digest_count(raw.value()))
                    {
                        pre_est = pre_est.saturating_add(
                            count.saturating_mul(DIGEST_JSON_BYTES).saturating_mul(mult),
                        );
                        if pre_est > max_response_bytes {
                            return Err(StoreError::PayloadTooLarge);
                        }
                    }
                    states.push(TsBucketState::Flushed);
                } else {
                    states.push(TsBucketState::Unflushed);
                }
            }
        }

        // Phase 2 (no store lock held during FlushRecord decoding): load one
        // bucket at a time, enforcing the response size budget before cloning
        // or collecting digests.
        let mut confirming_buckets: BTreeMap<i64, Hash> = BTreeMap::new();
        let mut unique_results: Vec<(TimestampResult, Option<i64>)> =
            Vec::with_capacity(unique_ts.len());
        let mut estimated_bytes: usize = 64;

        for (u_idx, (&ts, &state)) in unique_ts.iter().zip(&states).enumerate() {
            let mult = occurrences[u_idx];
            estimated_bytes =
                estimated_bytes.saturating_add(ENTRY_OVERHEAD_BYTES.saturating_mul(mult));
            if estimated_bytes > max_response_bytes {
                return Err(StoreError::PayloadTooLarge);
            }

            let mut res = TimestampResult {
                timestamp: ts,
                error_code: ERROR_NOT_FOUND,
                ..TimestampResult::default()
            };

            match state {
                TsBucketState::Missing => {
                    unique_results.push((res, None));
                }
                TsBucketState::Flushed => {
                    if let Some((fr, _)) = self.load_flush_record_unlocked(ts)? {
                        let digest_bytes = fr
                            .hashes
                            .len()
                            .saturating_mul(DIGEST_JSON_BYTES)
                            .saturating_mul(mult);
                        estimated_bytes = estimated_bytes.saturating_add(digest_bytes);
                        if estimated_bytes > max_response_bytes {
                            return Err(StoreError::PayloadTooLarge);
                        }
                        res.error_code = ERROR_OK;
                        res.tx = fr.tx;
                        res.merkle_root = fr.root;
                        res.digests = fr.hashes.clone();
                        res.flush_timestamp = fr.flush_timestamp;
                        res.anchored_timestamp = fr.chain_timestamp;
                        let pending_bucket = if fr.chain_timestamp == 0
                            && fr.tx != Hash::default()
                            && self.cfg.wallet.is_some()
                        {
                            confirming_buckets.insert(ts, fr.tx);
                            Some(ts)
                        } else {
                            None
                        };
                        unique_results.push((res, pending_bucket));
                    } else {
                        unique_results.push((res, None));
                    }
                }
                TsBucketState::Unflushed => {
                    let rtx = self
                        .db
                        .begin_read()
                        .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
                    let bd_tbl = rtx.open_table(BUCKET_DIGESTS).map_err(|err| {
                        StoreError::Internal(format!("open bucket_digests: {err}"))
                    })?;
                    let mut digests = Vec::new();
                    let lo = (ts, &[0u8; 32]);
                    let hi = (ts, &[0xffu8; 32]);
                    let per_digest_bytes = DIGEST_JSON_BYTES.saturating_mul(mult);
                    for entry in bd_tbl.range(lo..=hi).map_err(|err| {
                        StoreError::Internal(format!("range bucket_digests: {err}"))
                    })? {
                        let (k, _) = entry.map_err(|err| {
                            StoreError::Internal(format!("read bucket_digest: {err}"))
                        })?;
                        estimated_bytes = estimated_bytes.saturating_add(per_digest_bytes);
                        if estimated_bytes > max_response_bytes {
                            return Err(StoreError::PayloadTooLarge);
                        }
                        let (_, h) = k.value();
                        digests.push(*h);
                    }
                    res.error_code = ERROR_OK;
                    res.digests = digests;
                    unique_results.push((res, None));
                }
            }
        }

        // Phase 3 (no store lock held): coalesce wallet confirmation checks.
        let resolved = self.resolve_confirming_buckets(&confirming_buckets)?;
        for (res, pending_bucket) in &mut unique_results {
            if let Some(ts) = pending_bucket
                && let Some(status) = resolved.get(ts)
            {
                match *status {
                    BucketConfirmStatus::Finalized(chain_ts) => {
                        res.anchored_timestamp = chain_ts;
                    }
                    BucketConfirmStatus::Confirming(confs) => {
                        res.confirmations = Some(confs);
                        res.min_confirmations = self.cfg.confirmations;
                    }
                }
            }
        }

        if unique_results.len() == orig_map.len() {
            Ok(unique_results.into_iter().map(|(r, _)| r).collect())
        } else {
            let mut out = Vec::with_capacity(orig_map.len());
            for idx in orig_map {
                out.push(unique_results[idx].0.clone());
            }
            Ok(out)
        }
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

        enum PlannedBucket {
            Flushed(i64),
            Unflushed(i64, Vec<Digest>),
        }

        // Phase 1: short read lock — plan newest buckets without decoding any
        // FlushRecord under the lock.
        let mut plan: Vec<PlannedBucket> = Vec::new();
        {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            let bd_tbl = rtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;

            let mut planned_count = 0usize;
            for entry in buckets_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
                .rev()
            {
                if planned_count >= target {
                    break;
                }
                let (k, _) =
                    entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
                let ts = k.value();

                if let Some(raw) = flush_tbl
                    .get(ts)
                    .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                {
                    let count = self
                        .cached_flush_digest_count(ts)
                        .or_else(|| peek_flush_record_digest_count(raw.value()))
                        .unwrap_or(1);
                    planned_count = planned_count.saturating_add(count);
                    plan.push(PlannedBucket::Flushed(ts));
                } else {
                    let remaining = target.saturating_sub(planned_count);
                    let mut digests = Vec::with_capacity(remaining);
                    let lo = (ts, &[0u8; 32]);
                    let hi = (ts, &[0xffu8; 32]);
                    for b_entry in bd_tbl.range(lo..=hi).map_err(|err| {
                        StoreError::Internal(format!("range bucket_digests: {err}"))
                    })? {
                        let (bk, _) = b_entry.map_err(|err| {
                            StoreError::Internal(format!("read bucket_digest: {err}"))
                        })?;
                        let (_, digest) = bk.value();
                        digests.push(*digest);
                        if digests.len() >= remaining {
                            break;
                        }
                    }
                    planned_count = planned_count.saturating_add(digests.len());
                    plan.push(PlannedBucket::Unflushed(ts, digests));
                }
            }
        }

        // Phase 2 (no store lock held): decode and build Merkle paths one
        // bucket at a time, then coalesce wallet confirmation checks.
        let mut confirming_buckets: BTreeMap<i64, Hash> = BTreeMap::new();
        let mut results: Vec<(GetResult, Option<i64>)> = Vec::with_capacity(target);

        for item in plan {
            if results.len() >= target {
                break;
            }
            match item {
                PlannedBucket::Flushed(ts) => {
                    let Some((fr, tree_opt)) = self.load_flush_record_unlocked(ts)? else {
                        continue;
                    };
                    let tree = self.ensure_merkle_tree(ts, &fr, tree_opt);
                    let pending_bucket = if fr.chain_timestamp == 0
                        && fr.tx != Hash::default()
                        && self.cfg.wallet.is_some()
                    {
                        confirming_buckets.insert(ts, fr.tx);
                        Some(ts)
                    } else {
                        None
                    };
                    for &digest in &fr.hashes {
                        results.push((
                            GetResult {
                                digest,
                                error_code: ERROR_OK,
                                timestamp: ts,
                                confirmations: None,
                                min_confirmations: 0,
                                anchored_timestamp: fr.chain_timestamp,
                                flush_timestamp: fr.flush_timestamp,
                                tx: fr.tx,
                                merkle_root: fr.root,
                                merkle_path: tree
                                    .as_ref()
                                    .map(|mt| mt.auth_path(&digest))
                                    .unwrap_or_default(),
                            },
                            pending_bucket,
                        ));
                        if results.len() >= target {
                            break;
                        }
                    }
                }
                PlannedBucket::Unflushed(ts, digests) => {
                    for digest in digests {
                        results.push((
                            GetResult {
                                digest,
                                error_code: ERROR_OK,
                                timestamp: ts,
                                confirmations: None,
                                min_confirmations: 0,
                                anchored_timestamp: 0,
                                flush_timestamp: 0,
                                tx: Hash::default(),
                                merkle_root: [0u8; 32],
                                merkle_path: Branch::default(),
                            },
                            None,
                        ));
                        if results.len() >= target {
                            break;
                        }
                    }
                }
            }
        }

        let resolved = self.resolve_confirming_buckets(&confirming_buckets)?;
        let mut out = Vec::with_capacity(results.len());
        for (mut res, pending_bucket) in results {
            if let Some(ts) = pending_bucket
                && let Some(status) = resolved.get(&ts)
            {
                match *status {
                    BucketConfirmStatus::Finalized(chain_ts) => {
                        res.anchored_timestamp = chain_ts;
                    }
                    BucketConfirmStatus::Confirming(confs) => {
                        res.confirmations = Some(confs);
                        res.min_confirmations = self.cfg.confirmations;
                    }
                }
            }
            out.push(res);
        }
        Ok(out)
    }

    fn put(&self, hashes: &[Digest]) -> Result<(i64, Vec<PutResult>), StoreError> {
        let _wguard = self
            .lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let ts = self.now_bucket();
        {
            let in_flight = self
                .in_flight_flushes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if in_flight.contains(&ts) {
                return Err(StoreError::TryAgainLater);
            }
        }

        let mut results = Vec::with_capacity(hashes.len());
        let mut seen_in_batch: HashSet<Digest> = HashSet::with_capacity(hashes.len());

        let effective_max = self
            .cfg
            .max_bucket_digests
            .clamp(1, DEFAULT_MAX_BUCKET_DIGESTS);
        let cached_count = {
            let counts = self
                .bucket_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts.get(&ts).copied()
        };

        let wtx = self
            .db
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin put write: {err}")))?;
        let mut pending_inserts: Vec<Digest> = Vec::new();
        let final_bucket_count: usize;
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
            let mut ud_tbl = wtx
                .open_table(UNFLUSHED_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;

            if flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                .is_some()
            {
                return Err(StoreError::TryAgainLater);
            }

            let mut bucket_count = match cached_count {
                Some(c) => c,
                None => {
                    let mut c = 0usize;
                    for item in bd_tbl
                        .range((ts, &[0u8; 32])..=(ts, &[0xffu8; 32]))
                        .map_err(|err| {
                            StoreError::Internal(format!("count bucket digests: {err}"))
                        })?
                    {
                        let _ = item.map_err(|err| {
                            StoreError::Internal(format!("iter bucket digests: {err}"))
                        })?;
                        c = c.saturating_add(1);
                    }
                    c
                }
            };

            for &hash in hashes {
                if !seen_in_batch.insert(hash) {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                // 1. Check global database (flushed digests)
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

                // 2. Check all unflushed buckets (current and historical) in O(1)
                if ud_tbl
                    .get(&hash)
                    .map_err(|err| StoreError::Internal(format!("check unflushed db: {err}")))?
                    .is_some()
                {
                    results.push(PutResult {
                        digest: hash,
                        error_code: ERROR_EXISTS,
                    });
                    continue;
                }

                if bucket_count >= effective_max {
                    return Err(StoreError::TryAgainLater);
                }

                // Queue digest for insertion into current bucket once capacity is validated.
                bucket_count = bucket_count.saturating_add(1);
                pending_inserts.push(hash);
                results.push(PutResult {
                    digest: hash,
                    error_code: ERROR_OK,
                });
            }

            for hash in &pending_inserts {
                bd_tbl
                    .insert((ts, hash), ts)
                    .map_err(|err| StoreError::Internal(format!("insert bucket_digest: {err}")))?;
                ud_tbl.insert(hash, ts).map_err(|err| {
                    StoreError::Internal(format!("insert unflushed_digest: {err}"))
                })?;
            }

            if !pending_inserts.is_empty() {
                buckets_tbl
                    .insert(ts, ())
                    .map_err(|err| StoreError::Internal(format!("insert bucket: {err}")))?;
            }
            final_bucket_count = bucket_count;
        }
        let any_inserted = !pending_inserts.is_empty();
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit put write: {err}")))?;

        {
            let mut counts = self
                .bucket_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts.insert(ts, final_bucket_count);
        }

        if any_inserted {
            let mut idx = self
                .unflushed_buckets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.insert(ts);
        }

        Ok((ts, results))
    }

    fn do_flush(&self) -> Result<usize, StoreError> {
        let now_ts = self.now_bucket();
        let candidates: Vec<i64> = {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let idx = self
                .unflushed_buckets
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.iter()
                .rev()
                .copied()
                .filter(|&b_ts| b_ts < now_ts)
                .collect()
        };

        let mut flushed = 0usize;
        for ts in candidates {
            match self.flush_bucket(ts) {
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
        self.dump_to_writer(writer, verbose)
    }

    fn fsck(&self, options: &FsckOptions) -> Result<(), StoreError> {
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
        let latest_ts: Option<i64> = {
            let _rguard = self
                .lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now_ts = self.now_bucket();
            let rtx = self
                .db
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let mut found = None;
            for entry in flush_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter flush_records: {err}")))?
                .rev()
            {
                let (k, _) = entry
                    .map_err(|err| StoreError::Internal(format!("read flush_record key: {err}")))?;
                let b_ts = k.value();
                if b_ts == now_ts {
                    continue;
                }
                found = Some(b_ts);
                break;
            }
            found
        };

        let Some(flushed_ts) = latest_ts else {
            return Ok(LastAnchorResult::default());
        };
        let Some((fr, _)) = self.load_flush_record_unlocked(flushed_ts)? else {
            return Ok(LastAnchorResult::default());
        };

        let mut out = LastAnchorResult {
            tx: fr.tx,
            chain_timestamp: fr.chain_timestamp,
            block_hash: String::new(),
            block_height: 0,
        };

        // Resolve tx metadata outside the store lock using the single-flight /
        // TTL / finalized cache, and never rewrite FLUSH_RECORDS once finalized.
        if self.cfg.wallet.is_some()
            && fr.tx != Hash::default()
            && let Some(info) = self.lookup_tx_coalesced(fr.tx)?
        {
            if info.confirmations < 0 {
                self.log_error(&format!(
                    "{}: Confirmations = {}",
                    fr.tx, info.confirmations
                ));
                return Err(StoreError::Internal("invalid confirmations".to_string()));
            }
            if info.block_hash != Hash::default() {
                out.block_hash = info.block_hash.to_string();
            }
            out.block_height = info.block_height;
            if fr.chain_timestamp == 0 && info.confirmations >= self.cfg.confirmations {
                self.finalize_flush_record_if_needed(flushed_ts, fr.tx, info.timestamp)?;
                out.chain_timestamp = info.timestamp;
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

fn load_unflushed_buckets(db: &Database) -> Result<BTreeSet<i64>, StoreError> {
    let rtx = db
        .begin_read()
        .map_err(|err| StoreError::Internal(format!("begin read unflushed index: {err}")))?;
    let buckets_tbl = rtx
        .open_table(BUCKETS)
        .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
    let flush_tbl = rtx
        .open_table(FLUSH_RECORDS)
        .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
    let mut unflushed = BTreeSet::new();
    for entry in buckets_tbl
        .iter()
        .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
    {
        let (k, _) = entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
        let ts = k.value();
        if flush_tbl
            .get(ts)
            .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
            .is_none()
        {
            unflushed.insert(ts);
        }
    }
    Ok(unflushed)
}

fn backfill_unflushed_digests_if_needed(
    db: &Database,
    unflushed: &BTreeSet<i64>,
) -> Result<(), StoreError> {
    let ud_empty = {
        let rtx = db
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read unflushed_digests: {err}")))?;
        let ud_tbl = rtx
            .open_table(UNFLUSHED_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;
        ud_tbl
            .is_empty()
            .map_err(|err| StoreError::Internal(format!("check unflushed_digests: {err}")))?
    };
    if (!unflushed.is_empty() && ud_empty) || (unflushed.is_empty() && !ud_empty) {
        sync_unflushed_digests(db, unflushed)?;
    }
    Ok(())
}

fn sync_unflushed_digests(db: &Database, unflushed: &BTreeSet<i64>) -> Result<(), StoreError> {
    let wtx = db
        .begin_write()
        .map_err(|err| StoreError::Internal(format!("begin sync unflushed_digests: {err}")))?;
    {
        let bd_tbl = wtx
            .open_table(BUCKET_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
        let mut ud_tbl = wtx
            .open_table(UNFLUSHED_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;

        let stale: Vec<[u8; 32]> = ud_tbl
            .iter()
            .map_err(|err| StoreError::Internal(format!("iter unflushed_digests: {err}")))?
            .map(|entry| {
                entry
                    .map(|(k, _)| *k.value())
                    .map_err(|err| StoreError::Internal(format!("read unflushed_digest: {err}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for h in &stale {
            ud_tbl.remove(h).map_err(|err| {
                StoreError::Internal(format!("remove stale unflushed_digest: {err}"))
            })?;
        }

        for &ts in unflushed {
            let lo = (ts, &[0u8; 32]);
            let hi = (ts, &[0xffu8; 32]);
            for entry in bd_tbl
                .range(lo..=hi)
                .map_err(|err| StoreError::Internal(format!("range bucket_digests: {err}")))?
            {
                let (k, _) = entry
                    .map_err(|err| StoreError::Internal(format!("read bucket_digest: {err}")))?;
                let (_, hash) = k.value();
                ud_tbl.insert(hash, ts).map_err(|err| {
                    StoreError::Internal(format!("insert unflushed_digest: {err}"))
                })?;
            }
        }
    }
    wtx.commit()
        .map_err(|err| StoreError::Internal(format!("commit sync unflushed_digests: {err}")))?;
    Ok(())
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
        let _ = wtx
            .open_table(UNFLUSHED_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("init unflushed_digests table: {err}")))?;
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
                max_bucket_digests: DEFAULT_MAX_BUCKET_DIGESTS,
                tx_lookup_cache_ttl: Duration::ZERO,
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
                max_bucket_digests: DEFAULT_MAX_BUCKET_DIGESTS,
                tx_lookup_cache_ttl: Duration::ZERO,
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

    struct CountingWallet {
        publish_calls: std::sync::atomic::AtomicUsize,
        lookup_calls: std::sync::atomic::AtomicUsize,
        confirmations: AtomicI32,
        block_timestamp: AtomicI64,
        publish_gate: Option<(
            std::sync::mpsc::Sender<()>,
            Mutex<std::sync::mpsc::Receiver<()>>,
        )>,
        lookup_gate: Option<(
            std::sync::mpsc::Sender<()>,
            Mutex<std::sync::mpsc::Receiver<()>>,
        )>,
    }

    impl CountingWallet {
        fn new() -> Self {
            Self {
                publish_calls: std::sync::atomic::AtomicUsize::new(0),
                lookup_calls: std::sync::atomic::AtomicUsize::new(0),
                confirmations: AtomicI32::new(2),
                block_timestamp: AtomicI64::new(1_700_005_000),
                publish_gate: None,
                lookup_gate: None,
            }
        }
    }

    impl AnchorWallet for CountingWallet {
        fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
            let n = self.publish_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((ref entered_tx, ref release_rx)) = self.publish_gate {
                let _ = entered_tx.send(());
                let rx = release_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = rx.recv();
            }
            let mut h = merkle_root;
            h[0] ^= (n & 0xff) as u8;
            Ok(Hash(h))
        }

        fn lookup_tx(&self, _tx: Hash) -> Result<TxLookupResult, String> {
            self.lookup_calls.fetch_add(1, Ordering::SeqCst);
            if let Some((ref entered_tx, ref release_rx)) = self.lookup_gate {
                let _ = entered_tx.send(());
                let rx = release_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = rx.recv();
            }
            let confs = self.confirmations.load(Ordering::SeqCst);
            Ok(TxLookupResult {
                block_hash: Hash([0x55u8; 32]),
                timestamp: self.block_timestamp.load(Ordering::SeqCst),
                confirmations: confs,
                block_height: if confs > 0 { 123 } else { 0 },
            })
        }

        fn get_balance(&self) -> Result<WalletBalance, String> {
            Ok(WalletBalance::default())
        }

        fn close(&self) {}
    }

    #[test]
    fn failed_flush_commit_reuses_pending_anchor_without_duplicate_broadcast() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let wallet = Arc::new(CountingWallet::new());

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open store");

        let d = make_hashes(42, 2);
        store.put(&d).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);

        // Inject a redb commit failure after construct_and_publish succeeds.
        store.fail_next_flush_commit.store(true, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("first flush attempt"), 0);
        assert_eq!(wallet.publish_calls.load(Ordering::SeqCst), 1);

        // Retry do_flush: must commit reusing the cached anchor tx without a 2nd broadcast.
        assert_eq!(store.do_flush().expect("retry flush"), 1);
        assert_eq!(wallet.publish_calls.load(Ordering::SeqCst), 1);

        let grs = store.get(&d).expect("get flushed");
        assert_eq!(grs[0].error_code, ERROR_OK);
        assert_ne!(grs[0].tx, Hash::default());
        verify_digest_inclusion(&grs[0].merkle_path, &grs[0].digest, &grs[0].merkle_root)
            .expect("valid proof");
    }

    #[test]
    fn fsck_detects_and_repairs_global_digest_pointing_at_unflushed_bucket() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RedbBackend::open(tmp.path(), RedbBackendConfig::default()).expect("open");

        let ts = 1_700_000_400i64;
        let h = [0xABu8; 32];
        {
            let wtx = store.db().begin_write().expect("wtx");
            {
                let mut bt = wtx.open_table(BUCKETS).expect("bt");
                let mut bd = wtx.open_table(BUCKET_DIGESTS).expect("bd");
                let mut gd = wtx.open_table(GLOBAL_DIGESTS).expect("gd");
                bt.insert(ts, ()).expect("bucket");
                bd.insert((ts, &h), ts).expect("bucket_digest");
                gd.insert(&h, ts).expect("corrupt global_digest");
            }
            wtx.commit().expect("commit");
        }
        store.sync_indexes_and_caches().expect("sync");

        // Before repair, get() fails with missing flush record.
        let err = store.get(&[h]).expect_err("corrupt state must error");
        assert!(err.to_string().contains("missing flush record"), "{err}");

        // Offline fsck without --fix must detect the corruption and fail.
        let journal = tmp.path().join("fsck-unflushed-global.json");
        let fsck_err = store
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: false,
                url: String::new(),
                offline: true,
                file: Some(journal.clone()),
                ca_pem: None,
            })
            .expect_err("fsck dry-run must report corruption");
        assert!(
            fsck_err.to_string().contains("unflushed timestamp"),
            "{fsck_err}"
        );
        let j_text = std::fs::read_to_string(&journal).expect("read journal");
        assert!(j_text.contains("deleteglobaldigest"), "{j_text}");

        // fsck --fix removes the corrupt global pointer while preserving the unflushed digest.
        store
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: true,
                url: String::new(),
                offline: true,
                file: None,
                ca_pem: None,
            })
            .expect("fsck fix");

        let repaired = store.get(&[h]).expect("get after repair");
        assert_eq!(repaired[0].error_code, ERROR_OK);
        assert_eq!(repaired[0].timestamp, ts);
        assert_eq!(repaired[0].anchored_timestamp, 0);

        // Follow-up fsck dry-run is clean.
        store
            .fsck(&FsckOptions {
                verbose: false,
                print_hashes: false,
                fix: false,
                url: String::new(),
                offline: true,
                file: None,
                ca_pem: None,
            })
            .expect("clean fsck");
    }

    #[test]
    fn last_anchor_and_confirming_reads_coalesce_and_never_rewrite_finalized_records() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let wallet = Arc::new(CountingWallet::new());
        let log_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_sink = Arc::clone(&log_lines);

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                log_info: Some(Arc::new(move |m| {
                    log_sink.lock().unwrap().push(m.to_string());
                })),
                tx_lookup_cache_ttl: Duration::from_secs(60),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open store");

        let hashes = make_hashes(1, 5);
        store.put(&hashes).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        // Batch verify with duplicates during confirming window triggers only ONE wallet lookup.
        let dup_batch = vec![hashes[0], hashes[1], hashes[0], hashes[2], hashes[1]];
        let res1 = store.get(&dup_batch).expect("get confirming");
        assert_eq!(res1.len(), 5);
        assert_eq!(res1[0].confirmations, Some(2));
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);

        // Repeated /last and get() during TTL window make zero additional wallet calls.
        for _ in 0..10 {
            let la = store.last_anchor().expect("last confirming");
            assert_eq!(la.chain_timestamp, 0);
            assert_eq!(la.block_height, 123);
        }
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);

        // Reopen with TTL=0 to test finalization & permanent finalized cache.
        drop(store);
        wallet.confirmations.store(6, Ordering::SeqCst);
        let clk2 = Arc::clone(&clock_val);
        let log_sink2 = Arc::clone(&log_lines);
        log_lines.lock().unwrap().clear();
        wallet.lookup_calls.store(0, Ordering::SeqCst);

        let store2 = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk2.load(Ordering::SeqCst)),
                log_info: Some(Arc::new(move |m| {
                    log_sink2.lock().unwrap().push(m.to_string());
                })),
                tx_lookup_cache_ttl: Duration::from_secs(60),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen");

        // First last_anchor finalizes once and caches finalized tx metadata.
        for _ in 0..20 {
            let la = store2.last_anchor().expect("last finalized");
            assert_eq!(la.chain_timestamp, 1_700_005_000);
            assert_eq!(la.block_height, 123);
        }
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);
        let finalized_logs = log_lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("Flushed anchor timestamp"))
            .count();
        assert_eq!(finalized_logs, 1);

        // Reopen cold on an already-finalized DB: last_anchor hydrates metadata once
        // and NEVER rewrites FLUSH_RECORDS or logs "Flushed anchor timestamp".
        drop(store2);
        log_lines.lock().unwrap().clear();
        wallet.lookup_calls.store(0, Ordering::SeqCst);
        let clk3 = Arc::clone(&clock_val);
        let log_sink3 = Arc::clone(&log_lines);
        let store3 = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk3.load(Ordering::SeqCst)),
                log_info: Some(Arc::new(move |m| {
                    log_sink3.lock().unwrap().push(m.to_string());
                })),
                tx_lookup_cache_ttl: Duration::from_secs(60),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen cold");

        for _ in 0..10 {
            let la = store3.last_anchor().expect("last cold finalized");
            assert_eq!(la.chain_timestamp, 1_700_005_000);
            assert_eq!(la.block_height, 123);
        }
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);
        assert!(
            log_lines.lock().unwrap().is_empty(),
            "already-finalized record must not be rewritten or logged"
        );
    }

    #[test]
    fn wallet_rpcs_do_not_hold_store_lock_during_flush_or_lookup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);

        let (pub_entered_tx, pub_entered_rx) = std::sync::mpsc::channel();
        let (pub_release_tx, pub_release_rx) = std::sync::mpsc::channel();
        let (lkp_entered_tx, lkp_entered_rx) = std::sync::mpsc::channel();
        let (lkp_release_tx, lkp_release_rx) = std::sync::mpsc::channel();

        let mut w = CountingWallet::new();
        w.publish_gate = Some((pub_entered_tx, Mutex::new(pub_release_rx)));
        w.lookup_gate = Some((lkp_entered_tx, Mutex::new(lkp_release_rx)));
        let wallet = Arc::new(w);

        let store = Arc::new(
            RedbBackend::open(
                tmp.path(),
                RedbBackendConfig {
                    enable_collections: true,
                    confirmations: 6,
                    wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                    clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                    tx_lookup_cache_ttl: Duration::from_secs(60),
                    ..RedbBackendConfig::default()
                },
            )
            .expect("open store"),
        );

        let h0 = make_hashes(1, 2);
        store.put(&h0).expect("put b0");
        clock_val.fetch_add(3600, Ordering::SeqCst);

        // Start do_flush on a background thread and pause inside construct_and_publish.
        let s_flush = Arc::clone(&store);
        let flush_thread = std::thread::spawn(move || s_flush.do_flush());
        pub_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("entered construct_and_publish");

        // While construct_and_publish is blocked, unrelated put() and get() must proceed!
        let h1 = make_hashes(50, 1);
        let (_, pr) = store.put(&h1).expect("put while flushing");
        assert_eq!(pr[0].error_code, ERROR_OK);
        let gr = store.get(&h1).expect("get while flushing");
        assert_eq!(gr[0].error_code, ERROR_OK);

        // Release construct_and_publish and confirm flush completes.
        pub_release_tx.send(()).expect("release publish");
        assert_eq!(flush_thread.join().expect("join").expect("do_flush ok"), 1);

        // Now pause inside wallet.lookup_tx during get(&h0) (confirming bucket),
        // and verify put() into current bucket STILL proceeds without blocking!
        let s_get = Arc::clone(&store);
        let h0_c = h0.clone();
        let get_thread = std::thread::spawn(move || s_get.get(&h0_c));
        lkp_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("entered lookup_tx");

        let h2 = make_hashes(90, 1);
        let (_, pr2) = store.put(&h2).expect("put while lookup_tx blocked");
        assert_eq!(pr2[0].error_code, ERROR_OK);

        // Concurrent second reader coalesces onto the in-flight lookup_tx.
        let s_get2 = Arc::clone(&store);
        let h0_c2 = h0.clone();
        let get_thread2 = std::thread::spawn(move || s_get2.get(&h0_c2));
        std::thread::sleep(Duration::from_millis(25));

        lkp_release_tx.send(()).expect("release lookup");
        let r1 = get_thread.join().expect("join1").expect("get1 ok");
        let r2 = get_thread2.join().expect("join2").expect("get2 ok");
        assert_eq!(r1[0].confirmations, Some(2));
        assert_eq!(r2[0].confirmations, Some(2));
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unflushed_bucket_index_tracks_historical_flushed_and_unflushed_buckets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        // Create and flush 25 historical buckets.
        for i in 0..25u8 {
            let mut h = [0u8; 32];
            h[0] = i;
            h[1] = 0x11;
            store.put(&[h]).expect("put hist");
            clock_val.fetch_add(3600, Ordering::SeqCst);
            assert_eq!(store.do_flush().expect("flush hist"), 1);
        }
        assert!(store.unflushed_buckets.read().unwrap().is_empty());

        // Add one digest in an older unflushed bucket and one in the current bucket.
        let prev_unflushed_ts = store.now_bucket();
        let prev_h = [0xAAu8; 32];
        store.put(&[prev_h]).expect("put prev unflushed");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        let curr_ts = store.now_bucket();
        let curr_h = [0xBBu8; 32];
        store.put(&[curr_h]).expect("put curr");
        assert_eq!(store.unflushed_buckets.read().unwrap().len(), 2);

        // Duplicate submission of prev_h is caught via the index without scanning all 25 flushed buckets.
        let (_, pr) = store.put(&[prev_h]).expect("put dup prev");
        assert_eq!(pr[0].error_code, ERROR_EXISTS);

        // Unseen digest and prev_h lookups succeed accurately.
        let missing = [0xCCu8; 32];
        let grs = store.get(&[prev_h, curr_h, missing]).expect("get mix");
        assert_eq!(grs[0].error_code, ERROR_OK);
        assert_eq!(grs[0].timestamp, prev_unflushed_ts);
        assert_eq!(grs[1].error_code, ERROR_OK);
        assert_eq!(grs[1].timestamp, curr_ts);
        assert_eq!(grs[2].error_code, ERROR_NOT_FOUND);

        // Reopen rebuilds the exact same 2-element unflushed index.
        drop(store);
        let clk2 = Arc::clone(&clock_val);
        let reopened = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                clock: Arc::new(move || clk2.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen");
        assert_eq!(reopened.unflushed_buckets.read().unwrap().len(), 2);
    }

    #[test]
    fn put_rejects_bucket_exceeding_max_merkle_leaves() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let count = usize::try_from(dcrtime_merkle::MAX_MERKLE_LEAVES)
            .unwrap()
            .saturating_add(1);
        let hashes: Vec<Digest> = (0..count)
            .map(|i| {
                let mut d = [0u8; 32];
                d[..8].copy_from_slice(&(i as u64).to_le_bytes());
                d
            })
            .collect();
        let res = store.put(&hashes).map(|(ts, v)| (ts, v.len()));
        assert!(
            matches!(res, Err(StoreError::TryAgainLater)),
            "bucket exceeding MAX_MERKLE_LEAVES must be rejected with TryAgainLater, got {res:?}"
        );
    }

    #[test]
    fn put_enforces_configured_max_bucket_digests_across_reopen() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                max_bucket_digests: 3,
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let h = make_hashes(10, 5);
        // First 3 digests succeed.
        let (_, r1) = store.put(&h[..3]).expect("put 3");
        assert!(r1.iter().all(|p| p.error_code == ERROR_OK));

        // Duplicate digest when bucket is full still succeeds with ERROR_EXISTS.
        let (_, r_dup) = store.put(&[h[0]]).expect("put dup when full");
        assert_eq!(r_dup[0].error_code, ERROR_EXISTS);

        // 4th new digest is rejected atomically with TryAgainLater.
        assert!(matches!(store.put(&[h[3]]), Err(StoreError::TryAgainLater)));

        // Reopen preserves existing count from disk and still rejects a 4th digest in the same hour.
        drop(store);
        let clk2 = Arc::clone(&clock_val);
        let reopened = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                max_bucket_digests: 3,
                clock: Arc::new(move || clk2.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen");
        assert!(matches!(
            reopened.put(&[h[3]]),
            Err(StoreError::TryAgainLater)
        ));

        // Advancing to the next hourly bucket allows new digests again.
        clock_val.fetch_add(3600, Ordering::SeqCst);
        let (_, r_next) = reopened.put(&[h[3], h[4]]).expect("put next hour");
        assert!(r_next.iter().all(|p| p.error_code == ERROR_OK));
    }

    #[test]
    fn put_rejects_write_into_already_flushed_bucket() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let h = make_hashes(20, 2);
        let (b0, _) = store.put(&[h[0]]).expect("put initial");
        // Advance 1 hour and flush b0.
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush b0"), 1);

        // Simulate a backwards clock step back into already-flushed bucket b0.
        clock_val.store(b0, Ordering::SeqCst);
        let res = store.put(&[h[1]]);
        assert!(
            matches!(res, Err(StoreError::TryAgainLater)),
            "put into an already-flushed bucket must fail with TryAgainLater, got {res:?}"
        );

        // Verify h[1] was not orphaned in BUCKET_DIGESTS and b0 remains clean.
        clock_val.store(b0.saturating_add(3600), Ordering::SeqCst);
        let got = store.get(&[h[1]]).expect("get h[1]");
        assert_eq!(got[0].error_code, ERROR_NOT_FOUND);
        let (_, r_later) = store.put(&[h[1]]).expect("put h[1] in next hour");
        assert_eq!(r_later[0].error_code, ERROR_OK);
    }

    #[test]
    fn flush_cache_resists_stale_overwrite_and_heals_on_finalize() {
        use std::sync::atomic::AtomicUsize;

        struct CountingMockWallet {
            inner: MockWallet,
            lookup_calls: AtomicUsize,
        }

        impl AnchorWallet for CountingMockWallet {
            fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
                self.inner.construct_and_publish(merkle_root)
            }
            fn lookup_tx(&self, tx: Hash) -> Result<TxLookupResult, String> {
                self.lookup_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.lookup_tx(tx)
            }
            fn get_balance(&self) -> Result<dcrtimed_wallet::WalletBalance, String> {
                self.inner.get_balance()
            }
            fn close(&self) {
                self.inner.close();
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let inner_wallet = MockWallet::new();
        inner_wallet.confirmations.store(6, Ordering::SeqCst);
        let wallet = Arc::new(CountingMockWallet {
            inner: inner_wallet,
            lookup_calls: AtomicUsize::new(0),
        });

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                tx_lookup_cache_ttl: Duration::ZERO,
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let d = make_hashes(30, 1)[0];
        let (b0, _) = store.put(&[d]).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        // Capture the unfinalized FlushRecord snapshot before finalization.
        let rtx = store.db().begin_read().expect("begin_read");
        let ftbl = rtx.open_table(FLUSH_RECORDS).expect("open flush_records");
        let stale_fr = decode_flush_record(ftbl.get(b0).unwrap().unwrap().value()).unwrap();
        assert_eq!(stale_fr.chain_timestamp, 0);
        drop(ftbl);
        drop(rtx);

        // First get() finalizes b0 on disk and populates FlushCache with chain_timestamp != 0.
        let r1 = store.get(&[d]).expect("get 1");
        assert_eq!(r1[0].anchored_timestamp, 1_700_005_000);
        assert_eq!(wallet.lookup_calls.load(Ordering::SeqCst), 1);

        // Simulate a concurrent cold-cache reader finishing after finalization and calling
        // FlushCache::insert with its stale chain_timestamp == 0 snapshot.
        {
            let mut cache = store.flush_cache.lock().unwrap();
            cache.insert(b0, Arc::new(stale_fr.clone()), None);
        }

        // Cache must not have been downgraded to chain_timestamp == 0; even after tx_lookup
        // cache eviction, subsequent get() must use the finalized FlushCache without calling wallet.
        store.tx_lookup.evict(&stale_fr.tx);
        let r2 = store.get(&[d]).expect("get 2");
        assert_eq!(r2[0].anchored_timestamp, 1_700_005_000);
        assert_eq!(
            wallet.lookup_calls.load(Ordering::SeqCst),
            1,
            "stale unfinalized FlushCache::insert must not overwrite finalized cache entry"
        );

        // Even if the cache entry were forcibly replaced with a stale unfinalized record,
        // finalize_flush_record_if_needed must heal FlushCache so later reads stop querying wallet.
        {
            let mut cache = store.flush_cache.lock().unwrap();
            cache.remove(b0);
            cache.insert(b0, Arc::new(stale_fr.clone()), None);
        }
        store.tx_lookup.evict(&stale_fr.tx);
        let r3 = store.get(&[d]).expect("get 3 heals cache");
        assert_eq!(r3[0].anchored_timestamp, 1_700_005_000);
        let calls_after_heal = wallet.lookup_calls.load(Ordering::SeqCst);
        store.tx_lookup.evict(&stale_fr.tx);
        let r4 = store.get(&[d]).expect("get 4 uses healed cache");
        assert_eq!(r4[0].anchored_timestamp, 1_700_005_000);
        assert_eq!(
            wallet.lookup_calls.load(Ordering::SeqCst),
            calls_after_heal,
            "finalize_flush_record_if_needed must heal stale FlushCache entry when already finalized on disk"
        );
    }

    #[test]
    fn get_and_last_digests_build_and_cache_merkle_tree_outside_read_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let hashes = make_hashes(40, 16);
        let (b0, _) = store.put(&hashes).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        // Cold cache: get() builds and caches the MerkleTree outside self.lock.read().
        let got = store.get(&hashes).expect("get cold");
        for g in &got {
            assert_eq!(g.error_code, ERROR_OK);
            verify_digest_inclusion(&g.merkle_path, &g.digest, &g.merkle_root)
                .expect("get proof valid");
        }
        assert!(
            store
                .flush_cache
                .lock()
                .unwrap()
                .get(b0)
                .and_then(|(_, t)| t)
                .is_some(),
            "MerkleTree must be cached after cold get()"
        );

        // Clear cache and verify last_digests() also builds and caches valid proofs outside lock.
        store.flush_cache.lock().unwrap().clear();
        let ld = store.last_digests(16).expect("last_digests cold");
        assert_eq!(ld.len(), 16);
        for item in &ld {
            verify_digest_inclusion(&item.merkle_path, &item.digest, &item.merkle_root)
                .expect("last_digests proof valid");
        }
        assert!(
            store
                .flush_cache
                .lock()
                .unwrap()
                .get(b0)
                .and_then(|(_, t)| t)
                .is_some(),
            "MerkleTree must be cached after cold last_digests()"
        );
    }

    #[test]
    fn get_timestamps_and_last_digests_skip_wallet_lookup_for_notx_buckets() {
        struct RejectZeroTxWallet;

        impl AnchorWallet for RejectZeroTxWallet {
            fn construct_and_publish(&self, _merkle_root: Digest) -> Result<Hash, String> {
                Ok(Hash::new(&[0xab; 32]).unwrap())
            }
            fn lookup_tx(&self, tx: Hash) -> Result<TxLookupResult, String> {
                if tx == Hash::default() {
                    return Ok(TxLookupResult {
                        confirmations: -1,
                        timestamp: 0,
                        block_hash: Hash::default(),
                        block_height: 0,
                    });
                }
                Ok(TxLookupResult {
                    confirmations: 6,
                    timestamp: 1_700_005_000,
                    block_hash: Hash::new(&[0xcd; 32]).unwrap(),
                    block_height: 10,
                })
            }
            fn get_balance(&self) -> Result<dcrtimed_wallet::WalletBalance, String> {
                Ok(dcrtimed_wallet::WalletBalance::default())
            }
            fn close(&self) {}
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk1 = Arc::clone(&clock_val);

        // Flush a bucket without a wallet (--notx -> tx == Hash::default(), chain_timestamp == 0).
        let store_notx = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                wallet: None,
                clock: Arc::new(move || clk1.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open notx");
        let d = make_hashes(50, 1)[0];
        let (b0, _) = store_notx.put(&[d]).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store_notx.do_flush().expect("flush notx"), 1);
        drop(store_notx);

        // Reopen with a wallet attached; reads of the --notx bucket must not query Hash::default().
        let clk2 = Arc::clone(&clock_val);
        let store_wallet = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                wallet: Some(Arc::new(RejectZeroTxWallet)),
                clock: Arc::new(move || clk2.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen with wallet");

        let g = store_wallet
            .get(&[d])
            .expect("get must succeed on --notx bucket with wallet attached");
        assert_eq!(g[0].error_code, ERROR_OK);
        assert_eq!(g[0].tx, Hash::default());
        assert_eq!(g[0].anchored_timestamp, 0);

        let ts = store_wallet
            .get_timestamps(&[b0])
            .expect("get_timestamps must succeed on --notx bucket with wallet attached");
        assert_eq!(ts[0].error_code, ERROR_OK);
        assert_eq!(ts[0].tx, Hash::default());

        let ld = store_wallet
            .last_digests(5)
            .expect("last_digests must succeed on --notx bucket with wallet attached");
        assert_eq!(ld.len(), 1);
        assert_eq!(ld[0].tx, Hash::default());
    }

    #[test]
    fn last_anchor_leaves_block_hash_empty_when_unmined() {
        struct UnminedWallet;

        impl AnchorWallet for UnminedWallet {
            fn construct_and_publish(&self, _merkle_root: Digest) -> Result<Hash, String> {
                Ok(Hash::new(&[0x55; 32]).unwrap())
            }
            fn lookup_tx(&self, _tx: Hash) -> Result<TxLookupResult, String> {
                Ok(TxLookupResult {
                    confirmations: 0,
                    timestamp: 0,
                    block_hash: Hash::default(),
                    block_height: 0,
                })
            }
            fn get_balance(&self) -> Result<dcrtimed_wallet::WalletBalance, String> {
                Ok(dcrtimed_wallet::WalletBalance::default())
            }
            fn close(&self) {}
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                wallet: Some(Arc::new(UnminedWallet)),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let d = make_hashes(60, 1)[0];
        store.put(&[d]).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        let anchor = store.last_anchor().expect("last_anchor");
        assert_eq!(anchor.tx, Hash::new(&[0x55; 32]).unwrap());
        assert_eq!(anchor.block_height, 0);
        assert_eq!(
            anchor.block_hash, "",
            "unmined transaction must report empty block_hash rather than 64 zeros"
        );
    }

    #[test]
    fn binary_flush_record_and_legacy_json_interop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let wallet = Arc::new(MockWallet::new());
        wallet.confirmations.store(6, Ordering::SeqCst);

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                tx_lookup_cache_ttl: Duration::ZERO,
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let hashes = make_hashes(10, 8);
        let (b0, _) = store.put(&hashes).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        // Verify stored FlushRecord uses compact binary v1 encoding (98 + 32 * n bytes).
        let raw_bin = {
            let rtx = store.db().begin_read().unwrap();
            let tbl = rtx.open_table(FLUSH_RECORDS).unwrap();
            tbl.get(b0).unwrap().unwrap().value().to_vec()
        };
        assert_eq!(raw_bin[0], crate::FLUSH_RECORD_BIN_V1);
        assert_eq!(raw_bin.len(), 98 + 32 * hashes.len());
        assert_eq!(peek_flush_record_digest_count(&raw_bin), Some(hashes.len()));

        // Overwrite with legacy JSON FlushRecord (chain_timestamp == 0), clear cache,
        // and verify reads + lazy finalization still work and upgrade to binary v1.
        let legacy_fr = decode_flush_record(&raw_bin).expect("decode bin");
        let legacy_json = serde_json::to_vec(&legacy_fr).expect("encode json");
        assert_eq!(legacy_json[0], b'{');
        {
            let wtx = store.db().begin_write().unwrap();
            {
                let mut tbl = wtx.open_table(FLUSH_RECORDS).unwrap();
                tbl.insert(b0, legacy_json.as_slice()).unwrap();
            }
            wtx.commit().unwrap();
        }
        store.sync_indexes_and_caches().expect("clear cache");

        let got = store.get(&hashes).expect("get legacy json");
        assert_eq!(got[0].anchored_timestamp, 1_700_005_000);
        verify_digest_inclusion(&got[0].merkle_path, &got[0].digest, &got[0].merkle_root)
            .expect("valid proof from legacy json");

        let upgraded = {
            let rtx = store.db().begin_read().unwrap();
            let tbl = rtx.open_table(FLUSH_RECORDS).unwrap();
            tbl.get(b0).unwrap().unwrap().value().to_vec()
        };
        assert_eq!(upgraded[0], crate::FLUSH_RECORD_BIN_V1);
        let decoded_final = decode_flush_record(&upgraded).expect("decode upgraded");
        assert_eq!(decoded_final.chain_timestamp, 1_700_005_000);
    }

    #[test]
    fn get_timestamps_bounded_rejects_oversized_buckets_early() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let hashes: Vec<Digest> = (0..100u16)
            .map(|i| {
                let mut d = [0u8; 32];
                d[..2].copy_from_slice(&i.to_le_bytes());
                d
            })
            .collect();
        let (b0, _) = store.put(&hashes).expect("put");

        // Unflushed bucket (~6700 bytes JSON) rejected under a 1 KiB response cap.
        assert_eq!(
            store.get_timestamps_bounded(&[b0], 1024),
            Err(StoreError::PayloadTooLarge)
        );
        assert_eq!(
            store
                .get_timestamps_bounded(&[b0], 64 * 1024)
                .expect("unflushed fits")[0]
                .digests
                .len(),
            100
        );

        // Flush and clear cache: binary v1 fast-reject triggers PayloadTooLarge too.
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);
        store.sync_indexes_and_caches().expect("clear cache");

        assert_eq!(
            store.get_timestamps_bounded(&[b0], 1024),
            Err(StoreError::PayloadTooLarge)
        );
        // Duplicate timestamp multiplies estimated response size and trips the cap.
        assert_eq!(
            store.get_timestamps_bounded(&[b0, b0], 10_000),
            Err(StoreError::PayloadTooLarge)
        );
        assert_eq!(
            store
                .get_timestamps_bounded(&[b0], 64 * 1024)
                .expect("flushed fits")[0]
                .digests
                .len(),
            100
        );
    }

    #[test]
    fn negative_confirmations_rejected_and_use_short_error_ttl() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let wallet = Arc::new(CountingWallet::new());
        wallet.confirmations.store(-2, Ordering::SeqCst);

        let store = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::clone(&wallet) as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                tx_lookup_cache_ttl: Duration::from_secs(60),
                ..RedbBackendConfig::default()
            },
        )
        .expect("open");

        let d = make_hashes(70, 1)[0];
        store.put(&[d]).expect("put");
        clock_val.fetch_add(3600, Ordering::SeqCst);
        assert_eq!(store.do_flush().expect("flush"), 1);

        let get_err = store
            .get(&[d])
            .expect_err("confirmations < 0 must fail get()");
        assert!(get_err.to_string().contains("invalid confirmations"));

        let la_err = store
            .last_anchor()
            .expect_err("confirmations < 0 must fail last_anchor()");
        assert!(la_err.to_string().contains("invalid confirmations"));

        // Verify TxLookupCoalescer classifies negative confirmations as invalid (short error TTL).
        assert!(!TxLookupCoalescer::is_valid_outcome(&Ok(TxLookupResult {
            block_hash: Hash::default(),
            timestamp: 0,
            confirmations: -1,
            block_height: 0,
        })));
        assert!(!TxLookupCoalescer::is_valid_outcome(&Ok(TxLookupResult {
            block_hash: Hash::default(),
            timestamp: 0,
            confirmations: -2,
            block_height: 0,
        })));
    }

    #[test]
    fn unflushed_digests_index_backfills_legacy_database_on_reopen() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let d = make_hashes(80, 1)[0];

        let b0 = {
            let store = RedbBackend::open(
                tmp.path(),
                RedbBackendConfig {
                    clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                    ..RedbBackendConfig::default()
                },
            )
            .expect("open");
            let (b0, _) = store.put(&[d]).expect("put");

            // Simulate a legacy DB that predates UNFLUSHED_DIGESTS by clearing it.
            let wtx = store.db().begin_write().unwrap();
            {
                let mut ud = wtx.open_table(UNFLUSHED_DIGESTS).unwrap();
                ud.remove(&d).unwrap();
            }
            wtx.commit().unwrap();
            b0
        };

        // Reopen must automatically backfill UNFLUSHED_DIGESTS so get() and put() work.
        clock_val.fetch_add(3600, Ordering::SeqCst);
        let clk2 = Arc::clone(&clock_val);
        let reopened = RedbBackend::open(
            tmp.path(),
            RedbBackendConfig {
                clock: Arc::new(move || clk2.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .expect("reopen");

        let got = reopened.get(&[d]).expect("get after backfill");
        assert_eq!(got[0].error_code, ERROR_OK);
        assert_eq!(got[0].timestamp, b0);

        let (_, pr) = reopened.put(&[d]).expect("put dup after backfill");
        assert_eq!(pr[0].error_code, ERROR_EXISTS);
    }
}
