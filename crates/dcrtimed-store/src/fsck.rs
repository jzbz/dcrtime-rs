// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Three-phase database integrity checker (`fsck`) with NDJSON action journal,
//! optional repair (`--fix`), and `unflush` / `ChainTimestamp` reset helpers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use dcroxide_chainhash::Hash;
use dcrtime_api::{encode_hex_lower, format_bucket_dir, format_unix_date_utc};
use dcrtime_merkle::{Digest, root as merkle_root};
use dcrtime_net::dcrdata::verify_dcrdata_anchor;
use dcrtime_net::http_client::SyncHttpClient;
use redb::{ReadableDatabase as _, ReadableTable as _};
use serde::{Deserialize, Serialize};

use crate::dump::write_flush_record_human;
use crate::redb_store::{
    BUCKET_DIGESTS, BUCKETS, FLUSH_RECORDS, GLOBAL_DIGESTS, RedbBackend, UNFLUSHED_DIGESTS,
};
use crate::{FlushRecord, FsckOptions, StoreError, decode_flush_record, encode_flush_record};

/// Journal schema version (matches upstream `FilesystemActionVersion`).
pub const FILESYSTEM_ACTION_VERSION: u64 = 1;
/// Journal action tag for start header.
pub const FILESYSTEM_ACTION_HEADER: &str = "header";
/// Journal action tag for deleting an empty bucket.
pub const FILESYSTEM_ACTION_DELETE_TIMESTAMP: &str = "deletetimestamp";
/// Journal action tag for deleting a stale unflushed digest already in global DB.
pub const FILESYSTEM_ACTION_DELETE_DIGEST: &str = "deletedigest";
/// Journal action tag for deleting a corrupted global digest entry pointing at an unflushed bucket.
pub const FILESYSTEM_ACTION_DELETE_GLOBAL_DIGEST: &str = "deleteglobaldigest";
/// Journal action tag for deleting a duplicate digest across buckets.
pub const FILESYSTEM_ACTION_DELETE_DUPLICATE: &str = "deleteduplicate";

/// Journal action envelope written before every action payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemAction {
    /// Structure version (`1`).
    pub version: u64,
    /// Wall-clock UNIX timestamp when the action was recorded.
    pub timestamp: i64,
    /// Action type name.
    pub action: String,
}

/// Journal header payload written at fsck startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemHeader {
    /// Structure version (`1`).
    pub version: u64,
    /// Start timestamp in UNIX seconds.
    pub start: i64,
    /// `true` when `--fix` is not set.
    pub dryrun: bool,
}

/// Journal payload for deleting an empty timestamp bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemDeleteTimestamp {
    /// Structure version (`1`).
    pub version: u64,
    /// Bucket UNIX timestamp.
    pub timestamp: i64,
    /// Formatted `YYYY-MM/DD/HHMMSS` bucket path.
    pub directory: String,
}

/// Journal payload for deleting an unflushed digest whose global entry points
/// to a different timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemDeleteDigest {
    /// Structure version (`1`).
    pub version: u64,
    /// Unflushed bucket timestamp.
    pub timestamp: i64,
    /// Authoritative timestamp stored in the global index.
    #[serde(rename = "globaltimestamp")]
    pub global_timestamp: i64,
    /// Hex-encoded digest deleted.
    pub digest: String,
}

/// Journal payload for deleting a duplicate digest found in multiple buckets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemDeleteDuplicate {
    /// Structure version (`1`).
    pub version: u64,
    /// Hex-encoded duplicate digest.
    pub digest: String,
    /// First-seen bucket timestamp.
    pub found: i64,
    /// First-seen formatted bucket directory.
    #[serde(rename = "founddirectory")]
    pub found_directory: String,
    /// Duplicate bucket timestamp.
    pub duplicate: i64,
    /// Duplicate formatted bucket directory.
    #[serde(rename = "duplicatedirectory")]
    pub duplicate_directory: String,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn write_journal<T: Serialize>(
    journal: &mut Option<BufWriter<File>>,
    action: &str,
    payload: &T,
) -> Result<(), StoreError> {
    let Some(f) = journal.as_mut() else {
        return Ok(());
    };
    let rt = FilesystemAction {
        version: FILESYSTEM_ACTION_VERSION,
        timestamp: now_unix_secs(),
        action: action.to_string(),
    };
    serde_json::to_writer(&mut *f, &rt)
        .map_err(|err| StoreError::Internal(format!("   *** ERROR journal encode: {err}")))?;
    writeln!(f)
        .map_err(|err| StoreError::Internal(format!("   *** ERROR journal write: {err}")))?;
    serde_json::to_writer(&mut *f, payload)
        .map_err(|err| StoreError::Internal(format!("   *** ERROR journal encode: {err}")))?;
    writeln!(f, "\n")
        .map_err(|err| StoreError::Internal(format!("   *** ERROR journal write: {err}")))?;
    f.flush()
        .map_err(|err| StoreError::Internal(format!("   *** ERROR journal flush: {err}")))?;
    Ok(())
}

impl RedbBackend {
    /// Runs the 3-phase `fsck` integrity verification and optional repair
    /// matching upstream `fsck.go` while fixing upstream Phase 3's broken
    /// 3-level directory walk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on unrecoverable corruption, unfixed anomalies
    /// found during dry-run verification, or failed on-chain anchor
    /// verification.
    pub fn run_fsck(&self, options: &FsckOptions) -> Result<(), StoreError> {
        let _wguard = self.write_lock();
        let start = now_unix_secs();
        println!("=== FSCK started {}", format_unix_date_utc(start));
        println!("--- Phase 1: checking timestamp directories");

        let mut journal = match options.file {
            Some(ref path) => {
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|err| StoreError::Internal(format!("create journal: {err}")))?;
                Some(BufWriter::new(f))
            }
            None => None,
        };

        write_journal(
            &mut journal,
            FILESYSTEM_ACTION_HEADER,
            &FilesystemHeader {
                version: FILESYSTEM_ACTION_VERSION,
                start,
                dryrun: !options.fix,
            },
        )?;

        let http_client = if !options.offline && !options.url.is_empty() {
            Some(
                SyncHttpClient::new(options.ca_pem.as_deref(), false)
                    .map_err(|err| StoreError::Internal(format!("init HTTP client: {err}")))?,
            )
        } else {
            None
        };

        let mut empties: BTreeSet<i64> = BTreeSet::new();
        let mut unfixed_errors: usize = 0;
        let res = (|| -> Result<(), StoreError> {
            self.fsck_phase1_buckets(
                options,
                http_client.as_ref(),
                &mut journal,
                &mut empties,
                &mut unfixed_errors,
            )?;

            println!("--- Phase 2: checking global timestamp database");
            self.fsck_phase2_global(options, &mut journal, &mut empties, &mut unfixed_errors)?;

            println!("--- Phase 3: checking duplicate digests");
            self.fsck_phase3_dups(options, &mut journal, &mut unfixed_errors)?;

            if unfixed_errors > 0 {
                return Err(StoreError::Internal(format!(
                    "   *** ERROR fsck found {unfixed_errors} unfixed error(s) (re-run with --fix to repair)"
                )));
            }
            Ok(())
        })();
        let _ = self.sync_indexes_and_caches();
        println!(
            "=== FSCK completed {}",
            format_unix_date_utc(now_unix_secs())
        );
        res
    }

    fn fsck_phase1_buckets(
        &self,
        options: &FsckOptions,
        http_client: Option<&SyncHttpClient>,
        journal: &mut Option<BufWriter<File>>,
        empties: &mut BTreeSet<i64>,
        unfixed_errors: &mut usize,
    ) -> Result<(), StoreError> {
        let bucket_list = self.list_buckets_asc()?;

        for ts in bucket_list {
            let dir = format_bucket_dir(ts);
            if options.verbose || options.print_hashes {
                println!("--- Checking: {dir} ({ts})");
            }

            let (mut digests, flush_record) = self.read_bucket_snapshot(ts)?;
            if digests.is_empty() && flush_record.is_none() {
                if !empties.insert(ts) {
                    return Err(StoreError::Internal(format!(
                        "   *** ERROR duplicate timestamp in empties: {ts}"
                    )));
                }
                println!("   *** ERROR empty timestamp: {dir} ({ts})");
                if options.verbose || options.print_hashes {
                    println!("=== Verified: {dir} ({ts})");
                }
                continue;
            }

            if let Some(fr) = flush_record {
                if options.verbose {
                    let mut out = std::io::stdout();
                    let _ = write_flush_record_human(&mut out, &fr);
                }

                // 3. Make sure all digests exist in flush record without duplicates
                if digests.len() != fr.hashes.len() {
                    return Err(StoreError::Internal(format!(
                        "   *** ERROR mismatched len: {} {}",
                        digests.len(),
                        fr.hashes.len()
                    )));
                }
                let mut seen_flush_hashes: HashSet<Digest> =
                    HashSet::with_capacity(fr.hashes.len());
                for h in &fr.hashes {
                    if !seen_flush_hashes.insert(*h) {
                        return Err(StoreError::Internal(format!(
                            "   *** ERROR duplicate hash in flush record: {}",
                            encode_hex_lower(h)
                        )));
                    }
                    if !digests.contains_key(h) {
                        return Err(StoreError::Internal(format!(
                            "   *** ERROR unknown hash: {}",
                            encode_hex_lower(h)
                        )));
                    }
                    if options.print_hashes {
                        println!("Hash           : {}", encode_hex_lower(h));
                    }
                }

                // 3.1 Recreate merkle root and verify it
                let computed = merkle_root(&fr.hashes).ok_or_else(|| {
                    StoreError::Internal("   *** ERROR empty flush record hashes".to_string())
                })?;
                if computed != fr.root {
                    return Err(StoreError::Internal(format!(
                        "   *** ERROR mismatched merkle root: {} {}",
                        encode_hex_lower(&computed),
                        encode_hex_lower(&fr.root)
                    )));
                }

                // 3.2 Verify every digest exists in global DB pointing to ts
                {
                    let rtx = self
                        .db()
                        .begin_read()
                        .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
                    let global_tbl = rtx
                        .open_table(GLOBAL_DIGESTS)
                        .map_err(|err| StoreError::Internal(format!("open global: {err}")))?;
                    for h in &fr.hashes {
                        let Some(v) = global_tbl
                            .get(h)
                            .map_err(|err| StoreError::Internal(format!("global get: {err}")))?
                        else {
                            return Err(StoreError::Internal(format!(
                                "   *** ERROR not found in db: {}",
                                encode_hex_lower(h)
                            )));
                        };
                        let dbts = v.value();
                        if dbts != ts {
                            return Err(StoreError::Internal(format!(
                                "   *** ERROR timestamp mismatch: {dbts} {ts}"
                            )));
                        }
                    }
                }

                // 3.3 Verify merkle root on blockchain via dcrdata
                if let Some(client) = http_client
                    && fr.tx != Hash::default()
                {
                    verify_dcrdata_anchor(client, &options.url, &fr.tx.to_string(), &fr.root)
                        .map_err(|err| StoreError::Internal(format!("   *** ERROR {err}")))?;
                }
            } else {
                // 2. Unflushed bucket: ensure digests do not already exist in global DB
                let mut to_delete: Vec<Digest> = Vec::new();
                let mut to_delete_global: Vec<Digest> = Vec::new();
                {
                    let rtx = self
                        .db()
                        .begin_read()
                        .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
                    let global_tbl = rtx
                        .open_table(GLOBAL_DIGESTS)
                        .map_err(|err| StoreError::Internal(format!("open global: {err}")))?;

                    for &h in digests.keys() {
                        let hex_h = encode_hex_lower(&h);
                        if options.print_hashes {
                            println!("     Unflushed    : {hex_h}");
                        }
                        if let Some(v) = global_tbl
                            .get(&h)
                            .map_err(|err| StoreError::Internal(format!("global get: {err}")))?
                        {
                            let dbts = v.value();
                            if dbts != ts {
                                println!("   *** ERROR timestamp mismatch: {hex_h} {dbts} {ts}");
                                write_journal(
                                    journal,
                                    FILESYSTEM_ACTION_DELETE_DIGEST,
                                    &FilesystemDeleteDigest {
                                        version: FILESYSTEM_ACTION_VERSION,
                                        timestamp: ts,
                                        global_timestamp: dbts,
                                        digest: hex_h.clone(),
                                    },
                                )?;
                                if options.fix {
                                    println!(
                                        "   *** FIXING timestamp mismatch: delete {hex_h} {ts}"
                                    );
                                    to_delete.push(h);
                                } else {
                                    *unfixed_errors = unfixed_errors.saturating_add(1);
                                }
                            } else {
                                println!(
                                    "   *** ERROR global digest points to unflushed bucket: {hex_h} {ts}"
                                );
                                write_journal(
                                    journal,
                                    FILESYSTEM_ACTION_DELETE_GLOBAL_DIGEST,
                                    &FilesystemDeleteDigest {
                                        version: FILESYSTEM_ACTION_VERSION,
                                        timestamp: ts,
                                        global_timestamp: dbts,
                                        digest: hex_h.clone(),
                                    },
                                )?;
                                if options.fix {
                                    println!(
                                        "   *** FIXING global digest for unflushed bucket: delete global {hex_h} {ts}"
                                    );
                                    to_delete_global.push(h);
                                } else {
                                    *unfixed_errors = unfixed_errors.saturating_add(1);
                                }
                            }
                        }
                    }
                }

                if !to_delete.is_empty() || !to_delete_global.is_empty() {
                    let wtx = self
                        .db()
                        .begin_write()
                        .map_err(|err| StoreError::Internal(format!("begin write: {err}")))?;
                    {
                        if !to_delete.is_empty() {
                            let mut bd_tbl = wtx.open_table(BUCKET_DIGESTS).map_err(|err| {
                                StoreError::Internal(format!("open bucket_digests: {err}"))
                            })?;
                            for h in &to_delete {
                                bd_tbl.remove((ts, h)).map_err(|err| {
                                    StoreError::Internal(format!("delete bucket digest: {err}"))
                                })?;
                                digests.remove(h);
                            }
                        }
                        if !to_delete_global.is_empty() {
                            let mut global_tbl = wtx.open_table(GLOBAL_DIGESTS).map_err(|err| {
                                StoreError::Internal(format!("open global_digests: {err}"))
                            })?;
                            for h in &to_delete_global {
                                global_tbl.remove(h).map_err(|err| {
                                    StoreError::Internal(format!("delete global digest: {err}"))
                                })?;
                            }
                        }
                    }
                    wtx.commit()
                        .map_err(|err| StoreError::Internal(format!("commit fix: {err}")))?;
                }

                if digests.is_empty() {
                    empties.insert(ts);
                }
            }

            if options.verbose || options.print_hashes {
                println!("=== Verified: {dir} ({ts})");
            }
        }

        Ok(())
    }

    fn fsck_phase2_global(
        &self,
        options: &FsckOptions,
        journal: &mut Option<BufWriter<File>>,
        empties: &mut BTreeSet<i64>,
        unfixed_errors: &mut usize,
    ) -> Result<(), StoreError> {
        {
            let rtx = self
                .db()
                .begin_read()
                .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
            let global_tbl = rtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global: {err}")))?;
            let bd_tbl = rtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
            let flush_tbl = rtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;

            for entry in global_tbl
                .iter()
                .map_err(|err| StoreError::Internal(format!("iter global: {err}")))?
            {
                let (k, v) =
                    entry.map_err(|err| StoreError::Internal(format!("read global: {err}")))?;
                let hash = *k.value();
                let ts = v.value();
                let hex_h = encode_hex_lower(&hash);
                if options.print_hashes {
                    println!("Flushed        : {hex_h}");
                }
                let exists = bd_tbl
                    .get((ts, &hash))
                    .map_err(|err| StoreError::Internal(format!("bucket digest lookup: {err}")))?
                    .is_some();
                if !exists {
                    return Err(StoreError::Internal(format!(
                        "hash not found in timestamp : {} {hex_h}",
                        format_bucket_dir(ts)
                    )));
                }
                if empties.contains(&ts) {
                    return Err(StoreError::Internal(format!(
                        "   *** ERROR global pointer to empty timestamp: {} ({ts})",
                        format_bucket_dir(ts)
                    )));
                }
                let has_flush = flush_tbl
                    .get(ts)
                    .map_err(|err| StoreError::Internal(format!("flush record lookup: {err}")))?
                    .is_some();
                if !has_flush {
                    return Err(StoreError::Internal(format!(
                        "   *** ERROR global pointer to unflushed timestamp: {} ({ts}) {hex_h}",
                        format_bucket_dir(ts)
                    )));
                }
            }
        }

        let empty_list: Vec<i64> = empties.iter().copied().collect();
        for ts in empty_list {
            let dir = format_bucket_dir(ts);
            write_journal(
                journal,
                FILESYSTEM_ACTION_DELETE_TIMESTAMP,
                &FilesystemDeleteTimestamp {
                    version: FILESYSTEM_ACTION_VERSION,
                    timestamp: ts,
                    directory: dir.clone(),
                },
            )?;
            if !options.fix {
                *unfixed_errors = unfixed_errors.saturating_add(1);
                continue;
            }
            println!("   *** FIXING removing empty timestamp: {dir} ({ts})");
            let wtx = self
                .db()
                .begin_write()
                .map_err(|err| StoreError::Internal(format!("begin write: {err}")))?;
            {
                let mut buckets_tbl = wtx
                    .open_table(BUCKETS)
                    .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
                buckets_tbl
                    .remove(ts)
                    .map_err(|err| StoreError::Internal(format!("remove empty bucket: {err}")))?;
            }
            wtx.commit().map_err(|err| {
                StoreError::Internal(format!("commit empty bucket removal: {err}"))
            })?;
            empties.remove(&ts);
        }

        if !empties.is_empty() && options.fix {
            return Err(StoreError::Internal(
                "   *** ERROR empties not pruned".to_string(),
            ));
        }

        Ok(())
    }

    fn fsck_phase3_dups(
        &self,
        options: &FsckOptions,
        journal: &mut Option<BufWriter<File>>,
        unfixed_errors: &mut usize,
    ) -> Result<(), StoreError> {
        let bucket_list = self.list_buckets_asc()?;
        let mut seen: HashMap<Digest, i64> = HashMap::new();

        for ts in bucket_list {
            let dir = format_bucket_dir(ts);
            if options.verbose || options.print_hashes {
                println!("--- Checking: {dir} ({ts})");
            }
            let (digests, flush_record) = self.read_bucket_snapshot(ts)?;
            if let Some(ref fr) = flush_record
                && options.verbose
            {
                let mut out = std::io::stdout();
                let _ = write_flush_record_human(&mut out, fr);
            }

            let mut dup_candidates: Vec<(Digest, String)> = Vec::new();
            for (&hash, &val_ts) in &digests {
                let hex_h = encode_hex_lower(&hash);
                if options.print_hashes {
                    println!("Hash           : {hex_h}");
                }
                if let Some(&orig_ts) = seen.get(&hash) {
                    println!("    *** ERROR duplicate key: {ts} {orig_ts} {hex_h}");
                    write_journal(
                        journal,
                        FILESYSTEM_ACTION_DELETE_DUPLICATE,
                        &FilesystemDeleteDuplicate {
                            version: FILESYSTEM_ACTION_VERSION,
                            digest: hex_h.clone(),
                            found: orig_ts,
                            found_directory: format_bucket_dir(orig_ts),
                            duplicate: ts,
                            duplicate_directory: dir.clone(),
                        },
                    )?;
                    if !options.fix {
                        *unfixed_errors = unfixed_errors.saturating_add(1);
                        continue;
                    }
                    dup_candidates.push((hash, hex_h));
                } else {
                    seen.insert(hash, val_ts);
                }
            }

            let mut to_delete: Vec<Digest> = Vec::with_capacity(dup_candidates.len());
            if !dup_candidates.is_empty() {
                let rtx = self
                    .db()
                    .begin_read()
                    .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
                let global_tbl = rtx
                    .open_table(GLOBAL_DIGESTS)
                    .map_err(|err| StoreError::Internal(format!("open global: {err}")))?;
                for (hash, hex_h) in dup_candidates {
                    let in_global = global_tbl
                        .get(&hash)
                        .map_err(|err| StoreError::Internal(format!("global get: {err}")))?
                        .is_some();
                    if in_global {
                        return Err(StoreError::Internal(format!(
                            "   *** ERROR duplicate key: exists in global {hex_h}"
                        )));
                    }
                    to_delete.push(hash);
                    println!("    *** FIXING duplicate key: delete {ts} {hex_h}");
                }
            }

            if !to_delete.is_empty() {
                let wtx = self
                    .db()
                    .begin_write()
                    .map_err(|err| StoreError::Internal(format!("begin write: {err}")))?;
                let pruned_empty = {
                    let mut bd_tbl = wtx.open_table(BUCKET_DIGESTS).map_err(|err| {
                        StoreError::Internal(format!("open bucket_digests: {err}"))
                    })?;
                    let flush_tbl = wtx.open_table(FLUSH_RECORDS).map_err(|err| {
                        StoreError::Internal(format!("open flush_records: {err}"))
                    })?;
                    let mut buckets_tbl = wtx
                        .open_table(BUCKETS)
                        .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
                    for h in &to_delete {
                        bd_tbl.remove((ts, h)).map_err(|err| {
                            StoreError::Internal(format!("delete duplicate digest: {err}"))
                        })?;
                    }
                    let has_flush = flush_tbl
                        .get(ts)
                        .map_err(|err| StoreError::Internal(format!("get flush_record: {err}")))?
                        .is_some();
                    let still_has_digest = bd_tbl
                        .range((ts, &[0u8; 32])..=(ts, &[0xffu8; 32]))
                        .map_err(|err| {
                            StoreError::Internal(format!("check remaining digests: {err}"))
                        })?
                        .next()
                        .is_some();
                    if !has_flush && !still_has_digest {
                        buckets_tbl.remove(ts).map_err(|err| {
                            StoreError::Internal(format!("remove empty bucket: {err}"))
                        })?;
                        true
                    } else {
                        false
                    }
                };
                wtx.commit()
                    .map_err(|err| StoreError::Internal(format!("commit dup fix: {err}")))?;
                if pruned_empty {
                    write_journal(
                        journal,
                        FILESYSTEM_ACTION_DELETE_TIMESTAMP,
                        &FilesystemDeleteTimestamp {
                            version: FILESYSTEM_ACTION_VERSION,
                            timestamp: ts,
                            directory: dir.clone(),
                        },
                    )?;
                    println!("   *** FIXING removing empty timestamp: {dir} ({ts})");
                }
            }

            if options.verbose || options.print_hashes {
                println!("=== Verified: {dir} ({ts})");
            }
        }

        Ok(())
    }

    fn list_buckets_asc(&self) -> Result<Vec<i64>, StoreError> {
        let rtx = self
            .db()
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
        let buckets_tbl = rtx
            .open_table(BUCKETS)
            .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
        let mut out = Vec::new();
        for entry in buckets_tbl
            .iter()
            .map_err(|err| StoreError::Internal(format!("iter buckets: {err}")))?
        {
            let (k, _) =
                entry.map_err(|err| StoreError::Internal(format!("read bucket: {err}")))?;
            out.push(k.value());
        }
        Ok(out)
    }

    /// Returns all digests stored in bucket `ts` along with its [`FlushRecord`]
    /// if the bucket has been flushed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database read or deserialization failure.
    pub fn inspect_bucket(
        &self,
        ts: i64,
    ) -> Result<(Vec<Digest>, Option<FlushRecord>), StoreError> {
        let _rguard = self.read_lock();
        let (map, fr) = self.read_bucket_snapshot(ts)?;
        Ok((map.into_keys().collect(), fr))
    }

    fn read_bucket_snapshot(
        &self,
        ts: i64,
    ) -> Result<(BTreeMap<Digest, i64>, Option<FlushRecord>), StoreError> {
        let rtx = self
            .db()
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read: {err}")))?;
        let bd_tbl = rtx
            .open_table(BUCKET_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
        let flush_tbl = rtx
            .open_table(FLUSH_RECORDS)
            .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;

        let mut digests = BTreeMap::new();
        let lo = (ts, &[0u8; 32]);
        let hi = (ts, &[0xffu8; 32]);
        for entry in bd_tbl
            .range(lo..=hi)
            .map_err(|err| StoreError::Internal(format!("range bucket digests: {err}")))?
        {
            let (k, v) =
                entry.map_err(|err| StoreError::Internal(format!("read bucket digest: {err}")))?;
            let (_, hash) = k.value();
            digests.insert(*hash, v.value());
        }

        let fr = match flush_tbl
            .get(ts)
            .map_err(|err| StoreError::Internal(format!("read flush record: {err}")))?
        {
            Some(raw) => Some(decode_flush_record(raw.value())?),
            None => None,
        };

        Ok((digests, fr))
    }

    /// Unflushes a bucket or resets only its cached `chain_timestamp` to `0`.
    ///
    /// When `reset_only == false`, removes BOTH the bucket's `FLUSH_RECORDS`
    /// entry AND its digests from `GLOBAL_DIGESTS` in one atomic transaction so
    /// the database stays coherent for `fsck` and subsequent `do_flush`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the bucket has no flush record or a database
    /// error occurs.
    pub fn unflush_bucket(&self, ts: i64, reset_only: bool) -> Result<&'static str, StoreError> {
        let _wguard = self.write_lock();
        let wtx = self
            .db()
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin unflush write: {err}")))?;
        let (action, tx_hash) = {
            let mut flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let mut global_tbl = wtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;
            let mut unflushed_tbl = wtx
                .open_table(UNFLUSHED_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open unflushed_digests: {err}")))?;

            let raw = flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("get flush record: {err}")))?
                .ok_or_else(|| StoreError::Internal(format!("no flush record for bucket {ts}")))?
                .value()
                .to_vec();

            let mut fr = decode_flush_record(&raw)?;
            let tx_hash = fr.tx;

            let action = if reset_only {
                fr.chain_timestamp = 0;
                let encoded = encode_flush_record(&fr)?;
                flush_tbl
                    .insert(ts, encoded.as_slice())
                    .map_err(|err| StoreError::Internal(format!("update flush record: {err}")))?;
                "reset"
            } else {
                flush_tbl
                    .remove(ts)
                    .map_err(|err| StoreError::Internal(format!("remove flush record: {err}")))?;
                for h in &fr.hashes {
                    let matches_bucket = global_tbl
                        .get(h)
                        .map_err(|err| StoreError::Internal(format!("get global: {err}")))?
                        .is_some_and(|v| v.value() == ts);
                    if matches_bucket {
                        global_tbl
                            .remove(h)
                            .map_err(|err| StoreError::Internal(format!("remove global: {err}")))?;
                    }
                    unflushed_tbl.insert(h, ts).map_err(|err| {
                        StoreError::Internal(format!("insert unflushed_digest: {err}"))
                    })?;
                }
                "unflushed"
            };
            (action, tx_hash)
        };
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit unflush: {err}")))?;
        self.note_bucket_unflushed(ts, &tx_hash, reset_only);
        Ok(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redb_store::RedbBackendConfig;

    #[test]
    fn fsck_phase3_fix_prunes_bucket_emptied_by_duplicate_removal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RedbBackend::open(tmp.path(), RedbBackendConfig::default()).expect("open");

        let b1 = 1_700_000_000i64;
        let b2 = 1_700_003_600i64;
        let dup = [0x33u8; 32];

        // Inject duplicate digest into two unflushed buckets where b2 holds only the duplicate.
        let wtx = store.db().begin_write().expect("begin write");
        {
            let mut buckets = wtx.open_table(BUCKETS).expect("open buckets");
            let mut bd = wtx.open_table(BUCKET_DIGESTS).expect("open bucket_digests");
            buckets.insert(b1, ()).unwrap();
            buckets.insert(b2, ()).unwrap();
            bd.insert((b1, &dup), b1).unwrap();
            bd.insert((b2, &dup), b2).unwrap();
        }
        wtx.commit().expect("commit setup");

        let opts = FsckOptions {
            fix: true,
            offline: true,
            ..FsckOptions::default()
        };
        store.run_fsck(&opts).expect("fsck --fix");

        let remaining = store.list_buckets_asc().expect("list buckets");
        assert_eq!(
            remaining,
            vec![b1],
            "Phase 3 --fix must prune unflushed bucket {b2} after removing its sole duplicate digest"
        );
    }

    #[test]
    fn public_admin_methods_respect_store_lock() {
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::time::Duration;

        let tmp = tempfile::tempdir().expect("tempdir");
        let store =
            Arc::new(RedbBackend::open(tmp.path(), RedbBackendConfig::default()).expect("open"));

        // Hold the store write lock and verify run_fsck, dump_to_writer, and inspect_bucket block.
        let wguard = store.write_lock();

        let (tx_fsck, rx_fsck) = mpsc::channel();
        let s1 = Arc::clone(&store);
        let h1 = std::thread::spawn(move || {
            let opts = FsckOptions {
                offline: true,
                ..FsckOptions::default()
            };
            s1.run_fsck(&opts).expect("run_fsck");
            let _ = tx_fsck.send(());
        });

        let (tx_dump, rx_dump) = mpsc::channel();
        let s2 = Arc::clone(&store);
        let h2 = std::thread::spawn(move || {
            let mut buf = Vec::new();
            s2.dump_to_writer(&mut buf, false).expect("dump_to_writer");
            let _ = tx_dump.send(());
        });

        let (tx_insp, rx_insp) = mpsc::channel();
        let s3 = Arc::clone(&store);
        let h3 = std::thread::spawn(move || {
            let _ = s3.inspect_bucket(1_700_000_000).expect("inspect_bucket");
            let _ = tx_insp.send(());
        });

        assert!(
            rx_fsck.recv_timeout(Duration::from_millis(60)).is_err(),
            "RedbBackend::run_fsck must block while store write lock is held"
        );
        assert!(
            rx_dump.recv_timeout(Duration::from_millis(20)).is_err(),
            "RedbBackend::dump_to_writer must block while store write lock is held"
        );
        assert!(
            rx_insp.recv_timeout(Duration::from_millis(20)).is_err(),
            "RedbBackend::inspect_bucket must block while store write lock is held"
        );

        drop(wguard);
        h1.join().expect("join fsck");
        h2.join().expect("join dump");
        h3.join().expect("join inspect");

        // Verify trait wrappers Backend::fsck and Backend::dump do not double-lock / deadlock.
        use crate::Backend as _;
        let mut buf = Vec::new();
        store.dump(&mut buf, false).expect("Backend::dump");
        store
            .fsck(&FsckOptions {
                offline: true,
                ..FsckOptions::default()
            })
            .expect("Backend::fsck");
    }

    #[test]
    fn fsck_dry_run_errors_on_duplicates_and_stale_unflushed_and_rejects_dup_flush_hashes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RedbBackend::open(tmp.path(), RedbBackendConfig::default()).expect("open");

        // 1. Duplicate unflushed digest across two buckets must fail dry-run fsck!
        let b1 = 1_700_000_000i64;
        let b2 = 1_700_003_600i64;
        let dup = [0x44u8; 32];
        {
            let wtx = store.db().begin_write().unwrap();
            {
                let mut buckets = wtx.open_table(BUCKETS).unwrap();
                let mut bd = wtx.open_table(BUCKET_DIGESTS).unwrap();
                buckets.insert(b1, ()).unwrap();
                buckets.insert(b2, ()).unwrap();
                bd.insert((b1, &dup), b1).unwrap();
                bd.insert((b2, &dup), b2).unwrap();
            }
            wtx.commit().unwrap();
        }
        let journal = tmp.path().join("dryrun.json");
        let dry_err = store
            .run_fsck(&FsckOptions {
                fix: false,
                offline: true,
                file: Some(journal.clone()),
                ..FsckOptions::default()
            })
            .expect_err("dry-run fsck must fail on duplicate digests");
        assert!(dry_err.to_string().contains("unfixed error"), "{dry_err}");
        let j_text = std::fs::read_to_string(&journal).expect("read journal");
        assert!(j_text.contains("deleteduplicate"), "{j_text}");

        // Fix removes the duplicate; subsequent dry-run passes.
        store
            .run_fsck(&FsckOptions {
                fix: true,
                offline: true,
                ..FsckOptions::default()
            })
            .expect("fix duplicate");
        store
            .run_fsck(&FsckOptions {
                fix: false,
                offline: true,
                ..FsckOptions::default()
            })
            .expect("clean after fix");

        // 2. Corrupt FlushRecord containing duplicate hashes [a, a] while bucket holds {a, b}.
        let b3 = 1_700_007_200i64;
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let dup_fr = FlushRecord {
            root: merkle_root(&[a, a]).unwrap(),
            hashes: vec![a, a],
            tx: Hash::default(),
            chain_timestamp: 0,
            flush_timestamp: b3,
            confirmations: None,
            server_timestamp: b3,
        };
        let encoded = encode_flush_record(&dup_fr).unwrap();
        {
            let wtx = store.db().begin_write().unwrap();
            {
                let mut buckets = wtx.open_table(BUCKETS).unwrap();
                let mut bd = wtx.open_table(BUCKET_DIGESTS).unwrap();
                let mut fl = wtx.open_table(FLUSH_RECORDS).unwrap();
                let mut gl = wtx.open_table(GLOBAL_DIGESTS).unwrap();
                buckets.insert(b3, ()).unwrap();
                bd.insert((b3, &a), b3).unwrap();
                bd.insert((b3, &b), b3).unwrap();
                fl.insert(b3, encoded.as_slice()).unwrap();
                gl.insert(&a, b3).unwrap();
            }
            wtx.commit().unwrap();
        }
        let dup_fr_err = store
            .run_fsck(&FsckOptions {
                fix: false,
                offline: true,
                ..FsckOptions::default()
            })
            .expect_err("duplicate hashes inside FlushRecord.hashes must fail Phase 1");
        assert!(
            dup_fr_err
                .to_string()
                .contains("duplicate hash in flush record"),
            "{dup_fr_err}"
        );

        // 3. restore_from_reader rejects non-positive digestglobal timestamp.
        let tmp_restore = tempfile::tempdir().expect("tmp_restore");
        let restored = RedbBackend::create_new(tmp_restore.path()).expect("create_new");
        let bad_global_dump = format!(
            "{{\"version\":1,\"type\":\"digestglobal\"}}\n{{\"timestamp\":0,\"digest\":\"{}\"}}\n",
            encode_hex_lower(&a)
        );
        let restore_err = restored
            .restore_from_reader(bad_global_dump.as_bytes(), false)
            .expect_err("non-positive digestglobal timestamp must be rejected");
        assert!(
            restore_err.to_string().contains("invalid global timestamp"),
            "{restore_err}"
        );
    }
}
