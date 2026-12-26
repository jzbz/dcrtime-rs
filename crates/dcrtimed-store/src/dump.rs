// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Go `dcrtime_dumpdb`-compatible NDJSON dump/restore and human-readable report
//! formatting for [`crate::redb_store::RedbBackend`].

use std::io::{BufRead, BufReader, Read, Write};

use dcroxide_chainhash::Hash;
use dcrtime_api::{decode_sha256_hex, encode_hex_lower, format_bucket_dir};
use dcrtime_merkle::Digest;
use redb::{ReadableDatabase as _, ReadableTable as _};
use serde::{Deserialize, Serialize};

use crate::redb_store::{BUCKET_DIGESTS, BUCKETS, FLUSH_RECORDS, GLOBAL_DIGESTS, RedbBackend};
use crate::{
    FlushRecord, StoreError, decode_flush_record, deserialize_hash_flexible, encode_flush_record,
    serialize_hash_bytes,
};

/// Record type tag for per-bucket digest entries.
pub const RECORD_TYPE_DIGEST_RECEIVED: &str = "digest";
/// Record type tag for global reverse-index digest entries.
pub const RECORD_TYPE_DIGEST_RECEIVED_GLOBAL: &str = "digestglobal";
/// Record type tag for flushed collection records.
pub const RECORD_TYPE_FLUSH_RECORD: &str = "flush";
/// Current journal stream version (matches upstream `backend.RecordTypeVersion`).
pub const RECORD_TYPE_VERSION: u32 = 1;

/// Journal record header emitted before every payload record in JSON dumps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordType {
    /// Journal format version (`1`).
    pub version: u32,
    /// Record kind (`"digest"`, `"digestglobal"`, or `"flush"`).
    #[serde(rename = "type")]
    pub record_type: String,
}

/// Journal payload for `"digest"` and `"digestglobal"` records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestReceived {
    /// Lowercase 64-character hex SHA-256 digest.
    pub digest: String,
    /// Server bucket UNIX timestamp.
    pub timestamp: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// Journal payload for `"flush"` records, wire-compatible with upstream Go
/// `backend.FlushRecordJSON`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushRecordJson {
    /// SHA-256 Merkle root (serialized as 32-element integer array).
    pub root: Digest,
    /// Sorted member digests (array of 32-element integer arrays).
    pub hashes: Vec<Digest>,
    /// Anchor transaction hash (serialized as raw 32-element byte array to
    /// match Go `chainhash.Hash`, accepted as byte array or hex on restore).
    #[serde(
        serialize_with = "serialize_hash_bytes",
        deserialize_with = "deserialize_hash_flexible"
    )]
    pub tx: Hash,
    /// Anchored block timestamp in UNIX seconds.
    #[serde(rename = "chaintimestamp")]
    pub chain_timestamp: i64,
    /// Flush wall-clock timestamp in UNIX seconds.
    #[serde(rename = "flushtimestamp")]
    pub flush_timestamp: i64,
    /// Hourly server collection bucket timestamp.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    /// Optional confirmation count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<i32>,
}

/// Pretty-prints a [`FlushRecord`] in upstream `dumpFlushRecord` layout.
///
/// # Errors
///
/// Returns an I/O error if writing fails.
pub fn write_flush_record_human(
    writer: &mut dyn Write,
    fr: &FlushRecord,
) -> Result<(), std::io::Error> {
    writeln!(writer, "Merkle root    : {}", encode_hex_lower(&fr.root))?;
    writeln!(writer, "Tx             : {}", fr.tx)?;
    writeln!(writer, "Chain timestamp: {}", fr.chain_timestamp)?;
    writeln!(writer, "Flush timestamp: {}", fr.flush_timestamp)?;
    for h in &fr.hashes {
        writeln!(writer, "  Flushed      : {}", encode_hex_lower(h))?;
    }
    Ok(())
}

fn write_digest_record(
    writer: &mut dyn Write,
    verbose: bool,
    record_type: &str,
    dr: &DigestReceived,
) -> Result<(), StoreError> {
    if verbose {
        let dir = format_bucket_dir(dr.timestamp);
        writeln!(writer, "Digest     : {}", dr.digest)
            .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
        writeln!(writer, "Timestamp  : {} -> {dir}", dr.timestamp)
            .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
    } else {
        let rt = RecordType {
            version: RECORD_TYPE_VERSION,
            record_type: record_type.to_string(),
        };
        serde_json::to_writer(&mut *writer, &rt)
            .map_err(|err| StoreError::Internal(format!("encode record type: {err}")))?;
        writeln!(writer).map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
        serde_json::to_writer(&mut *writer, dr)
            .map_err(|err| StoreError::Internal(format!("encode digest record: {err}")))?;
        writeln!(writer).map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
    }
    Ok(())
}

impl RedbBackend {
    /// Dumps all timestamp buckets, flush records, and global reverse-index
    /// entries to `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or I/O error.
    pub fn dump_to_writer(&self, writer: &mut dyn Write, verbose: bool) -> Result<(), StoreError> {
        let _rguard = self.read_lock();
        let rtx = self
            .db()
            .begin_read()
            .map_err(|err| StoreError::Internal(format!("begin read tx: {err}")))?;
        let buckets_tbl = rtx
            .open_table(BUCKETS)
            .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
        let bucket_digests_tbl = rtx
            .open_table(BUCKET_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
        let flush_tbl = rtx
            .open_table(FLUSH_RECORDS)
            .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
        let global_tbl = rtx
            .open_table(GLOBAL_DIGESTS)
            .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;

        let mut bucket_timestamps = Vec::new();
        for entry in buckets_tbl
            .iter()
            .map_err(|err| StoreError::Internal(format!("iterate buckets: {err}")))?
        {
            let (k, _) =
                entry.map_err(|err| StoreError::Internal(format!("read bucket key: {err}")))?;
            bucket_timestamps.push(k.value());
        }

        for ts in bucket_timestamps {
            if verbose {
                writeln!(writer, "--- Timestamp: {} {ts}", format_bucket_dir(ts))
                    .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
            }
            if let Some(raw_fr) = flush_tbl
                .get(ts)
                .map_err(|err| StoreError::Internal(format!("read flush record: {err}")))?
            {
                let fr = decode_flush_record(raw_fr.value())?;
                if verbose {
                    write_flush_record_human(writer, &fr)
                        .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
                } else {
                    let rt = RecordType {
                        version: RECORD_TYPE_VERSION,
                        record_type: RECORD_TYPE_FLUSH_RECORD.to_string(),
                    };
                    let fr_json = FlushRecordJson {
                        root: fr.root,
                        hashes: fr.hashes,
                        tx: fr.tx,
                        chain_timestamp: fr.chain_timestamp,
                        flush_timestamp: fr.flush_timestamp,
                        timestamp: ts,
                        confirmations: fr.confirmations,
                    };
                    serde_json::to_writer(&mut *writer, &rt).map_err(|err| {
                        StoreError::Internal(format!("encode record type: {err}"))
                    })?;
                    writeln!(writer)
                        .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
                    serde_json::to_writer(&mut *writer, &fr_json).map_err(|err| {
                        StoreError::Internal(format!("encode flush record: {err}"))
                    })?;
                    writeln!(writer)
                        .map_err(|err| StoreError::Internal(format!("write dump: {err}")))?;
                }
            }

            let lo = (ts, &[0u8; 32]);
            let hi = (ts, &[0xffu8; 32]);
            for entry in bucket_digests_tbl
                .range(lo..=hi)
                .map_err(|err| StoreError::Internal(format!("range bucket digests: {err}")))?
            {
                let (k, v) = entry
                    .map_err(|err| StoreError::Internal(format!("read bucket digest: {err}")))?;
                let (_, digest) = k.value();
                let dr = DigestReceived {
                    digest: encode_hex_lower(digest),
                    timestamp: v.value(),
                };
                write_digest_record(writer, verbose, RECORD_TYPE_DIGEST_RECEIVED, &dr)?;
            }
        }

        // Dump global reverse index
        for entry in global_tbl
            .iter()
            .map_err(|err| StoreError::Internal(format!("iterate global digests: {err}")))?
        {
            let (k, v) =
                entry.map_err(|err| StoreError::Internal(format!("read global digest: {err}")))?;
            let dr = DigestReceived {
                digest: encode_hex_lower(k.value()),
                timestamp: v.value(),
            };
            write_digest_record(writer, verbose, RECORD_TYPE_DIGEST_RECEIVED_GLOBAL, &dr)?;
        }

        Ok(())
    }

    /// Restores a Go- or Rust-produced NDJSON dump stream from `reader` into
    /// this `redb` database.
    ///
    /// Automatically skips an optional leading `=== Root: ...` banner line (as
    /// emitted by upstream Go `dcrtime_dumpdb` stdout) and preserves
    /// `FlushRecord.server_timestamp = fr.timestamp`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on malformed JSON, unknown version/record type,
    /// truncated record pair, or database write failure.
    pub fn restore_from_reader<R: Read>(
        &self,
        reader: R,
        verbose: bool,
    ) -> Result<usize, StoreError> {
        let _wguard = self.write_lock();
        let mut buf_reader = BufReader::new(reader);
        // Peek first non-empty line; if it begins with `=== Root:`, consume it.
        let mut first_line = String::new();
        let bytes_read = buf_reader
            .read_line(&mut first_line)
            .map_err(|err| StoreError::Internal(format!("read restore header: {err}")))?;
        if bytes_read == 0 {
            return Ok(0);
        }

        let mut stream_reader: Box<dyn BufRead> = if first_line.starts_with("=== Root:") {
            Box::new(buf_reader)
        } else {
            Box::new(BufReader::new(
                std::io::Cursor::new(first_line.into_bytes()).chain(buf_reader),
            ))
        };

        let wtx = self
            .db()
            .begin_write()
            .map_err(|err| StoreError::Internal(format!("begin restore write tx: {err}")))?;
        let mut restored_records = 0usize;
        {
            let mut buckets_tbl = wtx
                .open_table(BUCKETS)
                .map_err(|err| StoreError::Internal(format!("open buckets: {err}")))?;
            let mut bucket_digests_tbl = wtx
                .open_table(BUCKET_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open bucket_digests: {err}")))?;
            let mut flush_tbl = wtx
                .open_table(FLUSH_RECORDS)
                .map_err(|err| StoreError::Internal(format!("open flush_records: {err}")))?;
            let mut global_tbl = wtx
                .open_table(GLOBAL_DIGESTS)
                .map_err(|err| StoreError::Internal(format!("open global_digests: {err}")))?;

            while skip_json_ws(&mut *stream_reader)? {
                let rt: RecordType = {
                    let mut de = serde_json::Deserializer::from_reader(&mut *stream_reader);
                    RecordType::deserialize(&mut de)
                        .map_err(|err| StoreError::Internal(format!("decode RecordType: {err}")))?
                };
                if rt.version != RECORD_TYPE_VERSION {
                    return Err(StoreError::Internal(format!(
                        "unknown version {}",
                        rt.version
                    )));
                }

                if !skip_json_ws(&mut *stream_reader)? {
                    return Err(StoreError::Internal(format!(
                        "unexpected EOF after RecordType {}",
                        rt.record_type
                    )));
                }

                match rt.record_type.as_str() {
                    RECORD_TYPE_DIGEST_RECEIVED => {
                        let dr: DigestReceived = {
                            let mut de = serde_json::Deserializer::from_reader(&mut *stream_reader);
                            DigestReceived::deserialize(&mut de).map_err(|err| {
                                StoreError::Internal(format!("parse DigestReceived: {err}"))
                            })?
                        };
                        if dr.timestamp <= 0 {
                            return Err(StoreError::Internal(format!(
                                "invalid timestamp: {}",
                                dr.timestamp
                            )));
                        }
                        let hash = decode_sha256_hex(&dr.digest).map_err(|err| {
                            StoreError::Internal(format!("invalid digest {}: {err}", dr.digest))
                        })?;
                        buckets_tbl
                            .insert(dr.timestamp, ())
                            .map_err(|err| StoreError::Internal(format!("insert bucket: {err}")))?;
                        bucket_digests_tbl
                            .insert((dr.timestamp, &hash), dr.timestamp)
                            .map_err(|err| {
                                StoreError::Internal(format!("insert bucket digest: {err}"))
                            })?;
                    }
                    RECORD_TYPE_FLUSH_RECORD => {
                        let fr_json: FlushRecordJson = {
                            let mut de = serde_json::Deserializer::from_reader(&mut *stream_reader);
                            FlushRecordJson::deserialize(&mut de).map_err(|err| {
                                StoreError::Internal(format!("parse FlushRecordJSON: {err}"))
                            })?
                        };
                        if fr_json.timestamp <= 0 {
                            return Err(StoreError::Internal(format!(
                                "invalid flush timestamp: {}",
                                fr_json.timestamp
                            )));
                        }
                        if verbose {
                            println!("{}", format_bucket_dir(fr_json.timestamp));
                        }
                        let fr = FlushRecord {
                            root: fr_json.root,
                            hashes: fr_json.hashes,
                            tx: fr_json.tx,
                            chain_timestamp: fr_json.chain_timestamp,
                            flush_timestamp: fr_json.flush_timestamp,
                            confirmations: fr_json.confirmations,
                            server_timestamp: fr_json.timestamp,
                        };
                        let encoded = encode_flush_record(&fr)?;
                        buckets_tbl
                            .insert(fr_json.timestamp, ())
                            .map_err(|err| StoreError::Internal(format!("insert bucket: {err}")))?;
                        flush_tbl
                            .insert(fr_json.timestamp, encoded.as_slice())
                            .map_err(|err| {
                                StoreError::Internal(format!("insert flush record: {err}"))
                            })?;
                    }
                    RECORD_TYPE_DIGEST_RECEIVED_GLOBAL => {
                        let dr: DigestReceived = {
                            let mut de = serde_json::Deserializer::from_reader(&mut *stream_reader);
                            DigestReceived::deserialize(&mut de).map_err(|err| {
                                StoreError::Internal(format!("parse global DigestReceived: {err}"))
                            })?
                        };
                        if dr.timestamp <= 0 {
                            return Err(StoreError::Internal(format!(
                                "invalid global timestamp: {}",
                                dr.timestamp
                            )));
                        }
                        let hash = decode_sha256_hex(&dr.digest).map_err(|err| {
                            StoreError::Internal(format!(
                                "invalid global digest {}: {err}",
                                dr.digest
                            ))
                        })?;
                        global_tbl.insert(&hash, dr.timestamp).map_err(|err| {
                            StoreError::Internal(format!("insert global digest: {err}"))
                        })?;
                    }
                    other => {
                        return Err(StoreError::Internal(format!(
                            "invalid record type: {other}"
                        )));
                    }
                }
                restored_records = restored_records.saturating_add(1);
            }
        }
        wtx.commit()
            .map_err(|err| StoreError::Internal(format!("commit restore tx: {err}")))?;
        self.sync_indexes_and_caches()?;
        Ok(restored_records)
    }
}

/// Consumes leading ASCII JSON whitespace from `reader`, returning `Ok(true)`
/// if another non-whitespace byte is available or `Ok(false)` on clean EOF.
fn skip_json_ws<R: BufRead + ?Sized>(reader: &mut R) -> Result<bool, StoreError> {
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|err| StoreError::Internal(format!("read restore stream: {err}")))?;
        if buf.is_empty() {
            return Ok(false);
        }
        let ws_len = buf
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        if ws_len == 0 {
            return Ok(true);
        }
        reader.consume(ws_len);
    }
}
