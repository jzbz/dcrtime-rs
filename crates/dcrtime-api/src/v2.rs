// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Wire-compatible `dcrtime` REST API v2 routes, result codes, payloads, and
//! URL-encoded form helpers.

use dcrtime_merkle::Branch;
use serde::{Deserialize, Serialize};

use crate::deserialize_null_default;

/// API v2 version number.
pub const API_VERSION: u32 = 2;

/// Operation on the backend was invalid.
pub const RESULT_INVALID: i32 = 0;
/// Operation completed successfully.
pub const RESULT_OK: i32 = 1;
/// Digest already exists and was rejected.
pub const RESULT_EXISTS_ERROR: i32 = 2;
/// Timestamp or digest does not exist.
pub const RESULT_DOESNT_EXIST_ERROR: i32 = 3;
/// Querying is disabled.
pub const RESULT_DISABLED: i32 = 4;

/// Top-level route for discovering supported API versions (`GET`).
pub const VERSION_ROUTE: &str = "/version";
/// Route URL prefix for API v2.
pub const ROUTE_PREFIX: &str = "/v2";
/// Route for server status (`POST`).
pub const STATUS_ROUTE: &str = "/v2/status";
/// Route for single-digest form timestamping (`POST` / `GET`).
pub const TIMESTAMP_ROUTE: &str = "/v2/timestamp";
/// Route for single-digest/timestamp form verification (`POST` / `GET`).
pub const VERIFY_ROUTE: &str = "/v2/verify";
/// Route for batch JSON digest timestamping (`POST`).
pub const TIMESTAMP_BATCH_ROUTE: &str = "/v2/timestamp/batch";
/// Route for batch JSON digest/timestamp verification (`POST`).
pub const VERIFY_BATCH_ROUTE: &str = "/v2/verify/batch";
/// Route for retrieving wallet balance (`GET`, requires `apitoken`).
pub const WALLET_BALANCE_ROUTE: &str = "/v2/balance";
/// Route for retrieving last successful anchor details (`GET`).
pub const LAST_ANCHOR_ROUTE: &str = "/v2/last";
/// Route for retrieving the last `N` digests (`POST`).
pub const LAST_DIGESTS_ROUTE: &str = "/v2/last-digests";

/// Maps a v2 result code to its upstream human-readable message.
#[must_use]
pub const fn result_text(code: i32) -> Option<&'static str> {
    match code {
        RESULT_INVALID => Some("Invalid"),
        RESULT_OK => Some("OK"),
        RESULT_EXISTS_ERROR => Some("Exists"),
        RESULT_DOESNT_EXIST_ERROR => Some("Doesn't exist"),
        RESULT_DISABLED => Some("Query disallowed"),
        _ => None,
    }
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// Request payload for `POST /v2/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Client-chosen request identifier echoed back in [`StatusReply`].
    #[serde(default)]
    pub id: String,
}

/// Response payload for `POST /v2/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
}

/// Response payload for `GET /version`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionReply {
    /// Enabled API version numbers (e.g. `[1, 2]`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub versions: Vec<u32>,
    /// Route prefixes corresponding to [`Self::versions`] (e.g. `["/v1", "/v2"]`).
    #[serde(
        rename = "routeprefixes",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub route_prefixes: Vec<String>,
}

/// Form parameters for `POST`/`GET /v2/timestamp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timestamp {
    /// Optional client identifier.
    pub id: String,
    /// Single 64-character hex SHA-256 digest.
    pub digest: String,
}

/// Response payload for `POST`/`GET /v2/timestamp`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
    /// Hourly collection timestamp assigned by the server.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Processed digest.
    #[serde(default)]
    pub digest: String,
    /// v2 result code (`1 = OK`, `2 = Exists`).
    #[serde(default)]
    pub result: i32,
}

/// Form parameters for `POST`/`GET /v2/verify`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verify {
    /// Optional client identifier.
    pub id: String,
    /// Optional 64-character hex SHA-256 digest.
    pub digest: String,
    /// Optional hourly collection timestamp (`0` when absent).
    pub timestamp: i64,
}

/// Response payload for `POST`/`GET /v2/verify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
    /// Single digest verification result.
    #[serde(default)]
    pub digest: VerifyDigest,
    /// Single collection timestamp verification result.
    #[serde(default)]
    pub timestamp: VerifyTimestamp,
}

/// Request payload for `POST /v2/timestamp/batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampBatch {
    /// Optional client identifier.
    #[serde(default)]
    pub id: String,
    /// Batch of 64-character hex SHA-256 digests to anchor.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
}

/// Response payload for `POST /v2/timestamp/batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampBatchReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
    /// Hourly collection timestamp assigned by the server.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Processed digests in request order.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
    /// Per-digest v2 result codes (`1 = OK`, `2 = Exists`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub results: Vec<i32>,
}

/// Request payload for `POST /v2/verify/batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyBatch {
    /// Optional client identifier.
    #[serde(default)]
    pub id: String,
    /// Digests to verify.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
    /// Collection timestamps to verify.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub timestamps: Vec<i64>,
}

/// Response payload for `POST /v2/verify/batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyBatchReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
    /// Per-digest verification results.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<VerifyDigest>,
    /// Per-timestamp verification results.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub timestamps: Vec<VerifyTimestamp>,
}

/// Request payload for `POST /v2/last-digests`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastDigests {
    /// Number of recent digests to return.
    #[serde(rename = "number", default)]
    pub n: i32,
}

/// Response payload for `POST /v2/last-digests`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastDigestsReply {
    /// Most recent digests sorted from newest bucket to oldest.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<VerifyDigest>,
}

/// Blockchain anchor proof metadata for a verified digest in API v2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInformation {
    /// Anchored block timestamp (UNIX seconds), or `0` until confirmed.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
    /// Current transaction confirmations while confirming (present even when `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<i32>,
    /// Minimum confirmations required before finalizing `chaintimestamp`.
    #[serde(
        rename = "minconfirmations",
        default,
        skip_serializing_if = "is_zero_i32"
    )]
    pub min_confirmations: i32,
    /// Anchor transaction hash (64-char hex, all zeroes until flushed).
    #[serde(default)]
    pub transaction: String,
    /// Anchored SHA-256 Merkle root (64-char hex, all zeroes until flushed).
    #[serde(rename = "merkleroot", default)]
    pub merkle_root: String,
    /// Merkle authentication path proving leaf inclusion.
    #[serde(rename = "merklepath", default)]
    pub merkle_path: Branch,
}

/// Blockchain anchor metadata for a verified collection timestamp in API v2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInformation {
    /// Anchored block timestamp (UNIX seconds), or `0` until confirmed.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
    /// Current transaction confirmations while confirming.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<i32>,
    /// Minimum confirmations required before finalizing `chaintimestamp`.
    #[serde(
        rename = "minconfirmations",
        default,
        skip_serializing_if = "is_zero_i32"
    )]
    pub min_confirmations: i32,
    /// Anchor transaction hash.
    #[serde(default)]
    pub transaction: String,
    /// Anchored SHA-256 Merkle root.
    #[serde(rename = "merkleroot", default)]
    pub merkle_root: String,
    /// All digests in the collection.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
}

/// Per-digest verification result in API v2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyDigest {
    /// Queried digest (lowercase 64-char hex).
    #[serde(default)]
    pub digest: String,
    /// Hourly server collection timestamp.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Timestamp when the server flushed this collection to the blockchain.
    #[serde(rename = "flushtimestamp", default)]
    pub flush_timestamp: i64,
    /// v2 result code (`1 = OK`, `3 = Doesn't exist`).
    #[serde(default)]
    pub result: i32,
    /// On-chain anchor metadata and Merkle path.
    #[serde(rename = "chaininformation", default)]
    pub chain_information: ChainInformation,
}

/// Per-timestamp verification result in API v2.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyTimestamp {
    /// Queried server collection timestamp.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Timestamp when the server flushed this collection to the blockchain.
    #[serde(rename = "flushtimestamp", default)]
    pub flush_timestamp: i64,
    /// v2 result code (`1 = OK`, `3 = Doesn't exist`, `4 = Disabled`).
    #[serde(default)]
    pub result: i32,
    /// Collection metadata and member digests.
    #[serde(rename = "collectioninformation", default)]
    pub collection_information: CollectionInformation,
}

/// Response payload for `GET /v2/balance`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletBalanceReply {
    /// Total wallet balance in atoms.
    #[serde(default)]
    pub total: i64,
    /// Spendable wallet balance in atoms.
    #[serde(default)]
    pub spendable: i64,
    /// Unconfirmed wallet balance in atoms.
    #[serde(default)]
    pub unconfirmed: i64,
}

/// Response payload for `GET /v2/last`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastAnchorReply {
    /// Block timestamp of last confirmed anchor (UNIX seconds, `0` if confirming).
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
    /// Anchor transaction hash.
    #[serde(default)]
    pub transaction: String,
    /// Block hash containing the anchor transaction.
    #[serde(rename = "blockhash", default)]
    pub block_hash: String,
    /// Block height containing the anchor transaction.
    #[serde(rename = "blockheight", default)]
    pub block_height: i32,
}

/// Parses an `application/x-www-form-urlencoded` query or body string into
/// decoded `(key, value)` pairs.
#[must_use]
pub fn parse_urlencoded_form(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode_form(k), percent_decode_form(v)));
    }
    out
}

/// Encodes `(key, value)` pairs as `application/x-www-form-urlencoded`.
#[must_use]
pub fn encode_urlencoded_form(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, &(k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        percent_encode_form(k, &mut out);
        out.push('=');
        percent_encode_form(v, &mut out);
    }
    out
}

/// Returns the first value matching `key` from parsed form pairs.
#[must_use]
pub fn form_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn percent_decode_form(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i = i.saturating_add(1);
            }
            b'%' if i.saturating_add(2) < bytes.len() => {
                if let (Some(hi), Some(lo)) = (
                    crate::hex_nibble(bytes[i.saturating_add(1)]),
                    crate::hex_nibble(bytes[i.saturating_add(2)]),
                ) {
                    out.push((hi << 4) | lo);
                    i = i.saturating_add(3);
                } else {
                    out.push(b'%');
                    i = i.saturating_add(1);
                }
            }
            other => {
                out.push(other);
                i = i.saturating_add(1);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_form(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push(char::from(HEX[usize::from(other >> 4)]));
                out.push(char::from(HEX[usize::from(other & 0x0f)]));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_information_confirmations_zero_not_omitted() {
        let confirming = ChainInformation {
            chain_timestamp: 0,
            confirmations: Some(0),
            min_confirmations: 6,
            transaction: "aa".repeat(32),
            merkle_root: "bb".repeat(32),
            merkle_path: Branch::default(),
        };
        let json = serde_json::to_string(&confirming).expect("serialize");
        assert!(json.contains(r#""confirmations":0"#), "got: {json}");
        assert!(json.contains(r#""minconfirmations":6"#), "got: {json}");

        let finalized = ChainInformation {
            chain_timestamp: 1_700_000_000,
            confirmations: None,
            min_confirmations: 0,
            transaction: "aa".repeat(32),
            merkle_root: "bb".repeat(32),
            merkle_path: Branch::default(),
        };
        let json2 = serde_json::to_string(&finalized).expect("serialize");
        assert!(!json2.contains("confirmations"), "got: {json2}");
        assert!(!json2.contains("minconfirmations"), "got: {json2}");
    }

    #[test]
    fn urlencoded_form_roundtrip() {
        let encoded = encode_urlencoded_form(&[
            ("id", "dcrtime cli & test"),
            ("digest", &"ab".repeat(32)),
            ("timestamp", "1497009600"),
        ]);
        let parsed = parse_urlencoded_form(&encoded);
        assert_eq!(form_get(&parsed, "id"), Some("dcrtime cli & test"));
        assert_eq!(form_get(&parsed, "digest"), Some("ab".repeat(32).as_str()));
        assert_eq!(form_get(&parsed, "timestamp"), Some("1497009600"));
    }
}
