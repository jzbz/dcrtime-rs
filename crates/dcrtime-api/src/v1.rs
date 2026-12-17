// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2019 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Wire-compatible `dcrtime` REST API v1 routes, result codes, and payloads.

use dcrtime_merkle::Branch;
use serde::{Deserialize, Serialize};

use crate::deserialize_null_default;

/// API v1 version number.
pub const API_VERSION: u32 = 1;

/// Operation completed successfully.
pub const RESULT_OK: i32 = 0;
/// Digest already exists and was rejected.
pub const RESULT_EXISTS_ERROR: i32 = 1;
/// Timestamp or digest does not exist.
pub const RESULT_DOESNT_EXIST_ERROR: i32 = 2;
/// Collection querying is disabled.
pub const RESULT_DISABLED: i32 = 3;

/// Route URL prefix for API v1.
pub const ROUTE_PREFIX: &str = "/v1";
/// Route for server status (`POST`).
pub const STATUS_ROUTE: &str = "/v1/status/";
/// Non-trailing-slash health check route (`GET`).
pub const STATUS_ALT_ROUTE: &str = "/v1/status";
/// Route for submitting digest batches (`POST`).
pub const TIMESTAMP_ROUTE: &str = "/v1/timestamp/";
/// Route for verifying digests and timestamps (`POST`).
pub const VERIFY_ROUTE: &str = "/v1/verify/";
/// Route for retrieving wallet balance (`GET`, requires `apitoken`).
pub const WALLET_BALANCE_ROUTE: &str = "/v1/balance";
/// Route for retrieving last successful anchor details (`GET`).
pub const LAST_ANCHOR_ROUTE: &str = "/v1/last";

/// Maps a v1 result code to its upstream human-readable message.
#[must_use]
pub const fn result_text(code: i32) -> Option<&'static str> {
    match code {
        RESULT_OK => Some("OK"),
        RESULT_EXISTS_ERROR => Some("Exists"),
        RESULT_DOESNT_EXIST_ERROR => Some("Doesn't exist"),
        RESULT_DISABLED => Some("Query disallowed"),
        _ => None,
    }
}

/// Request payload for `POST /v1/status/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Client-chosen request identifier echoed back in [`StatusReply`].
    #[serde(default)]
    pub id: String,
}

/// Response payload for `POST /v1/status/` and `GET /v1/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
}

/// Request payload for `POST /v1/timestamp/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    /// Optional client identifier.
    #[serde(default)]
    pub id: String,
    /// Batch of 64-character hex SHA-256 digests to anchor.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
}

/// Response payload for `POST /v1/timestamp/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampReply {
    /// Echoed client identifier.
    #[serde(default)]
    pub id: String,
    /// Hourly collection timestamp assigned by the server.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// Processed digests in request order.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
    /// Per-digest v1 result codes (`0 = OK`, `1 = Exists`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub results: Vec<i32>,
}

/// Request payload for `POST /v1/verify/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    /// Optional client identifier.
    #[serde(default)]
    pub id: String,
    /// Digests to verify.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
    /// Hourly server collection timestamps to verify.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub timestamps: Vec<i64>,
}

/// Blockchain anchor proof metadata for a verified digest in API v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainInformation {
    /// Anchored block timestamp (UNIX seconds), or `0` until confirmed.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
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

/// Blockchain anchor metadata for a verified collection timestamp in API v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInformation {
    /// Anchored block timestamp (UNIX seconds), or `0` until confirmed.
    #[serde(rename = "chaintimestamp", default)]
    pub chain_timestamp: i64,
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

/// Per-digest verification result in API v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyDigest {
    /// Queried digest (lowercase 64-char hex).
    #[serde(default)]
    pub digest: String,
    /// Hourly server collection timestamp.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// v1 result code (`0 = OK`, `2 = Doesn't exist`).
    #[serde(default)]
    pub result: i32,
    /// On-chain anchor metadata and Merkle path.
    #[serde(rename = "chaininformation", default)]
    pub chain_information: ChainInformation,
}

/// Per-timestamp verification result in API v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyTimestamp {
    /// Queried server collection timestamp.
    #[serde(rename = "servertimestamp", default)]
    pub server_timestamp: i64,
    /// v1 result code (`0 = OK`, `2 = Doesn't exist`, `3 = Disabled`).
    #[serde(default)]
    pub result: i32,
    /// Collection metadata and member digests.
    #[serde(rename = "collectioninformation", default)]
    pub collection_information: CollectionInformation,
}

/// Response payload for `POST /v1/verify/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReply {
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

/// Response payload for `GET /v1/balance`.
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

/// Response payload for `GET /v1/last`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_accepts_null_timestamps_like_go() {
        let raw = r#"{"id":"dcrtime cli","digests":["d412ba345bc44fb6fbbaf2db9419b648752ecfcda6fd1aec213b45a5584d1b13"],"timestamps":null}"#;
        let parsed: Verify = serde_json::from_str(raw).expect("parse v1 verify");
        assert_eq!(parsed.id, "dcrtime cli");
        assert_eq!(parsed.digests.len(), 1);
        assert!(parsed.timestamps.is_empty());
    }
}
