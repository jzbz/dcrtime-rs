// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Wire-compatible REST API v1 and v2 types, validators, UTC bucket timestamp
//! formatting/parsing, URL-encoded form codecs, and Decred V0 `OP_RETURN`
//! Merkle root script helpers for `dcrtime-rs`.

pub mod v1;
pub mod v2;

use std::env;
use std::fmt;
use std::path::PathBuf;

use dcroxide_certgen::civil_from_unix;
use dcroxide_txscript::{OP_DATA_32, OP_RETURN};
use dcrtime_merkle::{DIGEST_SIZE, Digest};
use serde::{Deserialize, Deserializer, Serialize};

/// Default mainnet `dcrtimed` hostname.
pub const DEFAULT_MAINNET_TIME_HOST: &str = "time.decred.org";
/// Default mainnet `dcrtimed` HTTPS port.
pub const DEFAULT_MAINNET_TIME_PORT: &str = "49152";
/// Default testnet `dcrtimed` hostname.
pub const DEFAULT_TESTNET_TIME_HOST: &str = "time-testnet.decred.org";
/// Default testnet `dcrtimed` HTTPS port.
pub const DEFAULT_TESTNET_TIME_PORT: &str = "59152";

/// Default mainnet `dcrdata` transaction API base URL.
pub const DEFAULT_MAINNET_DCRDATA_TX_URL: &str = "https://explorer.dcrdata.org/api/tx/";
/// Default testnet `dcrdata` transaction API base URL.
pub const DEFAULT_TESTNET_DCRDATA_TX_URL: &str = "https://testnet.dcrdata.org/api/tx/";

/// All-zero 64-character hex sentinel emitted for unanchored/unflushed hashes.
pub const ZERO_HASH_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Generic JSON error payload returned by `dcrtimed` on non-200 responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReply {
    /// Human-readable error message.
    pub error: String,
}

/// Errors produced by `dcrtime-api` validators and parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Input was not a valid 64-character hexadecimal SHA-256 digest.
    InvalidDigest,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigest => f.write_str("invalid SHA-256 digest"),
        }
    }
}

impl std::error::Error for ApiError {}

/// Returns `true` when `s` matches upstream `RegexpSHA256` (`^[A-Fa-f0-9]{64}$`).
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `s` matches upstream `RegexpTimestamp` (`^[0-9]{10}$`).
#[must_use]
pub fn is_valid_timestamp_str(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` when `s` is the 64-character all-zero hexadecimal sentinel.
#[must_use]
pub fn is_zero_hash_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b == b'0')
}

/// Decodes a 64-character hexadecimal SHA-256 string into 32 raw bytes.
///
/// # Errors
///
/// Returns [`ApiError::InvalidDigest`] if `s` is not 64 ASCII hex digits.
pub fn decode_sha256_hex(s: &str) -> Result<Digest, ApiError> {
    if !is_valid_sha256_hex(s) {
        return Err(ApiError::InvalidDigest);
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; DIGEST_SIZE];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i.saturating_mul(2)]).ok_or(ApiError::InvalidDigest)?;
        let lo = hex_nibble(bytes[i.saturating_mul(2).saturating_add(1)])
            .ok_or(ApiError::InvalidDigest)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX_LOWER[usize::from(b >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes arbitrary even-length hexadecimal text into raw bytes.
///
/// # Errors
///
/// Returns an error if the length is odd or any byte is not ASCII hex.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex string length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(bytes[i.saturating_add(1)])
            .ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Builds a Decred V0 `OP_RETURN` null-data script committing a 32-byte Merkle
/// root (`OP_RETURN <OP_DATA_32> <32 bytes>`).
#[must_use]
pub fn build_op_return_merkle_script(root: &Digest) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(OP_RETURN);
    script.push(OP_DATA_32);
    script.extend_from_slice(root);
    script
}

/// Extracts a 32-byte Merkle root from a Decred V0 `OP_RETURN` null-data script.
///
/// Matches upstream `extractNullDataMerkleRootV0`: expects exact length 34 with
/// `OP_RETURN` followed by `OP_DATA_32` and 32 payload bytes.
#[must_use]
pub fn extract_null_data_merkle_root_v0(script: &[u8]) -> Option<Digest> {
    if script.len() == 34 && script[0] == OP_RETURN && script[1] == OP_DATA_32 {
        let mut root = [0u8; DIGEST_SIZE];
        root.copy_from_slice(&script[2..34]);
        Some(root)
    } else {
        None
    }
}

/// Converts a UTC civil date/time to a UNIX timestamp (seconds since
/// 1970-01-01T00:00:00Z) using Howard Hinnant's proleptic Gregorian formula,
/// validating calendar bounds.
#[must_use]
pub fn unix_from_civil(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let mp = if m > 2 {
        m.checked_sub(3)?
    } else {
        m.checked_add(9)?
    };
    let doy = mp
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(i64::from(day))?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    let day_secs = days.checked_mul(86_400)?;
    let time_secs = i64::from(hour)
        .checked_mul(3_600)?
        .checked_add(i64::from(minute).checked_mul(60)?)?
        .checked_add(i64::from(second))?;
    day_secs.checked_add(time_secs)
}

fn is_leap_year(year: i64) -> bool {
    (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) || year.rem_euclid(400) == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Formats a UNIX timestamp as upstream `ts2dirname` (`YYYY-MM/DD/HHMMSS` UTC).
#[must_use]
pub fn format_bucket_dir(ts: i64) -> String {
    let (year, month, day, hour, min, sec) = civil_from_unix(ts);
    format!("{year:04}-{month:02}/{day:02}/{hour:02}{min:02}{sec:02}")
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u32::from(b.wrapping_sub(b'0'));
        val = val.checked_mul(10)?.checked_add(digit)?;
    }
    Some(val)
}

/// Parses an upstream bucket directory string (`YYYY-MM/DD/HHMMSS` UTC) into
/// UNIX seconds.
#[must_use]
pub fn parse_bucket_dir(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 17 || b[4] != b'-' || b[7] != b'/' || b[10] != b'/' {
        return None;
    }
    let year = i64::from(parse_ascii_u32(&b[0..4])?);
    let month = parse_ascii_u32(&b[5..7])?;
    let day = parse_ascii_u32(&b[8..10])?;
    let hour = parse_ascii_u32(&b[11..13])?;
    let min = parse_ascii_u32(&b[13..15])?;
    let sec = parse_ascii_u32(&b[15..17])?;
    unix_from_civil(year, month, day, hour, min, sec)
}

/// Formats a UNIX timestamp as upstream compact format (`YYYYMMDD.HHMMSS` UTC).
#[must_use]
pub fn format_compact_timestamp(ts: i64) -> String {
    let (year, month, day, hour, min, sec) = civil_from_unix(ts);
    format!("{year:04}{month:02}{day:02}.{hour:02}{min:02}{sec:02}")
}

/// Parses an upstream compact timestamp (`YYYYMMDD.HHMMSS` UTC) into UNIX
/// seconds.
#[must_use]
pub fn parse_compact_timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 15 || b[8] != b'.' {
        return None;
    }
    let year = i64::from(parse_ascii_u32(&b[0..4])?);
    let month = parse_ascii_u32(&b[4..6])?;
    let day = parse_ascii_u32(&b[6..8])?;
    let hour = parse_ascii_u32(&b[9..11])?;
    let min = parse_ascii_u32(&b[11..13])?;
    let sec = parse_ascii_u32(&b[13..15])?;
    unix_from_civil(year, month, day, hour, min, sec)
}

/// Formats a UNIX timestamp in Go `time.UnixDate` UTC layout
/// (`Mon Jan _2 15:04:05 UTC 2006`).
#[must_use]
pub fn format_unix_date_utc(ts: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, day, hour, min, sec) = civil_from_unix(ts);
    let days = ts.div_euclid(86_400);
    let wd_idx = usize::try_from(days.rem_euclid(7)).unwrap_or(0);
    let mon_idx = usize::try_from(month.saturating_sub(1)).unwrap_or(0);
    let wd = WEEKDAYS[wd_idx];
    let mon = MONTHS[mon_idx.min(11)];
    format!("{wd} {mon} {day:2} {hour:02}:{min:02}:{sec:02} UTC {year:04}")
}

/// Platform default application data directory matching `btcutil.AppDataDir`.
#[must_use]
pub fn app_data_dir(app_name: &str, roaming: bool) -> PathBuf {
    let _ = roaming;
    let trimmed = app_name.trim_start_matches('.');
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    #[cfg(target_os = "macos")]
    {
        let mut cap = String::new();
        let mut chars = trimmed.chars();
        if let Some(first) = chars.next() {
            for c in first.to_uppercase() {
                cap.push(c);
            }
            cap.push_str(chars.as_str());
        }
        home.join("Library").join("Application Support").join(cap)
    }
    #[cfg(target_os = "windows")]
    {
        let base = env::var_os("LOCALAPPDATA")
            .or_else(|| env::var_os("APPDATA"))
            .map(PathBuf::from)
            .unwrap_or(home);
        let mut cap = String::new();
        let mut chars = trimmed.chars();
        if let Some(first) = chars.next() {
            for c in first.to_uppercase() {
                cap.push(c);
            }
            cap.push_str(chars.as_str());
        }
        base.join(cap)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(format!(".{}", trimmed.to_ascii_lowercase()))
    }
}

/// Expands leading `~` and `$ENV` / `${ENV}` placeholders in a filesystem path.
#[must_use]
pub fn clean_and_expand_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let expanded_tilde = if trimmed == "~" {
        env::var("HOME").unwrap_or_else(|_| "~".to_string())
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        match env::var("HOME") {
            Ok(home) => format!("{home}/{rest}"),
            Err(_) => trimmed.to_string(),
        }
    } else {
        trimmed.to_string()
    };

    let mut out = String::with_capacity(expanded_tilde.len());
    let chars: Vec<char> = expanded_tilde.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '$' {
            let next = i.saturating_add(1);
            if next < chars.len() && chars[next] == '{' {
                let mut end = next.saturating_add(1);
                while end < chars.len() && chars[end] != '}' {
                    end = end.saturating_add(1);
                }
                if end < chars.len() {
                    let var: String = chars[next.saturating_add(1)..end].iter().collect();
                    if let Ok(val) = env::var(&var) {
                        out.push_str(&val);
                    }
                    i = end.saturating_add(1);
                    continue;
                }
            } else {
                let mut end = next;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end = end.saturating_add(1);
                }
                if end > next {
                    let var: String = chars[next..end].iter().collect();
                    if let Ok(val) = env::var(&var) {
                        out.push_str(&val);
                    }
                    i = end;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i = i.saturating_add(1);
    }

    PathBuf::from(out)
}

/// Parses an INI option value consistently across `dcrtimed.conf` and
/// `dcrtime.conf`.
///
/// When wrapped in a matching pair of single or double quotes, removes only
/// that outer pair and preserves all interior characters (including `#` and
/// `;`). Otherwise, optionally strips trailing whitespace-prefixed inline
/// comments (` ;`, ` #`, `\t;`, `\t#`) when `strip_inline_comments` is `true`
/// (disabled for secret keys such as `walletpass`, `dcrdpass`, and `apitoken`
/// so unquoted secrets containing ` #` or ` ;` are never silently truncated).
#[must_use]
pub fn parse_ini_value(raw: &str, strip_inline_comments: bool) -> String {
    let trimmed = raw.trim();
    if let Some(unquoted) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unquoted.to_string();
    }
    if let Some(unquoted) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return unquoted.to_string();
    }
    if !strip_inline_comments {
        return trimmed.to_string();
    }
    let mut out = trimmed;
    for marker in [" ;", " #", "\t;", "\t#"] {
        if let Some((before, _)) = out.split_once(marker) {
            out = before.trim_end();
        }
    }
    out.to_string()
}

/// Deserializes a JSON `null` or missing array as an empty `Vec<T>`, matching
/// Go's `encoding/json` slice decoding semantics.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let opt = Option::<Vec<T>>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_v1_sha256_vectors() {
        let cases = [
            (
                "360f84035942243c6a36537ae2f8673485e6c04455a0a85a0db19690f2541480",
                true,
            ),
            (
                "27042f4e6eca7d0b2a7ee4026df2ecfa51d3339e6d122aa099118ecd8563bad9",
                true,
            ),
            (
                "b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dc",
                true,
            ),
            (
                " 360f84035942243c6a36537ae2f8673485e6c04455a0a85a0db19690f2541480",
                false,
            ),
            (
                "27042f4e6eca7d0b2a7ee4026df2ecfa51d3339e6d122aa099118ecd8563bad9 ",
                false,
            ),
            (
                "0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dc",
                false,
            ),
            (
                "b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227d",
                false,
            ),
            (
                "b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dcaaa",
                false,
            ),
            (
                "aaab0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dc",
                false,
            ),
            (
                "b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dcZ",
                false,
            ),
            (
                "Zb0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dc",
                false,
            ),
            (
                "b0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227dZ",
                false,
            ),
            (
                "Zb0b3e798e388f85158a9eb6c5053b81e76aa77e7a780d21cebb8e127517227d",
                false,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(is_valid_sha256_hex(input), expected, "input={input:?}");
        }
    }

    #[test]
    fn upstream_v1_timestamp_vectors() {
        let cases = [
            ("1523296148", true),
            (" 1523296148", false),
            ("1523296148 ", false),
            ("523296148", false),
            ("152329614", false),
            ("15232961489", false),
            ("91523296148", false),
            ("1523296148a", false),
            ("a1523296148", false),
            ("152329614a", false),
            ("a523296148", false),
        ];
        for (input, expected) in cases {
            assert_eq!(is_valid_timestamp_str(input), expected, "input={input:?}");
        }
    }

    #[test]
    fn utc_formatting_and_parsing_roundtrip() {
        let ts = 1_497_009_600i64; // 2017-06-09 12:00:00 UTC
        assert_eq!(format_bucket_dir(ts), "2017-06/09/120000");
        assert_eq!(parse_bucket_dir("2017-06/09/120000"), Some(ts));
        assert_eq!(format_compact_timestamp(ts), "20170609.120000");
        assert_eq!(parse_compact_timestamp("20170609.120000"), Some(ts));
        assert_eq!(format_unix_date_utc(0), "Thu Jan  1 00:00:00 UTC 1970");
        assert_eq!(parse_bucket_dir("2017-02/29/000000"), None);
        assert_eq!(parse_bucket_dir("2020-02/29/000000"), Some(1_582_934_400));
        // Multi-byte UTF-8 sequences matching exact byte length must return None, not panic.
        assert_eq!(parse_bucket_dir("2020-01/01/€€"), None);
        assert_eq!(parse_bucket_dir("€a-01/01/000000"), None);
        assert_eq!(parse_compact_timestamp("20200101.€€"), None);
        assert_eq!(parse_compact_timestamp("€a010101.000000"), None);
        // Non-digit ASCII signs must also be rejected.
        assert_eq!(parse_bucket_dir("+202-01/01/+1+2+3"), None);
        assert_eq!(parse_compact_timestamp("+2020101.+1+2+3"), None);
    }

    #[test]
    fn encode_hex_lower_all_bytes() {
        let all: Vec<u8> = (0u8..=255).collect();
        let encoded = encode_hex_lower(&all);
        assert_eq!(encoded.len(), 512);
        assert!(encoded.starts_with("000102030405060708090a0b0c0d0e0f"));
        assert!(encoded.ends_with("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
        assert_eq!(decode_hex(&encoded).expect("decode"), all);
    }

    #[test]
    fn op_return_script_roundtrip() {
        let root =
            decode_sha256_hex("9788d5d7b85f2b68ec21d26e738dce6cdd367ee0ec58b53ad6bd4d46b0bc3018")
                .expect("hex");
        let script = build_op_return_merkle_script(&root);
        assert_eq!(script.len(), 34);
        assert_eq!(script[0], 0x6a);
        assert_eq!(script[1], 0x20);
        assert_eq!(extract_null_data_merkle_root_v0(&script), Some(root));
        assert_eq!(extract_null_data_merkle_root_v0(&script[..33]), None);
    }

    #[test]
    fn parse_ini_value_handles_quotes_and_inline_comments_consistently() {
        // Non-secret keys strip trailing whitespace-prefixed inline comments.
        assert_eq!(parse_ini_value("127.0.0.1 # local", true), "127.0.0.1");
        assert_eq!(parse_ini_value("59152\t; testnet", true), "59152");
        assert_eq!(
            parse_ini_value(" \"quoted # value ; keep\" ", true),
            "quoted # value ; keep"
        );
        assert_eq!(parse_ini_value("'single ; value'", true), "single ; value");

        // Unmatched quotes are preserved and only one matching outer quote pair is stripped.
        assert_eq!(parse_ini_value("abc'", false), "abc'");
        assert_eq!(parse_ini_value("\"'abc'\"", false), "'abc'");
        assert_eq!(parse_ini_value("\"foo'\"", false), "foo'");

        // Secret keys preserve unquoted `#` and `;` substrings verbatim.
        assert_eq!(parse_ini_value("my #secret ;val", false), "my #secret ;val");
        assert_eq!(
            parse_ini_value("  tok\t#notcomment  ", false),
            "tok\t#notcomment"
        );
    }
}
