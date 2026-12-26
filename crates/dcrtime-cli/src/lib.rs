// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust implementations of the `dcrtime` and `dcrtime_checker` CLI tools.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use dcrtime_api::{
    DEFAULT_MAINNET_DCRDATA_TX_URL, DEFAULT_MAINNET_TIME_HOST, DEFAULT_MAINNET_TIME_PORT,
    DEFAULT_TESTNET_DCRDATA_TX_URL, DEFAULT_TESTNET_TIME_HOST, DEFAULT_TESTNET_TIME_PORT,
    app_data_dir, clean_and_expand_path, decode_sha256_hex, encode_hex_lower, format_unix_date_utc,
    is_valid_sha256_hex, is_valid_timestamp_str, is_zero_hash_hex, v1, v2,
};
use dcrtime_merkle::{Branch, Digest, verify_digest_inclusion};
use dcrtime_net::dcrdata::verify_dcrdata_anchor;
use dcrtime_net::http_client::{
    HttpResponse, SyncHttpClient, extract_json_error, sanitize_error_body,
};
use sha2::{Digest as _, Sha256};

/// Semantic version string reported by `dcrtime` and `dcrtime_checker`.
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

const CLIENT_ID: &str = "dcrtime cli";
const HASH_BUF_SIZE: usize = 64 * 1024;
const MAX_PROOF_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HTTP_ERROR_BODY_CHARS: usize = 512;
const ATOMS_PER_DCR: f64 = 1e8;

/// Computes the SHA-256 digest of a file (or stdin when `path == "-"`) using a
/// bounded 64 KiB streaming buffer.
///
/// # Errors
///
/// Returns an error if the file cannot be opened or read.
pub fn sha256_path(path: &str) -> Result<Digest, String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    if path == "-" {
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        loop {
            let n = handle
                .read(&mut buf)
                .map_err(|err| format!("read stdin: {err}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else {
        let mut f = File::open(path).map_err(|err| format!("open {path}: {err}"))?;
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|err| format!("read {path}: {err}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    Ok(digest)
}

#[derive(Default)]
struct DcrtimeArgs {
    testnet: bool,
    debug: bool,
    json: bool,
    file_mode: bool,
    host: Option<String>,
    port: Option<String>,
    trial: bool,
    verify: bool,
    digest_mode: bool,
    api_token: Option<String>,
    balance: bool,
    last_anchor: bool,
    last_digests: bool,
    digests_number: i32,
    api_version: u32,
    skip_verify: bool,
    cert_path: Option<PathBuf>,
    config_file: Option<PathBuf>,
    show_version: bool,
    show_help: bool,
    positional: Vec<String>,
}

/// Runs the `dcrtime` CLI logic writing standard output to `out`.
///
/// # Errors
///
/// Returns an error message on invalid arguments, network/HTTP failure, or
/// Merkle proof verification failure.
pub fn run_dcrtime(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut opts = parse_dcrtime_args(args)?;

    if opts.show_help {
        write!(out, "{}", dcrtime_usage()).map_err(|e| e.to_string())?;
        return Ok(());
    }
    if opts.show_version {
        writeln!(out, "dcrtime version {CLI_VERSION}").map_err(|e| e.to_string())?;
        return Ok(());
    }

    if opts.api_version != 1 && opts.api_version != 2 {
        return Err(format!(
            "unsupported API version {} (supported: 1, 2)",
            opts.api_version
        ));
    }

    // Load optional dcrtime.conf (e.g. for apitoken or host overrides).
    load_dcrtime_conf(&mut opts)?;

    let host = opts.host.clone().unwrap_or_else(|| {
        if opts.testnet {
            DEFAULT_TESTNET_TIME_HOST.to_string()
        } else {
            DEFAULT_MAINNET_TIME_HOST.to_string()
        }
    });
    let port = opts.port.clone().unwrap_or_else(|| {
        if opts.testnet {
            DEFAULT_TESTNET_TIME_PORT.to_string()
        } else {
            DEFAULT_MAINNET_TIME_PORT.to_string()
        }
    });
    let base_url = build_base_url(&host, &port);

    if opts.trial {
        if opts.positional.is_empty() {
            return Err("no files or digests provided".to_string());
        }
        for arg in &opts.positional {
            let d = if opts.digest_mode && !opts.file_mode {
                let raw = decode_sha256_hex(arg.trim())
                    .map_err(|_| format!("invalid SHA-256 digest: {arg}"))?;
                encode_hex_lower(&raw)
            } else {
                encode_hex_lower(&sha256_path(arg)?)
            };
            writeln!(out, "{d}  {arg}").map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let ca_pem = match opts.cert_path {
        Some(ref p) => {
            Some(fs::read(p).map_err(|err| format!("read CA cert {}: {err}", p.display()))?)
        }
        None => None,
    };
    let client = SyncHttpClient::new(ca_pem.as_deref(), opts.skip_verify)?;

    if opts.balance {
        return cmd_balance(&client, &base_url, &opts, out);
    }
    if opts.last_anchor {
        return cmd_last_anchor(&client, &base_url, &opts, out);
    }
    if opts.last_digests {
        return cmd_last_digests(&client, &base_url, &opts, out);
    }

    if opts.positional.is_empty() {
        return Err(
            "no files, digests, or timestamps provided (pass --help for usage)".to_string(),
        );
    }

    if opts.verify {
        cmd_verify(&client, &base_url, &opts, out)
    } else {
        cmd_timestamp(&client, &base_url, &opts, out)
    }
}

fn write_debug_request(
    opts: &DcrtimeArgs,
    method: &str,
    display_url: &str,
    payload: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    if !opts.debug {
        return Ok(());
    }
    writeln!(out, "[debug] {method} {display_url}").map_err(|e| e.to_string())?;
    if let Some(body) = payload {
        writeln!(out, "[debug] {body}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_balance(
    client: &SyncHttpClient,
    base_url: &str,
    opts: &DcrtimeArgs,
    out: &mut dyn Write,
) -> Result<(), String> {
    let token = opts
        .api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "API token is required for -balance (set -apitoken or dcrtime.conf)".to_string()
        })?;
    let route = if opts.api_version == 1 {
        v1::WALLET_BALANCE_ROUTE
    } else {
        v2::WALLET_BALANCE_ROUTE
    };
    let query = v2::encode_urlencoded_form(&[("apitoken", token)]);
    let url = format!("{base_url}{route}?{query}");
    // Intentionally never log `url` or `token` to stdout or stderr (Bug #10 fix).
    write_debug_request(
        opts,
        "GET",
        &format!("{base_url}{route}?apitoken=<redacted>"),
        None,
        out,
    )?;
    let resp = client.get(&url)?;
    ensure_http_ok(&resp)?;
    if opts.json {
        write_pretty_json(&resp.body, out)?;
        return Ok(());
    }
    let bal: v2::WalletBalanceReply =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode balance reply: {e}"))?;
    writeln!(
        out,
        "Total      : {:.8} DCR ({} atoms)",
        (bal.total as f64) / ATOMS_PER_DCR,
        bal.total
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "Spendable  : {:.8} DCR ({} atoms)",
        (bal.spendable as f64) / ATOMS_PER_DCR,
        bal.spendable
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "Unconfirmed: {:.8} DCR ({} atoms)",
        (bal.unconfirmed as f64) / ATOMS_PER_DCR,
        bal.unconfirmed
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn cmd_last_anchor(
    client: &SyncHttpClient,
    base_url: &str,
    opts: &DcrtimeArgs,
    out: &mut dyn Write,
) -> Result<(), String> {
    let route = if opts.api_version == 1 {
        v1::LAST_ANCHOR_ROUTE
    } else {
        v2::LAST_ANCHOR_ROUTE
    };
    let url = format!("{base_url}{route}");
    write_debug_request(opts, "GET", &url, None, out)?;
    let resp = client.get(&url)?;
    ensure_http_ok(&resp)?;
    if opts.json {
        write_pretty_json(&resp.body, out)?;
        return Ok(());
    }
    let last: v2::LastAnchorReply =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode last anchor reply: {e}"))?;
    writeln!(out, "Transaction   : {}", last.transaction).map_err(|e| e.to_string())?;
    writeln!(out, "Block Hash    : {}", last.block_hash).map_err(|e| e.to_string())?;
    writeln!(out, "Block Height  : {}", last.block_height).map_err(|e| e.to_string())?;
    if last.chain_timestamp > 0 {
        writeln!(
            out,
            "Chain Time    : {} ({})",
            last.chain_timestamp,
            format_unix_date_utc(last.chain_timestamp)
        )
        .map_err(|e| e.to_string())?;
    } else {
        writeln!(out, "Chain Time    : pending confirmations").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_last_digests(
    client: &SyncHttpClient,
    base_url: &str,
    opts: &DcrtimeArgs,
    out: &mut dyn Write,
) -> Result<(), String> {
    if opts.api_version == 1 {
        return Err("-lastdigests is only supported on API v2".to_string());
    }
    let payload = serde_json::to_vec(&v2::LastDigests {
        n: opts.digests_number,
    })
    .map_err(|e| e.to_string())?;
    let url = format!("{base_url}{}", v2::LAST_DIGESTS_ROUTE);
    write_debug_request(opts, "POST", &url, std::str::from_utf8(&payload).ok(), out)?;
    let resp = client.post_json(&url, &payload)?;
    ensure_http_ok(&resp)?;
    let reply: v2::LastDigestsReply = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("decode last-digests reply: {e}"))?;
    for vd in &reply.digests {
        verify_v2_verify_digest(vd, None)?;
    }
    if opts.json {
        write_pretty_json(&resp.body, out)?;
        return Ok(());
    }
    if reply.digests.is_empty() {
        writeln!(out, "No digests found").map_err(|e| e.to_string())?;
        return Ok(());
    }
    for vd in &reply.digests {
        format_v2_verify_digest(vd, None, out)?;
    }
    Ok(())
}

fn cmd_timestamp(
    client: &SyncHttpClient,
    base_url: &str,
    opts: &DcrtimeArgs,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut items: Vec<(String, String)> = Vec::with_capacity(opts.positional.len());
    for arg in &opts.positional {
        let digest_hex = if opts.digest_mode && !opts.file_mode {
            let raw = decode_sha256_hex(arg.trim())
                .map_err(|_| format!("invalid SHA-256 digest: {arg}"))?;
            encode_hex_lower(&raw)
        } else {
            encode_hex_lower(&sha256_path(arg)?)
        };
        items.push((digest_hex, arg.clone()));
    }

    if opts.api_version == 1 {
        let req = v1::Timestamp {
            id: CLIENT_ID.to_string(),
            digests: items.iter().map(|(d, _)| d.clone()).collect(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let url = format!("{base_url}{}", v1::TIMESTAMP_ROUTE);
        write_debug_request(opts, "POST", &url, std::str::from_utf8(&body).ok(), out)?;
        let resp = client.post_json(&url, &body)?;
        ensure_http_ok(&resp)?;
        if opts.json {
            write_pretty_json(&resp.body, out)?;
            return Ok(());
        }
        let reply: v1::TimestampReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("decode v1 timestamp: {e}"))?;
        for (idx, digest) in reply.digests.iter().enumerate() {
            let code = reply.results.get(idx).copied().unwrap_or(-1);
            let status = v1::result_text(code).unwrap_or("Unknown");
            let label = items.get(idx).map(|(_, s)| s.as_str()).unwrap_or("");
            writeln!(
                out,
                "{digest}  {label}  {status} (server timestamp: {})",
                reply.server_timestamp
            )
            .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    // API v2
    if items.len() == 1 {
        let (digest, label) = &items[0];
        let form = v2::encode_urlencoded_form(&[("id", CLIENT_ID), ("digest", digest)]);
        let url = format!("{base_url}{}", v2::TIMESTAMP_ROUTE);
        write_debug_request(opts, "POST", &url, Some(&form), out)?;
        let resp = client.post_form(&url, form.as_bytes())?;
        ensure_http_ok(&resp)?;
        if opts.json {
            write_pretty_json(&resp.body, out)?;
            return Ok(());
        }
        let reply: v2::TimestampReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("decode v2 timestamp: {e}"))?;
        let status = v2::result_text(reply.result).unwrap_or("Unknown");
        writeln!(
            out,
            "{}  {label}  {status} (server timestamp: {})",
            reply.digest, reply.server_timestamp
        )
        .map_err(|e| e.to_string())?;
        return Ok(());
    }

    let req = v2::TimestampBatch {
        id: CLIENT_ID.to_string(),
        digests: items.iter().map(|(d, _)| d.clone()).collect(),
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let url = format!("{base_url}{}", v2::TIMESTAMP_BATCH_ROUTE);
    write_debug_request(opts, "POST", &url, std::str::from_utf8(&body).ok(), out)?;
    let resp = client.post_json(&url, &body)?;
    ensure_http_ok(&resp)?;
    if opts.json {
        write_pretty_json(&resp.body, out)?;
        return Ok(());
    }
    let reply: v2::TimestampBatchReply = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("decode v2 timestamp batch: {e}"))?;
    for (idx, digest) in reply.digests.iter().enumerate() {
        let code = reply
            .results
            .get(idx)
            .copied()
            .unwrap_or(v2::RESULT_INVALID);
        let status = v2::result_text(code).unwrap_or("Unknown");
        let label = items.get(idx).map(|(_, s)| s.as_str()).unwrap_or("");
        writeln!(
            out,
            "{digest}  {label}  {status} (server timestamp: {})",
            reply.server_timestamp
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_verify(
    client: &SyncHttpClient,
    base_url: &str,
    opts: &DcrtimeArgs,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut digests: Vec<(String, String)> = Vec::new();
    let mut timestamps: Vec<i64> = Vec::new();

    for arg in &opts.positional {
        if opts.file_mode {
            digests.push((encode_hex_lower(&sha256_path(arg)?), arg.clone()));
        } else if opts.digest_mode {
            let trimmed = arg.trim();
            if is_valid_timestamp_str(trimmed) {
                let ts = trimmed
                    .parse::<i64>()
                    .map_err(|_| format!("invalid timestamp: {arg}"))?;
                timestamps.push(ts);
            } else {
                let raw = decode_sha256_hex(trimmed)
                    .map_err(|_| format!("invalid SHA-256 digest: {arg}"))?;
                digests.push((encode_hex_lower(&raw), arg.clone()));
            }
        } else if arg == "-" || Path::new(arg).is_file() {
            digests.push((encode_hex_lower(&sha256_path(arg)?), arg.clone()));
        } else if is_valid_timestamp_str(arg.trim()) {
            let ts = arg
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid timestamp: {arg}"))?;
            timestamps.push(ts);
        } else if is_valid_sha256_hex(arg.trim()) {
            let raw = decode_sha256_hex(arg.trim()).map_err(|e| e.to_string())?;
            digests.push((encode_hex_lower(&raw), arg.clone()));
        } else {
            return Err(format!(
                "file not found and not a valid digest/timestamp: {arg}"
            ));
        }
    }

    if opts.api_version == 1 {
        let req = v1::Verify {
            id: CLIENT_ID.to_string(),
            digests: digests.iter().map(|(d, _)| d.clone()).collect(),
            timestamps,
        };
        let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let url = format!("{base_url}{}", v1::VERIFY_ROUTE);
        write_debug_request(opts, "POST", &url, std::str::from_utf8(&body).ok(), out)?;
        let resp = client.post_json(&url, &body)?;
        ensure_http_ok(&resp)?;
        let reply: v1::VerifyReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("decode v1 verify: {e}"))?;
        if reply.digests.len() != digests.len() {
            return Err(format!(
                "v1 verify reply digest count mismatch: expected {}, got {}",
                digests.len(),
                reply.digests.len()
            ));
        }
        // Verify digest binding and any returned/required Merkle proofs before printing
        for (vd, (expected, _)) in reply.digests.iter().zip(&digests) {
            verify_v1_verify_digest(vd, Some(expected))?;
        }
        if opts.json {
            write_pretty_json(&resp.body, out)?;
            return Ok(());
        }
        for (idx, vd) in reply.digests.iter().enumerate() {
            let label = digests.get(idx).map(|(_, s)| s.as_str());
            format_v1_verify_digest(vd, label, out)?;
        }
        for vt in &reply.timestamps {
            let status = v1::result_text(vt.result).unwrap_or("Unknown");
            writeln!(
                out,
                "Timestamp {}  {status}  digests={}  tx={}  chaintimestamp={}",
                vt.server_timestamp,
                vt.collection_information.digests.len(),
                vt.collection_information.transaction,
                vt.collection_information.chain_timestamp
            )
            .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    // API v2
    if digests.len().saturating_add(timestamps.len()) == 1 {
        let form = if let Some((d, _)) = digests.first() {
            v2::encode_urlencoded_form(&[("id", CLIENT_ID), ("digest", d)])
        } else {
            let ts_str = timestamps[0].to_string();
            v2::encode_urlencoded_form(&[("id", CLIENT_ID), ("timestamp", &ts_str)])
        };
        let url = format!("{base_url}{}", v2::VERIFY_ROUTE);
        write_debug_request(opts, "POST", &url, Some(&form), out)?;
        let resp = client.post_form(&url, form.as_bytes())?;
        ensure_http_ok(&resp)?;
        let reply: v2::VerifyReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("decode v2 verify: {e}"))?;
        if let Some((expected, _)) = digests.first() {
            if reply.digest.digest.is_empty() {
                return Err(format!(
                    "v2 verify reply missing digest for requested {expected}"
                ));
            }
            verify_v2_verify_digest(&reply.digest, Some(expected))?;
        }
        if opts.json {
            write_pretty_json(&resp.body, out)?;
            return Ok(());
        }
        if !reply.digest.digest.is_empty() {
            let label = digests.first().map(|(_, s)| s.as_str());
            format_v2_verify_digest(&reply.digest, label, out)?;
        } else {
            let vt = &reply.timestamp;
            let status = v2::result_text(vt.result).unwrap_or("Unknown");
            writeln!(
                out,
                "Timestamp {}  {status}  digests={}  tx={}  chaintimestamp={}",
                vt.server_timestamp,
                vt.collection_information.digests.len(),
                vt.collection_information.transaction,
                vt.collection_information.chain_timestamp
            )
            .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let req = v2::VerifyBatch {
        id: CLIENT_ID.to_string(),
        digests: digests.iter().map(|(d, _)| d.clone()).collect(),
        timestamps,
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let url = format!("{base_url}{}", v2::VERIFY_BATCH_ROUTE);
    write_debug_request(opts, "POST", &url, std::str::from_utf8(&body).ok(), out)?;
    let resp = client.post_json(&url, &body)?;
    ensure_http_ok(&resp)?;
    let reply: v2::VerifyBatchReply =
        serde_json::from_slice(&resp.body).map_err(|e| format!("decode v2 verify batch: {e}"))?;
    if reply.digests.len() != digests.len() {
        return Err(format!(
            "v2 verify batch reply digest count mismatch: expected {}, got {}",
            digests.len(),
            reply.digests.len()
        ));
    }
    for (vd, (expected, _)) in reply.digests.iter().zip(&digests) {
        verify_v2_verify_digest(vd, Some(expected))?;
    }
    if opts.json {
        write_pretty_json(&resp.body, out)?;
        return Ok(());
    }
    for (idx, vd) in reply.digests.iter().enumerate() {
        let label = digests.get(idx).map(|(_, s)| s.as_str());
        format_v2_verify_digest(vd, label, out)?;
    }
    for vt in &reply.timestamps {
        let status = v2::result_text(vt.result).unwrap_or("Unknown");
        writeln!(
            out,
            "Timestamp {}  {status}  digests={}  tx={}  chaintimestamp={}",
            vt.server_timestamp,
            vt.collection_information.digests.len(),
            vt.collection_information.transaction,
            vt.collection_information.chain_timestamp
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn verify_v1_verify_digest(
    vd: &v1::VerifyDigest,
    expected_digest: Option<&str>,
) -> Result<(), String> {
    if let Some(expected) = expected_digest
        && !vd.digest.eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "server returned digest {} for requested digest {expected}",
            vd.digest
        ));
    }
    if vd.result != v1::RESULT_OK {
        return Ok(());
    }
    let ci = &vd.chain_information;
    let has_anchor_claim = ci.chain_timestamp > 0
        || (!ci.transaction.is_empty() && !is_zero_hash_hex(&ci.transaction));
    let has_root = !ci.merkle_root.is_empty() && !is_zero_hash_hex(&ci.merkle_root);
    if has_anchor_claim && !has_root {
        return Err(format!(
            "server claimed anchored/confirming digest {} without a valid merkle root",
            vd.digest
        ));
    }
    if has_root {
        verify_hex_merkle_proof(&vd.digest, &ci.merkle_root, &ci.merkle_path)?;
    }
    Ok(())
}

fn verify_v2_verify_digest(
    vd: &v2::VerifyDigest,
    expected_digest: Option<&str>,
) -> Result<(), String> {
    if let Some(expected) = expected_digest
        && !vd.digest.eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "server returned digest {} for requested digest {expected}",
            vd.digest
        ));
    }
    if vd.result != v2::RESULT_OK {
        return Ok(());
    }
    let ci = &vd.chain_information;
    let has_anchor_claim = ci.chain_timestamp > 0
        || ci.confirmations.is_some()
        || (!ci.transaction.is_empty() && !is_zero_hash_hex(&ci.transaction));
    let has_root = !ci.merkle_root.is_empty() && !is_zero_hash_hex(&ci.merkle_root);
    if has_anchor_claim && !has_root {
        return Err(format!(
            "server claimed anchored/flushed digest {} without a valid merkle root",
            vd.digest
        ));
    }
    if has_root {
        verify_hex_merkle_proof(&vd.digest, &ci.merkle_root, &ci.merkle_path)?;
    }
    Ok(())
}

fn format_v1_verify_digest(
    vd: &v1::VerifyDigest,
    label: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let name = label.unwrap_or(&vd.digest);
    if vd.result != v1::RESULT_OK {
        let status = v1::result_text(vd.result).unwrap_or("Unknown");
        writeln!(out, "{}  {name}  {status}", vd.digest).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let ci = &vd.chain_information;
    if ci.chain_timestamp > 0 {
        writeln!(
            out,
            "{}  {name}  OK  Anchored at {} ({}) in tx {} (Proof OK)",
            vd.digest,
            ci.chain_timestamp,
            format_unix_date_utc(ci.chain_timestamp),
            ci.transaction
        )
        .map_err(|e| e.to_string())?;
    } else if !ci.transaction.is_empty() && !is_zero_hash_hex(&ci.transaction) {
        writeln!(
            out,
            "{}  {name}  OK  Confirming in tx {} (Proof OK)",
            vd.digest, ci.transaction
        )
        .map_err(|e| e.to_string())?;
    } else {
        writeln!(
            out,
            "{}  {name}  OK  Pending flush (server timestamp: {})",
            vd.digest, vd.server_timestamp
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn format_v2_verify_digest(
    vd: &v2::VerifyDigest,
    label: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let name = label.unwrap_or(&vd.digest);
    if vd.result != v2::RESULT_OK {
        let status = v2::result_text(vd.result).unwrap_or("Unknown");
        writeln!(out, "{}  {name}  {status}", vd.digest).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let ci = &vd.chain_information;
    if ci.chain_timestamp > 0 {
        writeln!(
            out,
            "{}  {name}  OK  Anchored at {} ({}) in tx {} (Proof OK)",
            vd.digest,
            ci.chain_timestamp,
            format_unix_date_utc(ci.chain_timestamp),
            ci.transaction
        )
        .map_err(|e| e.to_string())?;
    } else if let Some(confs) = ci.confirmations {
        writeln!(
            out,
            "{}  {name}  OK  Confirming ({confs}/{}) in tx {} (Proof OK)",
            vd.digest, ci.min_confirmations, ci.transaction
        )
        .map_err(|e| e.to_string())?;
    } else if !ci.transaction.is_empty() && !is_zero_hash_hex(&ci.transaction) {
        writeln!(
            out,
            "{}  {name}  OK  Flushed at {} in tx {} (Proof OK)",
            vd.digest, vd.flush_timestamp, ci.transaction
        )
        .map_err(|e| e.to_string())?;
    } else {
        writeln!(
            out,
            "{}  {name}  OK  Pending flush (server timestamp: {})",
            vd.digest, vd.server_timestamp
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Runs the `dcrtime_checker` independent proof & blockchain anchor verifier,
/// writing standard output to `out`.
///
/// # Errors
///
/// Returns an error if the file hash, Merkle authentication proof, or on-chain
/// `dcrdata` `OP_RETURN` anchor fails verification.
pub fn run_dcrtime_checker(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut file_path: Option<String> = None;
    let mut proof_path: Option<String> = None;
    let mut host: Option<String> = None;
    let mut testnet = false;
    let mut verbose = false;
    let mut api_version: u32 = 2;
    let mut cert_path: Option<PathBuf> = None;
    let mut offline = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "help" => {
                write!(out, "{}", checker_usage()).map_err(|e| e.to_string())?;
                return Ok(());
            }
            "V" | "version" => {
                writeln!(out, "dcrtime_checker version {CLI_VERSION}")
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            "f" | "file" => file_path = Some(take_val(args, &mut i, inline_val, flag)?),
            "p" | "proof" => proof_path = Some(take_val(args, &mut i, inline_val, flag)?),
            "h" | "host" => host = Some(take_val(args, &mut i, inline_val, flag)?),
            "testnet" => testnet = true,
            "v" | "verbose" => verbose = true,
            "api" => {
                let s = take_val(args, &mut i, inline_val, flag)?;
                api_version = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid -api value '{s}'"))?;
            }
            "cert" => {
                cert_path = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            "offline" => offline = true,
            other => return Err(format!("unknown option '-{other}'")),
        }
        i = i.saturating_add(1);
    }

    if api_version != 1 && api_version != 2 {
        return Err(format!(
            "unsupported API version {api_version} (supported: 1, 2)"
        ));
    }

    let file = file_path.ok_or_else(|| "-f <file> is required".to_string())?;
    let proof_file = proof_path.ok_or_else(|| "-p <proof.json> is required".to_string())?;

    let computed_digest = sha256_path(&file)?;
    let computed_hex = encode_hex_lower(&computed_digest);
    if verbose {
        writeln!(out, "{computed_hex}  {file}").map_err(|e| e.to_string())?;
    }

    let proof_bytes = read_bounded_file(&proof_file, MAX_PROOF_FILE_BYTES)
        .map_err(|err| format!("read proof {proof_file}: {err}"))?;
    let candidates = extract_proof_candidates(&proof_bytes, api_version)?;
    let matched = candidates
        .into_iter()
        .find(|c| c.digest.eq_ignore_ascii_case(&computed_hex))
        .ok_or_else(|| {
            format!("digest {computed_hex} for file {file} not found in proof {proof_file}")
        })?;

    if matched.merkle_root.is_empty() || is_zero_hash_hex(&matched.merkle_root) {
        return Err("proof has no anchored Merkle root (digest not flushed yet)".to_string());
    }
    if matched.transaction.is_empty() || is_zero_hash_hex(&matched.transaction) {
        return Err("proof has no anchor transaction hash".to_string());
    }
    if !is_valid_sha256_hex(&matched.transaction) {
        return Err(format!(
            "invalid anchor transaction hash in proof: {}",
            matched.transaction
        ));
    }

    let expected_root = decode_sha256_hex(&matched.merkle_root)
        .map_err(|_| format!("invalid merkle root in proof: {}", matched.merkle_root))?;
    verify_digest_inclusion(&matched.merkle_path, &computed_digest, &expected_root)
        .map_err(|err| format!("Merkle proof verification failed: {err}"))?;

    if verbose {
        writeln!(out, "{computed_hex}  Proof  OK").map_err(|e| e.to_string())?;
    }

    if !offline {
        let base_tx_url = match host {
            Some(ref h) if h.starts_with("http://") || h.starts_with("https://") => {
                if h.ends_with('/') {
                    h.clone()
                } else {
                    format!("{h}/")
                }
            }
            Some(ref h) => format!("https://{}/api/tx/", h.trim_end_matches('/')),
            None => {
                if testnet {
                    DEFAULT_TESTNET_DCRDATA_TX_URL.to_string()
                } else {
                    DEFAULT_MAINNET_DCRDATA_TX_URL.to_string()
                }
            }
        };
        let ca_pem = match cert_path {
            Some(ref p) => {
                Some(fs::read(p).map_err(|err| format!("read CA cert {}: {err}", p.display()))?)
            }
            None => None,
        };
        let client = SyncHttpClient::new(ca_pem.as_deref(), false)?;
        verify_dcrdata_anchor(&client, &base_tx_url, &matched.transaction, &expected_root)?;
        if verbose {
            writeln!(out, "{computed_hex}  Anchor OK").map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

struct ProofEntry {
    digest: String,
    transaction: String,
    merkle_root: String,
    merkle_path: Branch,
}

fn extract_proof_candidates(raw: &[u8], api_version: u32) -> Result<Vec<ProofEntry>, String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|err| format!("parse proof JSON: {err}"))?;
    let mut out = Vec::new();

    if api_version == 1 {
        // API v1 strictly uses v1::VerifyReply (`{"id": "...", "digests": [...]}`).
        if val.get("digests").is_some_and(serde_json::Value::is_array)
            && let Ok(v1_rep) = serde_json::from_value::<v1::VerifyReply>(val)
        {
            for vd in v1_rep.digests {
                out.push(ProofEntry {
                    digest: vd.digest,
                    transaction: vd.chain_information.transaction,
                    merkle_root: vd.chain_information.merkle_root,
                    merkle_path: vd.chain_information.merkle_path,
                });
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
        return Err("unrecognized API v1 proof JSON format".to_string());
    }

    // API v2 supports batch VerifyBatchReply, single VerifyReply, and standalone VerifyDigest.
    if val.get("digests").is_some_and(serde_json::Value::is_array)
        && let Ok(batch) = <v2::VerifyBatchReply as serde::Deserialize>::deserialize(&val)
    {
        for vd in batch.digests {
            out.push(ProofEntry {
                digest: vd.digest,
                transaction: vd.chain_information.transaction,
                merkle_root: vd.chain_information.merkle_root,
                merkle_path: vd.chain_information.merkle_path,
            });
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Single v2::VerifyReply (`{"id": "...", "digest": {...}, "timestamp": {...}}`)
    if val.get("digest").is_some_and(serde_json::Value::is_object)
        && let Ok(single) = <v2::VerifyReply as serde::Deserialize>::deserialize(&val)
        && !single.digest.digest.is_empty()
    {
        out.push(ProofEntry {
            digest: single.digest.digest,
            transaction: single.digest.chain_information.transaction,
            merkle_root: single.digest.chain_information.merkle_root,
            merkle_path: single.digest.chain_information.merkle_path,
        });
        return Ok(out);
    }

    // Standalone v2::VerifyDigest (`{"digest": "<hex>", "chaininformation": {...}}`)
    if val.get("digest").is_some_and(serde_json::Value::is_string)
        && let Ok(vd) = serde_json::from_value::<v2::VerifyDigest>(val)
        && !vd.digest.is_empty()
    {
        out.push(ProofEntry {
            digest: vd.digest,
            transaction: vd.chain_information.transaction,
            merkle_root: vd.chain_information.merkle_root,
            merkle_path: vd.chain_information.merkle_path,
        });
        return Ok(out);
    }

    Err("unrecognized API v2 proof JSON format".to_string())
}

fn verify_hex_merkle_proof(
    digest_hex: &str,
    root_hex: &str,
    branch: &Branch,
) -> Result<(), String> {
    let digest = decode_sha256_hex(digest_hex)
        .map_err(|_| format!("invalid digest in server reply: {digest_hex}"))?;
    let root = decode_sha256_hex(root_hex)
        .map_err(|_| format!("invalid merkle root in server reply: {root_hex}"))?;
    verify_digest_inclusion(branch, &digest, &root)
        .map(|_| ())
        .map_err(|err| format!("server returned invalid Merkle proof for {digest_hex}: {err}"))
}

fn read_bounded_file(path: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let f = File::open(path).map_err(|err| err.to_string())?;
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    f.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| err.to_string())?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "file exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    Ok(buf)
}

fn ensure_http_ok(resp: &HttpResponse) -> Result<(), String> {
    if resp.status == 200 {
        return Ok(());
    }
    if let Some(msg) = extract_json_error(&resp.body) {
        let safe = sanitize_error_body(msg.as_bytes(), MAX_HTTP_ERROR_BODY_CHARS);
        if !safe.is_empty() {
            return Err(format!("HTTP {}: {safe}", resp.status));
        }
    }
    let text = sanitize_error_body(&resp.body, MAX_HTTP_ERROR_BODY_CHARS);
    if text.is_empty() {
        Err(format!("HTTP {}", resp.status_text))
    } else {
        Err(format!("HTTP {}: {text}", resp.status))
    }
}

fn write_pretty_json(raw: &[u8], out: &mut dyn Write) -> Result<(), String> {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw) {
        let pretty = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        writeln!(out, "{pretty}").map_err(|e| e.to_string())?;
    } else {
        out.write_all(raw).map_err(|e| e.to_string())?;
        writeln!(out).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn build_base_url(host: &str, port: &str) -> String {
    let h = host.trim();
    if h.starts_with("https://") || h.starts_with("http://") {
        return h.trim_end_matches('/').to_string();
    }
    if h.starts_with('[') {
        if h.contains("]:") {
            return format!("https://{h}");
        }
        return format!("https://{h}:{port}");
    }
    if h.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("https://[{h}]:{port}");
    }
    if h.contains(':') {
        // Already includes port (e.g. "127.0.0.1:49152")
        return format!("https://{h}");
    }
    format!("https://{h}:{port}")
}

fn load_dcrtime_conf(opts: &mut DcrtimeArgs) -> Result<(), String> {
    let explicit_config = opts.config_file.is_some();
    let path = opts
        .config_file
        .clone()
        .unwrap_or_else(|| app_data_dir("dcrtime", false).join("dcrtime.conf"));
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if !explicit_config && err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(err) => return Err(format!("read config {}: {err}", path.display())),
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = dcrtime_api::parse_ini_value(v, key != "apitoken");
            match key.as_str() {
                "apitoken" if opts.api_token.is_none() => {
                    opts.api_token = Some(val);
                }
                "host" if opts.host.is_none() => {
                    opts.host = Some(val);
                }
                "port" if opts.port.is_none() => {
                    opts.port = Some(val);
                }
                "cert" if opts.cert_path.is_none() => {
                    opts.cert_path = Some(clean_and_expand_path(&val));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn parse_dcrtime_args(args: &[String]) -> Result<DcrtimeArgs, String> {
    let mut opts = DcrtimeArgs {
        digests_number: 10,
        api_version: 2,
        ..DcrtimeArgs::default()
    };

    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if after_double_dash || !arg.starts_with('-') || arg == "-" {
            opts.positional.push(arg.clone());
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i = i.saturating_add(1);
            continue;
        }
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "help" => opts.show_help = true,
            "V" | "version" => opts.show_version = true,
            "testnet" => opts.testnet = parse_opt_bool(inline_val)?,
            "debug" => opts.debug = parse_opt_bool(inline_val)?,
            "json" => opts.json = parse_opt_bool(inline_val)?,
            "file" => opts.file_mode = parse_opt_bool(inline_val)?,
            "t" => opts.trial = parse_opt_bool(inline_val)?,
            "v" => opts.verify = parse_opt_bool(inline_val)?,
            "digest" => opts.digest_mode = parse_opt_bool(inline_val)?,
            "balance" => opts.balance = parse_opt_bool(inline_val)?,
            "lastanchor" => opts.last_anchor = parse_opt_bool(inline_val)?,
            "lastdigests" => opts.last_digests = parse_opt_bool(inline_val)?,
            "skipverify" => opts.skip_verify = parse_opt_bool(inline_val)?,
            "h" | "host" => opts.host = Some(take_val(args, &mut i, inline_val, flag)?),
            "p" | "port" => opts.port = Some(take_val(args, &mut i, inline_val, flag)?),
            "apitoken" => opts.api_token = Some(take_val(args, &mut i, inline_val, flag)?),
            "digestsnumber" => {
                let s = take_val(args, &mut i, inline_val, flag)?;
                opts.digests_number = s
                    .parse::<i32>()
                    .map_err(|_| format!("invalid -digestsnumber '{s}'"))?;
            }
            "api" => {
                let s = take_val(args, &mut i, inline_val, flag)?;
                opts.api_version = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid -api '{s}'"))?;
            }
            "cert" => {
                opts.cert_path = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            "C" | "configfile" => {
                opts.config_file = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            other => return Err(format!("unknown option '-{other}'")),
        }
        i = i.saturating_add(1);
    }

    Ok(opts)
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    let stripped = arg
        .strip_prefix("--")
        .or_else(|| arg.strip_prefix('-'))
        .unwrap_or(arg);
    match stripped.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (stripped, None),
    }
}

fn parse_opt_bool(val: Option<&str>) -> Result<bool, String> {
    match val {
        None => Ok(true),
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" => Ok(true),
            "0" | "false" | "f" | "no" => Ok(false),
            _ => Err(format!("invalid boolean '{s}'")),
        },
    }
}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline_val: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline_val {
        return Ok(v.to_string());
    }
    let next = idx.saturating_add(1);
    let val = args
        .get(next)
        .ok_or_else(|| format!("option '-{flag}' requires a value"))?;
    *idx = next;
    Ok(val.clone())
}

fn dcrtime_usage() -> &'static str {
    "\
Usage:
  dcrtime [OPTIONS] [file_or_digest ...]

Options:
  -testnet                Use TestNet3 host/port (time-testnet.decred.org:59152)
  -h, --host=HOST         Timestamping server host (default: time.decred.org)
  -p, --port=PORT         Timestamping server port (default: 49152 / 59152)
  -api=VERSION            API version: 1 or 2 (default: 2)
  -v                      Verify digests, files, or collection timestamps
  -t                      Trial run: compute and display SHA-256 digests only
  -digest                 Treat positional arguments as 64-char hex SHA-256 digests
  -file                   Treat positional arguments as file paths
  -json                   Print raw JSON reply (suitable for dcrtime_checker -p)
  -balance                Query store wallet balance (requires -apitoken or dcrtime.conf)
  -apitoken=TOKEN         API token for -balance
  -lastanchor             Query last anchored transaction details
  -lastdigests            Query last N digests (API v2)
  -digestsnumber=N        Number of digests for -lastdigests (default: 10)
  -cert=PATH              Custom CA / server TLS certificate PEM
  -skipverify             Skip TLS certificate verification
  -C, --configfile=PATH   Path to dcrtime.conf
  -debug                  Print outgoing request URL and payload (redacting API token)
  -V, --version           Display version and exit
  --help                  Show this help message
"
}

fn checker_usage() -> &'static str {
    "\
Usage:
  dcrtime_checker -f <file> -p <proof.json> [OPTIONS]

Options:
  -f, --file=PATH         File whose SHA-256 digest is verified against the proof
  -p, --proof=PATH        JSON proof file produced by `dcrtime -v -json`
  -h, --host=HOST_OR_URL  dcrdata host or /api/tx/ base URL (default: explorer.dcrdata.org)
  -testnet                Default to testnet.dcrdata.org
  -v, --verbose           Print step-by-step verification status
  -api=VERSION            Proof JSON API version (1 or 2, default: 2)
  -cert=PATH              Custom CA PEM for HTTPS dcrdata verification
  -offline                Skip remote dcrdata blockchain anchor verification
  -V, --version           Display version and exit
  --help                  Show this help message
"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn serve_single_json_response(body: String) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = stream.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn verify_and_last_digests_reject_mismatched_digest_and_missing_proof() {
        let requested = [0x11u8; 32];
        let other = [0x22u8; 32];
        let requested_hex = encode_hex_lower(&requested);
        let other_hex = encode_hex_lower(&other);
        let tx_hex = "a".repeat(64);

        let tree = dcrtime_merkle::MerkleTree::from_leaves(&[other]).unwrap();
        let other_root_hex = encode_hex_lower(&tree.root());
        let other_branch = tree.auth_path(&other);

        // 1. Server returns a valid proof for a DIFFERENT digest than requested.
        let mismatched_reply = serde_json::to_string(&v2::VerifyReply {
            id: CLIENT_ID.to_string(),
            digest: v2::VerifyDigest {
                digest: other_hex.clone(),
                server_timestamp: 1_700_000_000,
                flush_timestamp: 1_700_000_000,
                result: v2::RESULT_OK,
                chain_information: v2::ChainInformation {
                    chain_timestamp: 1_700_004_000,
                    transaction: tx_hex.clone(),
                    merkle_root: other_root_hex,
                    merkle_path: other_branch,
                    confirmations: Some(6),
                    min_confirmations: 6,
                },
            },
            timestamp: v2::VerifyTimestamp::default(),
        })
        .unwrap();
        let (url1, h1) = serve_single_json_response(mismatched_reply);
        let mut out1 = Vec::new();
        let res1 = run_dcrtime(
            &[
                "-h".to_string(),
                url1,
                "-v".to_string(),
                "-digest".to_string(),
                requested_hex.clone(),
            ],
            &mut out1,
        );
        h1.join().unwrap();
        assert!(
            res1.is_err(),
            "mismatched returned digest must be rejected, got stdout: {}",
            String::from_utf8_lossy(&out1)
        );

        // 2. Server claims anchored digest with empty merkle_root (skipping Merkle proof).
        let missing_root_reply = serde_json::to_string(&v2::VerifyReply {
            id: CLIENT_ID.to_string(),
            digest: v2::VerifyDigest {
                digest: requested_hex.clone(),
                server_timestamp: 1_700_000_000,
                flush_timestamp: 1_700_000_000,
                result: v2::RESULT_OK,
                chain_information: v2::ChainInformation {
                    chain_timestamp: 1_700_004_000,
                    transaction: tx_hex.clone(),
                    merkle_root: String::new(),
                    merkle_path: dcrtime_merkle::Branch::default(),
                    confirmations: Some(6),
                    min_confirmations: 6,
                },
            },
            timestamp: v2::VerifyTimestamp::default(),
        })
        .unwrap();
        let (url2, h2) = serve_single_json_response(missing_root_reply);
        let mut out2 = Vec::new();
        let res2 = run_dcrtime(
            &[
                "-h".to_string(),
                url2,
                "-v".to_string(),
                "-digest".to_string(),
                requested_hex,
            ],
            &mut out2,
        );
        h2.join().unwrap();
        assert!(
            res2.is_err(),
            "anchored reply without merkle_root must be rejected, got stdout: {}",
            String::from_utf8_lossy(&out2)
        );

        // 3. -lastdigests returns an anchored entry with an invalid Merkle proof.
        let bad_last_reply = serde_json::to_string(&v2::LastDigestsReply {
            digests: vec![v2::VerifyDigest {
                digest: other_hex,
                server_timestamp: 1_700_000_000,
                flush_timestamp: 1_700_000_000,
                result: v2::RESULT_OK,
                chain_information: v2::ChainInformation {
                    chain_timestamp: 1_700_004_000,
                    transaction: tx_hex,
                    merkle_root: "b".repeat(64),
                    merkle_path: dcrtime_merkle::Branch::default(),
                    confirmations: Some(6),
                    min_confirmations: 6,
                },
            }],
        })
        .unwrap();
        let (url3, h3) = serve_single_json_response(bad_last_reply);
        let mut out3 = Vec::new();
        let res3 = run_dcrtime(
            &["-h".to_string(), url3, "-lastdigests".to_string()],
            &mut out3,
        );
        h3.join().unwrap();
        assert!(
            res3.is_err(),
            "-lastdigests must verify Merkle proofs before printing Proof OK, got stdout: {}",
            String::from_utf8_lossy(&out3)
        );
    }

    #[test]
    fn checker_rejects_malformed_txid_without_contacting_dcrdata() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("doc.txt");
        fs::write(&doc, b"hello decred").unwrap();
        let digest = sha256_path(doc.to_str().unwrap()).unwrap();
        let tree = dcrtime_merkle::MerkleTree::from_leaves(&[digest]).unwrap();
        let root_hex = encode_hex_lower(&tree.root());
        let branch = tree.auth_path(&digest);

        let proof_path = dir.path().join("proof.json");
        let proof = v2::VerifyReply {
            id: CLIENT_ID.to_string(),
            digest: v2::VerifyDigest {
                digest: encode_hex_lower(&digest),
                server_timestamp: 1_700_000_000,
                flush_timestamp: 1_700_000_000,
                result: v2::RESULT_OK,
                chain_information: v2::ChainInformation {
                    chain_timestamp: 1_700_004_000,
                    transaction: "../../evil/path?q=1#".to_string(),
                    merkle_root: root_hex,
                    merkle_path: branch,
                    confirmations: Some(6),
                    min_confirmations: 6,
                },
            },
            timestamp: v2::VerifyTimestamp::default(),
        };
        fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();

        let mut out = Vec::new();
        let err = run_dcrtime_checker(
            &[
                "-f".to_string(),
                doc.to_str().unwrap().to_string(),
                "-p".to_string(),
                proof_path.to_str().unwrap().to_string(),
                "-offline".to_string(),
            ],
            &mut out,
        )
        .expect_err("checker must reject path-traversal txid even offline");
        assert!(
            err.contains("transaction"),
            "expected invalid transaction hash error, got {err}"
        );
    }

    #[test]
    fn missing_explicit_configfile_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("sample.txt");
        fs::write(&doc, b"config test").unwrap();
        let missing = dir.path().join("missing-dcrtime.conf");

        let mut out = Vec::new();
        let err = run_dcrtime(
            &[
                "-C".to_string(),
                missing.to_str().unwrap().to_string(),
                "-t".to_string(),
                doc.to_str().unwrap().to_string(),
            ],
            &mut out,
        )
        .expect_err("explicit missing -C config must fail instead of falling back to defaults");
        assert!(err.contains("read config"), "{err}");
    }

    #[test]
    fn verify_and_trial_respect_file_mode_without_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let reply = serde_json::to_string(&v2::VerifyReply {
            id: CLIENT_ID.to_string(),
            digest: v2::VerifyDigest::default(),
            timestamp: v2::VerifyTimestamp {
                server_timestamp: 1_700_000_000,
                result: v2::RESULT_OK,
                ..v2::VerifyTimestamp::default()
            },
        })
        .unwrap();
        let (url, _h) = serve_single_json_response(reply);

        // With -file, a missing filename that looks like a 10-digit timestamp must fail
        // locally as a missing file instead of querying that timestamp on the server.
        let mut out = Vec::new();
        assert!(!Path::new("1700000000").exists());
        let err = run_dcrtime(
            &[
                "-h".to_string(),
                url,
                "-v".to_string(),
                "-file".to_string(),
                "1700000000".to_string(),
            ],
            &mut out,
        )
        .expect_err("dcrtime -v -file must fail on nonexistent 10-digit filename");
        assert!(
            err.contains("open") || err.contains("1700000000"),
            "expected file-open error, got {err}"
        );

        // Trial mode with both -digest and -file must treat arg as a file (matching cmd_timestamp).
        let doc = dir.path().join("f.txt");
        fs::write(&doc, b"trial file mode").unwrap();
        let mut out_t = Vec::new();
        run_dcrtime(
            &[
                "-t".to_string(),
                "-digest".to_string(),
                "-file".to_string(),
                doc.to_str().unwrap().to_string(),
            ],
            &mut out_t,
        )
        .expect("trial mode with -digest -file must hash file");
    }

    #[test]
    fn build_base_url_brackets_bare_ipv6_literals_and_preserves_port() {
        assert_eq!(build_base_url("::1", "49152"), "https://[::1]:49152");
        assert_eq!(
            build_base_url("2001:db8::1", "59152"),
            "https://[2001:db8::1]:59152"
        );
        assert_eq!(build_base_url("[::1]", "49152"), "https://[::1]:49152");
        assert_eq!(
            build_base_url("[::1]:59152", "49152"),
            "https://[::1]:59152"
        );
        assert_eq!(
            build_base_url("127.0.0.1:59152", "49152"),
            "https://127.0.0.1:59152"
        );
        assert_eq!(
            build_base_url("time.decred.org", "49152"),
            "https://time.decred.org:49152"
        );
    }

    #[test]
    fn load_dcrtime_conf_matches_shared_ini_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("dcrtime.conf");
        fs::write(
            &conf,
            "apitoken=tok #preserve-me'\n\
             host=127.0.0.1 # inline comment\n\
             port=\"59152\"\n",
        )
        .unwrap();

        let mut opts = DcrtimeArgs {
            config_file: Some(conf),
            ..DcrtimeArgs::default()
        };
        load_dcrtime_conf(&mut opts).expect("load conf");
        assert_eq!(opts.api_token.as_deref(), Some("tok #preserve-me'"));
        assert_eq!(opts.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(opts.port.as_deref(), Some("59152"));
    }

    #[test]
    fn ensure_http_ok_sanitizes_ansi_and_truncates_and_proof_read_is_bounded() {
        let raw_resp = HttpResponse {
            status: 500,
            status_text: "500 Internal Server Error".to_string(),
            content_type: "text/plain".to_string(),
            body: format!("\x1b[31m{}\x1b[0m", "X".repeat(2048)).into_bytes(),
        };
        let err = ensure_http_ok(&raw_resp).expect_err("500 must error");
        assert!(!err.contains('\x1b'), "ANSI escape leaked: {err:?}");
        assert!(
            err.len() < 600,
            "error body not truncated: len={}",
            err.len()
        );

        let json_resp = HttpResponse {
            status: 400,
            status_text: "400 Bad Request".to_string(),
            content_type: "application/json".to_string(),
            body: format!("{{\"error\":\"\\u001b[31m{}\"}}", "Y".repeat(2048)).into_bytes(),
        };
        let jerr = ensure_http_ok(&json_resp).expect_err("400 must error");
        assert!(!jerr.contains('\x1b'), "JSON ANSI escape leaked: {jerr:?}");
        assert!(
            jerr.len() < 600,
            "JSON error not truncated: len={}",
            jerr.len()
        );

        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.json");
        fs::write(&big, vec![b'a'; 64]).unwrap();
        let read_err = read_bounded_file(big.to_str().unwrap(), 32)
            .expect_err("file exceeding bound must fail");
        assert!(
            read_err.contains("exceeds maximum allowed size"),
            "{read_err}"
        );
    }
}
