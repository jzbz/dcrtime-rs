// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Offline administration and embedded-wallet initialization subcommands folded
//! into `dcrtimed`: `dumpdb`, `fsck`, `unflush`, `timestamp`, and `initwallet`.

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dcrtime_api::{
    DEFAULT_MAINNET_DCRDATA_TX_URL, DEFAULT_TESTNET_DCRDATA_TX_URL, encode_hex_lower,
    format_bucket_dir, parse_bucket_dir, parse_compact_timestamp,
};
use dcrtimed_store::dump::write_flush_record_human;
use dcrtimed_store::redb_store::RedbBackend;
use dcrtimed_store::{Backend as _, FsckOptions, resolve_db_file};
use dcrtimed_wallet::embedded::EmbeddedPurseWallet;
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_DATA_DIRNAME, DEFAULT_WALLET_DIRNAME, Network, app_data_dir, clean_and_expand_path,
};

/// Dispatches `dcrtimed <subcommand> [args...]` if `cmd` is a known subcommand.
///
/// Returns `None` if `cmd` is not a subcommand (i.e. normal daemon invocation).
///
/// # Errors
///
/// Returns an error message when the subcommand fails.
pub fn try_run_subcommand(cmd: &str, args: &[String]) -> Option<Result<(), String>> {
    match cmd {
        "dumpdb" => Some(run_dumpdb(args)),
        "fsck" => Some(run_fsck(args)),
        "unflush" => Some(run_unflush(args)),
        "timestamp" => Some(run_timestamp(args)),
        "initwallet" => Some(run_initwallet(args)),
        _ => None,
    }
}

/// Runs `dcrtimed dumpdb`.
///
/// # Errors
///
/// Returns an error on invalid flags, I/O errors, or database errors.
pub fn run_dumpdb(args: &[String]) -> Result<(), String> {
    let mut source: Option<PathBuf> = None;
    let mut destination: Option<PathBuf> = None;
    let mut human = false;
    let mut restore = false;
    let mut verbose = false;
    let mut testnet = false;
    let mut simnet = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "h" | "help" => {
                print!(
                    "Usage: dcrtimed dumpdb [OPTIONS]\n\
                     Options:\n\
                       --source=PATH        Source database dir/file (dump) or JSON file (restore)\n\
                       --destination=PATH   Destination JSON file (dump) or new database dir (restore)\n\
                       --human              Human-readable report instead of NDJSON stream\n\
                       --restore            Restore an NDJSON dump into a new redb database\n\
                       -v, --verbose        Verbose output\n\
                       --testnet            Default to testnet3 data directory\n\
                       --simnet             Default to simnet data directory\n"
                );
                return Ok(());
            }
            "source" => {
                source = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "destination" => {
                destination = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            "human" => human = true,
            "restore" => restore = true,
            "v" | "verbose" => verbose = true,
            "testnet" => testnet = true,
            "simnet" => simnet = true,
            other => return Err(format!("unknown dumpdb option '{other}'")),
        }
        i = i.saturating_add(1);
    }

    if testnet && simnet {
        return Err("--testnet and --simnet cannot be used together".to_string());
    }
    let net = selected_net(testnet, simnet);

    if restore {
        let src =
            source.ok_or_else(|| "--source <dump.json> is required for --restore".to_string())?;
        let dst = destination
            .ok_or_else(|| "--destination <db-dir> is required for --restore".to_string())?;
        let dst_db = resolve_db_file(&dst);
        if dst_db.exists() {
            return Err(format!(
                "destination database already exists: {}",
                dst_db.display()
            ));
        }
        // Open source before creating any destination directory or database file.
        let f = File::open(&src).map_err(|err| format!("open {}: {err}", src.display()))?;

        let tmp_db = make_restore_temp_path(&dst_db);
        let backend = RedbBackend::create_new(&tmp_db).map_err(|e| {
            let _ = fs::remove_file(&tmp_db);
            e.to_string()
        })?;
        let count = match backend.restore_from_reader(f, verbose) {
            Ok(n) => n,
            Err(err) => {
                drop(backend);
                let _ = fs::remove_file(&tmp_db);
                return Err(err.to_string());
            }
        };
        drop(backend);

        // Atomically publish the restored database without clobbering any
        // concurrently created destination file.
        if let Err(link_err) = fs::hard_link(&tmp_db, &dst_db) {
            if dst_db.exists() {
                let _ = fs::remove_file(&tmp_db);
                return Err(format!(
                    "destination database already exists: {}",
                    dst_db.display()
                ));
            }
            if let Err(rename_err) = fs::rename(&tmp_db, &dst_db) {
                let _ = fs::remove_file(&tmp_db);
                return Err(format!(
                    "finalize restored database {}: {rename_err} (link error: {link_err})",
                    dst_db.display()
                ));
            }
        } else {
            let _ = fs::remove_file(&tmp_db);
        }

        if verbose {
            println!("Restored {count} record(s) into {}", dst.display());
        }
        return Ok(());
    }

    let src = source.unwrap_or_else(|| default_data_dir(net));
    let backend = RedbBackend::open_existing(&src).map_err(|e| e.to_string())?;
    if let Some(dst) = destination {
        let mut f = File::create(&dst).map_err(|err| format!("create {}: {err}", dst.display()))?;
        backend.dump(&mut f, human).map_err(|e| e.to_string())?;
    } else {
        let mut out = io::stdout();
        backend.dump(&mut out, human).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Runs `dcrtimed fsck`.
///
/// # Errors
///
/// Returns an error on invalid flags or failed integrity checks.
pub fn run_fsck(args: &[String]) -> Result<(), String> {
    let mut root: Option<PathBuf> = None;
    let mut verbose = false;
    let mut print_hashes = false;
    let mut fix = false;
    let mut url: Option<String> = None;
    let mut offline = false;
    let mut file: Option<PathBuf> = None;
    let mut cert_path: Option<PathBuf> = None;
    let mut testnet = false;
    let mut simnet = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "h" | "help" => {
                print!(
                    "Usage: dcrtimed fsck [OPTIONS]\n\
                     Options:\n\
                       -r, --root=PATH        Database directory or dcrtime.redb file\n\
                       -v, --verbose          Verbose bucket/flush output\n\
                       -p, --printhashes      Print all encountered digests\n\
                           --fix              Repair fixable anomalies\n\
                       -u, --url=URL          dcrdata /api/tx/ base URL\n\
                       -o, --offline          Skip remote dcrdata anchor checks\n\
                       -f, --file=PATH        Write NDJSON action journal to PATH\n\
                           --cert=PATH        Custom CA PEM for HTTPS dcrdata verification\n\
                           --testnet          Default to testnet3 data dir & dcrdata URL\n\
                           --simnet           Default to simnet data dir\n"
                );
                return Ok(());
            }
            "r" | "root" => {
                root = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "v" | "verbose" => verbose = true,
            "p" | "printhashes" => print_hashes = true,
            "fix" => fix = true,
            "u" | "url" => url = Some(take_val(args, &mut i, inline_val, flag)?),
            "o" | "offline" => offline = true,
            "f" | "file" => {
                file = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "cert" => {
                cert_path = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "testnet" => testnet = true,
            "simnet" => simnet = true,
            other => return Err(format!("unknown fsck option '{other}'")),
        }
        i = i.saturating_add(1);
    }

    if testnet && simnet {
        return Err("--testnet and --simnet cannot be used together".to_string());
    }
    let net = selected_net(testnet, simnet);
    let db_root = root.unwrap_or_else(|| default_data_dir(net));
    let resolved_url = url.unwrap_or_else(|| {
        if testnet {
            DEFAULT_TESTNET_DCRDATA_TX_URL.to_string()
        } else {
            DEFAULT_MAINNET_DCRDATA_TX_URL.to_string()
        }
    });
    let ca_pem = match cert_path {
        Some(p) => {
            Some(std::fs::read(&p).map_err(|err| format!("read CA {}: {err}", p.display()))?)
        }
        None => None,
    };

    let backend = RedbBackend::open_existing(&db_root).map_err(|e| e.to_string())?;
    let opts = FsckOptions {
        verbose,
        print_hashes,
        fix,
        url: resolved_url,
        offline,
        file,
        ca_pem,
    };
    backend.fsck(&opts).map_err(|e| e.to_string())
}

/// Runs `dcrtimed unflush`.
///
/// # Errors
///
/// Returns an error on invalid arguments, declined confirmation, or database error.
pub fn run_unflush(args: &[String]) -> Result<(), String> {
    let mut root: Option<PathBuf> = None;
    let mut timestamp_str: Option<String> = None;
    let mut reset = false;
    let mut force = false;
    let mut assume_yes = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') {
            positional.push(arg.clone());
            i = i.saturating_add(1);
            continue;
        }
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "h" | "help" => {
                print!(
                    "Usage: dcrtimed unflush [OPTIONS] [ROOT] [TIMESTAMP]\n\
                     Options:\n\
                       -r, --root=PATH        Database directory or dcrtime.redb file\n\
                       -t, --timestamp=TS     Bucket timestamp (unix, YYYY-MM/DD/HHMMSS, or YYYYMMDD.HHMMSS)\n\
                           --reset            Only reset ChainTimestamp to 0 (keep flush record)\n\
                           --force            Allow unflushing even when ChainTimestamp != 0\n\
                           --yes              Skip interactive YES confirmation prompt\n"
                );
                return Ok(());
            }
            "r" | "root" => {
                root = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "t" | "timestamp" => timestamp_str = Some(take_val(args, &mut i, inline_val, flag)?),
            "reset" => reset = true,
            "force" => force = true,
            "yes" => assume_yes = true,
            other => return Err(format!("unknown unflush option '{other}'")),
        }
        i = i.saturating_add(1);
    }

    if root.is_none() && positional.len() >= 2 {
        root = Some(clean_and_expand_path(&positional[0]));
        if timestamp_str.is_none() {
            timestamp_str = Some(positional[1].clone());
        }
    } else if timestamp_str.is_none() && positional.len() == 1 {
        timestamp_str = Some(positional[0].clone());
    }

    let db_root = root.ok_or_else(|| "database --root is required".to_string())?;
    let ts_raw = timestamp_str.ok_or_else(|| "collection --timestamp is required".to_string())?;
    let ts = parse_flexible_timestamp(&ts_raw)?;

    if !assume_yes {
        let action = if reset {
            format!(
                "reset ChainTimestamp to 0 for bucket {ts} ({})",
                format_bucket_dir(ts)
            )
        } else {
            format!(
                "unflush bucket {ts} ({}) and remove global entries",
                format_bucket_dir(ts)
            )
        };
        print!("About to {action}.\nType YES to continue: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|err| format!("read confirmation: {err}"))?;
        if line.trim() != "YES" {
            return Err("aborted by user".to_string());
        }
    }

    let backend = RedbBackend::open_existing(&db_root).map_err(|e| e.to_string())?;
    if !reset && !force {
        let (_, fr) = backend.inspect_bucket(ts).map_err(|e| e.to_string())?;
        if let Some(rec) = fr
            && rec.chain_timestamp != 0
        {
            return Err(format!(
                "bucket {ts} already has ChainTimestamp {} (pass --force to override)",
                rec.chain_timestamp
            ));
        }
    }
    let action = backend
        .unflush_bucket(ts, reset)
        .map_err(|e| e.to_string())?;
    println!("Bucket {ts} ({}) {action}", format_bucket_dir(ts));
    Ok(())
}

/// Runs `dcrtimed timestamp` (inspects a single bucket's flush record and digests).
///
/// # Errors
///
/// Returns an error on invalid arguments or database read error.
pub fn run_timestamp(args: &[String]) -> Result<(), String> {
    let mut root: Option<PathBuf> = None;
    let mut timestamp_str: Option<String> = None;
    let mut verbose = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') {
            positional.push(arg.clone());
            i = i.saturating_add(1);
            continue;
        }
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "h" | "help" => {
                print!(
                    "Usage: dcrtimed timestamp [OPTIONS] [ROOT] [TIMESTAMP]\n\
                     Options:\n\
                       -r, --root=PATH        Database directory or dcrtime.redb file\n\
                       -t, --timestamp=TS     Bucket timestamp (unix, YYYY-MM/DD/HHMMSS, or YYYYMMDD.HHMMSS)\n\
                       -v, --verbose          Print all digests in the collection\n"
                );
                return Ok(());
            }
            "r" | "root" => {
                root = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?))
            }
            "t" | "timestamp" => timestamp_str = Some(take_val(args, &mut i, inline_val, flag)?),
            "v" | "verbose" => verbose = true,
            other => return Err(format!("unknown timestamp option '{other}'")),
        }
        i = i.saturating_add(1);
    }

    if root.is_none() && positional.len() >= 2 {
        root = Some(clean_and_expand_path(&positional[0]));
        if timestamp_str.is_none() {
            timestamp_str = Some(positional[1].clone());
        }
    } else if timestamp_str.is_none() && positional.len() == 1 {
        timestamp_str = Some(positional[0].clone());
    }

    let db_root = root.ok_or_else(|| "database --root is required".to_string())?;
    let ts_raw = timestamp_str.ok_or_else(|| "collection --timestamp is required".to_string())?;
    let ts = parse_flexible_timestamp(&ts_raw)?;

    let backend = RedbBackend::open_existing(&db_root).map_err(|e| e.to_string())?;
    let (digests, flush_record) = backend.inspect_bucket(ts).map_err(|e| e.to_string())?;

    if digests.is_empty() && flush_record.is_none() {
        return Err(format!(
            "timestamp bucket {ts} ({}) not found",
            format_bucket_dir(ts)
        ));
    }

    println!("Timestamp      : {ts} ({})", format_bucket_dir(ts));
    println!("Digest count   : {}", digests.len());
    if let Some(fr) = flush_record {
        let mut out = io::stdout();
        write_flush_record_human(&mut out, &fr).map_err(|e| e.to_string())?;
    } else {
        println!("Status         : unflushed");
        if verbose {
            for d in &digests {
                println!("  Digest       : {}", encode_hex_lower(d));
            }
        }
    }
    Ok(())
}

/// Runs `dcrtimed initwallet` to initialize an embedded pure-Rust `dcr-purse`
/// wallet database (`wallet.redb`).
///
/// # Errors
///
/// Returns an error if arguments are missing, the wallet already exists, or
/// seed decoding fails.
pub fn run_initwallet(args: &[String]) -> Result<(), String> {
    let mut app_data: Option<PathBuf> = None;
    let mut wallet_dir: Option<PathBuf> = None;
    let mut wallet_pass: Option<Zeroizing<String>> = None;
    let mut seed: Option<Zeroizing<String>> = None;
    let mut testnet = false;
    let mut simnet = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "h" | "help" => {
                print!(
                    "Usage: dcrtimed initwallet [OPTIONS]\n\
                     Options:\n\
                       -A, --appdata=DIR      Application home directory\n\
                           --walletdir=DIR    Embedded wallet base directory\n\
                           --walletpass=PASS  Private wallet passphrase (required)\n\
                           --seed=SEED        Optional existing hex or 33-word PGP seed\n\
                           --testnet          Initialize TestNet3 wallet\n\
                           --simnet           Initialize SimNet wallet\n"
                );
                return Ok(());
            }
            "A" | "a" | "appdata" => {
                app_data = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            "walletdir" => {
                wallet_dir = Some(clean_and_expand_path(&take_val(
                    args, &mut i, inline_val, flag,
                )?));
            }
            "walletpass" => {
                wallet_pass = Some(Zeroizing::new(take_val(args, &mut i, inline_val, flag)?));
            }
            "seed" => {
                seed = Some(Zeroizing::new(take_val(args, &mut i, inline_val, flag)?));
            }
            "testnet" => testnet = true,
            "simnet" => simnet = true,
            other => return Err(format!("unknown initwallet option '{other}'")),
        }
        i = i.saturating_add(1);
    }

    if testnet && simnet {
        return Err("--testnet and --simnet cannot be used together".to_string());
    }
    let net = selected_net(testnet, simnet);
    let pass = wallet_pass
        .filter(|p| !p.is_empty())
        .ok_or_else(|| "--walletpass is required".to_string())?;

    let target_dir = match wallet_dir {
        Some(base) => base.join(net.dir_name()),
        None => app_data
            .unwrap_or_else(|| app_data_dir("dcrtimed", false))
            .join(DEFAULT_WALLET_DIRNAME)
            .join(net.dir_name()),
    };

    let seed_hex = EmbeddedPurseWallet::init_wallet(
        net.chain_params(),
        &target_dir,
        pass.as_bytes(),
        seed.as_deref().map(String::as_str),
    )?;
    println!(
        "Initialized embedded dcr-purse wallet in {}",
        target_dir.display()
    );
    println!("Seed (hex): {}", seed_hex.as_str());
    Ok(())
}

/// Parses a UNIX seconds string, `YYYY-MM/DD/HHMMSS`, or `YYYYMMDD.HHMMSS`.
///
/// # Errors
///
/// Returns an error if none of the supported timestamp formats match.
pub fn parse_flexible_timestamp(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if let Ok(ts) = s.parse::<i64>() {
        return Ok(ts);
    }
    if let Some(ts) = parse_bucket_dir(s) {
        return Ok(ts);
    }
    if let Some(ts) = parse_compact_timestamp(s) {
        return Ok(ts);
    }
    Err(format!(
        "invalid timestamp '{s}' (expected UNIX seconds, YYYY-MM/DD/HHMMSS, or YYYYMMDD.HHMMSS)"
    ))
}

fn selected_net(testnet: bool, simnet: bool) -> Network {
    if testnet {
        Network::TestNet3
    } else if simnet {
        Network::SimNet
    } else {
        Network::MainNet
    }
}

fn default_data_dir(net: Network) -> PathBuf {
    app_data_dir("dcrtimed", false)
        .join(DEFAULT_DATA_DIRNAME)
        .join(net.dir_name())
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
        .ok_or_else(|| format!("option '--{flag}' requires a value"))?;
    *idx = next;
    Ok(val.clone())
}

/// Helper to read a bucket snapshot directly (re-exported for subcommands).
pub fn inspect_bucket_dir(root: &Path, ts: i64) -> Result<usize, String> {
    let backend = RedbBackend::open_existing(root).map_err(|e| e.to_string())?;
    let (digests, _) = backend.inspect_bucket(ts).map_err(|e| e.to_string())?;
    Ok(digests.len())
}

fn make_restore_temp_path(dst_db: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let filename = format!(".dcrtime-restore-{pid}-{seq}.redb");
    match dst_db.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
        _ => PathBuf::from(filename),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcrtimed_store::redb_store::RedbBackendConfig;

    #[test]
    fn dumpdb_restore_leaves_no_leftover_on_missing_or_malformed_source() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_db_dir = tmp.path().join("src_db");
        let dump_file = tmp.path().join("valid.json");
        let bad_dump_file = tmp.path().join("malformed.json");
        let restore_dir = tmp.path().join("restored");

        // Build a valid source DB and dump it.
        {
            let backend =
                RedbBackend::open(&src_db_dir, RedbBackendConfig::default()).expect("open");
            backend.put(&[[0x42u8; 32]]).expect("put");
            let mut f = File::create(&dump_file).expect("create dump");
            backend.dump(&mut f, false).expect("dump");
        }

        // 1. Missing source must fail WITHOUT creating destination database.
        let missing = tmp.path().join("does-not-exist.json");
        let err1 = run_dumpdb(&[
            "--restore".to_string(),
            "--source".to_string(),
            missing.to_str().unwrap().to_string(),
            "--destination".to_string(),
            restore_dir.to_str().unwrap().to_string(),
        ])
        .expect_err("missing source must fail");
        assert!(err1.contains("open"), "{err1}");
        assert!(!restore_dir.join("dcrtime.redb").exists());

        // 2. Malformed dump after valid header must fail AND clean up temp DB.
        fs::write(&bad_dump_file, "=== Root: /tmp\n{not-json\n").expect("write bad dump");
        let _err2 = run_dumpdb(&[
            "--restore".to_string(),
            "--source".to_string(),
            bad_dump_file.to_str().unwrap().to_string(),
            "--destination".to_string(),
            restore_dir.to_str().unwrap().to_string(),
        ])
        .expect_err("malformed dump must fail");
        assert!(!restore_dir.join("dcrtime.redb").exists());

        // 3. Corrected retry into the exact same destination succeeds.
        run_dumpdb(&[
            "--restore".to_string(),
            "--source".to_string(),
            dump_file.to_str().unwrap().to_string(),
            "--destination".to_string(),
            restore_dir.to_str().unwrap().to_string(),
        ])
        .expect("retry restore must succeed");
        assert!(restore_dir.join("dcrtime.redb").is_file());

        // 4. Re-running onto an existing destination is still refused.
        let err4 = run_dumpdb(&[
            "--restore".to_string(),
            "--source".to_string(),
            dump_file.to_str().unwrap().to_string(),
            "--destination".to_string(),
            restore_dir.to_str().unwrap().to_string(),
        ])
        .expect_err("existing destination must be refused");
        assert!(err4.contains("already exists"), "{err4}");
    }
}
