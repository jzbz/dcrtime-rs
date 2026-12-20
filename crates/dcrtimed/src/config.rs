// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Go-compatible CLI flag and INI configuration parser for `dcrtimed`.

use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use dcroxide_chaincfg::{Params, mainnet_params, simnet_params, testnet3_params};
use dcrtime_api::{DEFAULT_MAINNET_TIME_PORT, DEFAULT_TESTNET_TIME_PORT};
use zeroize::Zeroizing;

use crate::logging::{SUBSYSTEMS, validate_debug_level};

/// Default configuration filename inside `appdata`.
pub const DEFAULT_CONFIG_FILENAME: &str = "dcrtimed.conf";
/// Default log filename inside `<logdir>/<net>`.
pub const DEFAULT_LOG_FILENAME: &str = "dcrtimed.log";
/// Default data subdirectory inside `appdata`.
pub const DEFAULT_DATA_DIRNAME: &str = "data";
/// Default logs subdirectory inside `appdata`.
pub const DEFAULT_LOG_DIRNAME: &str = "logs";
/// Default embedded wallet subdirectory inside `appdata`.
pub const DEFAULT_WALLET_DIRNAME: &str = "wallet";
/// Default HTTPS certificate filename inside `appdata`.
pub const DEFAULT_HTTPS_CERT_FILENAME: &str = "https.cert";
/// Default HTTPS private key filename inside `appdata`.
pub const DEFAULT_HTTPS_KEY_FILENAME: &str = "https.key";
/// Default confirmations required before finalizing `chaintimestamp`.
pub const DEFAULT_CONFIRMATIONS: i32 = 6;
/// Default maximum digests returned by `/v2/last-digests`.
pub const DEFAULT_MAX_DIGESTS: i32 = 20;
/// Default maximum concurrent accepted HTTPS connections across all listeners.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Default TLS handshake timeout in seconds.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
/// Default HTTP header / idle keep-alive read timeout in seconds.
pub const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 30;
/// Default HTTP request body read timeout in seconds.
pub const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 30;
/// Default maximum digests accepted in a single timestamp batch request.
pub const DEFAULT_MAX_BATCH_DIGESTS: usize = 10_000;
/// Default maximum digests accepted in a single verify batch request.
pub const DEFAULT_MAX_VERIFY_DIGESTS: usize = 4_096;
/// Default maximum timestamps accepted in a single verify batch request.
pub const DEFAULT_MAX_VERIFY_TIMESTAMPS: usize = 64;
/// Default maximum serialized JSON response body size in bytes (8 MiB).
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Listener concurrency, timeout, and request/response safety limits for
/// `dcrtimed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLimits {
    /// Maximum concurrent accepted HTTPS connections across all listeners.
    pub max_connections: usize,
    /// Maximum time allowed for a client to complete the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// Maximum time allowed for HTTP/1 request header reading and idle keep-alive.
    pub header_read_timeout: Duration,
    /// Maximum time allowed to read a full HTTP request body.
    pub body_read_timeout: Duration,
    /// Maximum digests accepted in a single timestamp batch request.
    pub max_batch_digests: usize,
    /// Maximum digests accepted in a single verify batch request.
    pub max_verify_digests: usize,
    /// Maximum collection timestamps accepted in a single verify batch request.
    pub max_verify_timestamps: usize,
    /// Maximum serialized JSON response size in bytes.
    pub max_response_body_bytes: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tls_handshake_timeout: Duration::from_secs(DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS),
            header_read_timeout: Duration::from_secs(DEFAULT_HEADER_READ_TIMEOUT_SECS),
            body_read_timeout: Duration::from_secs(DEFAULT_BODY_READ_TIMEOUT_SECS),
            max_batch_digests: DEFAULT_MAX_BATCH_DIGESTS,
            max_verify_digests: DEFAULT_MAX_VERIFY_DIGESTS,
            max_verify_timestamps: DEFAULT_MAX_VERIFY_TIMESTAMPS,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
        }
    }
}
/// Default mainnet `dcrwallet` gRPC port.
pub const DEFAULT_MAINNET_WALLET_PORT: &str = "9111";
/// Default testnet3 `dcrwallet` gRPC port.
pub const DEFAULT_TESTNET_WALLET_PORT: &str = "19111";
/// Default simnet `dcrwallet` gRPC port.
pub const DEFAULT_SIMNET_WALLET_PORT: &str = "19558";
/// Default mainnet `dcrd` JSON-RPC port.
pub const DEFAULT_MAINNET_DCRD_PORT: &str = "9109";
/// Default testnet3 `dcrd` JSON-RPC port.
pub const DEFAULT_TESTNET_DCRD_PORT: &str = "19109";
/// Default simnet `dcrd` JSON-RPC port.
pub const DEFAULT_SIMNET_DCRD_PORT: &str = "19556";

/// Active Decred network selection for `dcrtimed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Decred MainNet.
    MainNet,
    /// Decred TestNet3.
    TestNet3,
    /// Decred SimNet.
    SimNet,
}

impl Network {
    /// Returns the subdirectory name (`mainnet`, `testnet3`, `simnet`).
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::MainNet => "mainnet",
            Self::TestNet3 => "testnet3",
            Self::SimNet => "simnet",
        }
    }

    /// Returns the default HTTPS listener port for this network.
    #[must_use]
    pub const fn default_https_port(self) -> &'static str {
        match self {
            Self::MainNet => DEFAULT_MAINNET_TIME_PORT,
            Self::TestNet3 | Self::SimNet => DEFAULT_TESTNET_TIME_PORT,
        }
    }

    /// Returns the default `dcrwallet` / `dcr-purse` gRPC port for this network.
    #[must_use]
    pub const fn default_wallet_port(self) -> &'static str {
        match self {
            Self::MainNet => DEFAULT_MAINNET_WALLET_PORT,
            Self::TestNet3 => DEFAULT_TESTNET_WALLET_PORT,
            Self::SimNet => DEFAULT_SIMNET_WALLET_PORT,
        }
    }

    /// Returns the default `dcrd` / `dcroxide` JSON-RPC port for this network.
    #[must_use]
    pub const fn default_dcrd_port(self) -> &'static str {
        match self {
            Self::MainNet => DEFAULT_MAINNET_DCRD_PORT,
            Self::TestNet3 => DEFAULT_TESTNET_DCRD_PORT,
            Self::SimNet => DEFAULT_SIMNET_DCRD_PORT,
        }
    }

    /// Returns the corresponding `dcroxide_chaincfg::Params`.
    #[must_use]
    pub fn chain_params(self) -> Params {
        match self {
            Self::MainNet => mainnet_params(),
            Self::TestNet3 => testnet3_params(),
            Self::SimNet => simnet_params(),
        }
    }
}

/// Action returned by [`Config::load`] when the user asked for `--help`,
/// `--version`, or `--debuglevel=show`.
#[derive(Debug, Clone)]
pub enum LoadOutcome {
    /// Fully validated daemon configuration ready to run.
    Run(Box<Config>),
    /// Print message to stdout and exit 0 (`--help`, `--version`, `-d show`).
    PrintAndExit(String),
}

/// Validated runtime configuration for `dcrtimed`.
#[derive(Debug, Clone)]
pub struct Config {
    /// Application home directory.
    pub app_data_dir: PathBuf,
    /// Configuration file path.
    pub config_file: PathBuf,
    /// Network-namespaced data directory (`<datadir>/<net>`).
    pub data_dir: PathBuf,
    /// Network-namespaced log directory (`<logdir>/<net>`).
    pub log_dir: PathBuf,
    /// HTTPS listener socket strings (`host:port`).
    pub listeners: Vec<String>,
    /// HTTPS server TLS certificate path.
    pub https_cert: PathBuf,
    /// HTTPS server TLS private key path.
    pub https_key: PathBuf,
    /// Active Decred network.
    pub network: Network,
    /// Logging level specification (`info`, `debug`, `DCRT=debug,...`).
    pub debug_level: String,
    /// Optional upstream Store host (`host:port`) when operating in Proxy mode.
    pub store_host: Option<String>,
    /// Upstream Store TLS certificate path (required in Proxy mode).
    pub store_cert: Option<PathBuf>,
    /// External `dcrwallet` / `dcr-purse` gRPC host (`host:port`).
    pub wallet_host: Option<String>,
    /// External wallet server CA certificate path (`rpc.cert`).
    pub wallet_cert: Option<PathBuf>,
    /// mTLS client certificate path (`client.pem`).
    pub client_cert: Option<PathBuf>,
    /// mTLS client private key path (`client-key.pem`).
    pub client_key: Option<PathBuf>,
    /// Enable embedded pure-Rust `dcr-purse` wallet mode.
    pub embedded_wallet: bool,
    /// Directory containing embedded `wallet.redb` (`<walletdir>/<net>`).
    pub wallet_dir: PathBuf,
    /// Embedded wallet private passphrase.
    pub wallet_pass: Zeroizing<String>,
    /// Optional persistent SPV peer addresses (`host[:port]`).
    pub spv_connect: Vec<String>,
    /// Optional `dcrd`/`dcroxide` JSON-RPC host for embedded RPC sync mode.
    pub dcrd_host: Option<String>,
    /// Optional `dcrd` JSON-RPC username.
    pub dcrd_user: String,
    /// Optional `dcrd` JSON-RPC password.
    pub dcrd_pass: Zeroizing<String>,
    /// Optional `dcrd` TLS certificate path (`rpc.cert`).
    pub dcrd_cert: Option<PathBuf>,
    /// Source wallet account number for anchor transactions (default `0`).
    pub wallet_account: u32,
    /// Authorized API tokens for `/v1/balance` and `/v2/balance`.
    pub api_tokens: Vec<String>,
    /// Enabled API versions (subset of `[1, 2]`).
    pub api_versions: Vec<u32>,
    /// Confirmations required before finalizing `chaintimestamp`.
    pub confirmations: i32,
    /// Allow collection queries and `/v2/last-digests`.
    pub enable_collections: bool,
    /// Maximum digests returned by `/v2/last-digests`.
    pub max_digests: i32,
    /// Optional flush interval override in seconds (`None` = hourly `:00:10 UTC`).
    pub flush_interval_secs: Option<u64>,
    /// Listener concurrency, timeout, and request/response safety limits.
    pub server_limits: ServerLimits,
}

impl Config {
    /// Returns `true` when operating in public Proxy mode (`--storehost` set).
    #[must_use]
    pub fn is_proxy(&self) -> bool {
        self.store_host.is_some()
    }

    /// Returns `true` if API version `v` (`1` or `2`) is enabled.
    #[must_use]
    pub fn api_enabled(&self, v: u32) -> bool {
        self.api_versions.contains(&v)
    }

    /// Loads and validates `dcrtimed` configuration from CLI args and INI file.
    ///
    /// # Errors
    ///
    /// Returns an error string on invalid flags, malformed INI, missing
    /// required files, or contradictory options.
    pub fn load(args: &[String]) -> Result<LoadOutcome, String> {
        let cli = RawOptions::parse_cli(args)?;

        if cli.show_help {
            return Ok(LoadOutcome::PrintAndExit(usage_text()));
        }
        if cli.show_version {
            return Ok(LoadOutcome::PrintAndExit(format!(
                "dcrtimed version {}\n",
                crate::APP_VERSION
            )));
        }

        let default_home = app_data_dir("dcrtimed", false);
        let app_data = cli
            .app_data_dir
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| default_home.clone());

        let explicit_config = cli.config_file.is_some();
        let config_file = cli
            .config_file
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| app_data.join(DEFAULT_CONFIG_FILENAME));

        let mut merged = match fs::read_to_string(&config_file) {
            Ok(raw) => RawOptions::parse_ini(&raw)?,
            Err(err) if !explicit_config && err.kind() == std::io::ErrorKind::NotFound => {
                RawOptions::default()
            }
            Err(err) => {
                return Err(format!("read config file {}: {err}", config_file.display()));
            }
        };

        merged.overlay(cli);

        if merged.debug_level.as_deref() == Some("show") {
            return Ok(LoadOutcome::PrintAndExit(format!(
                "Supported subsystems {}\n",
                SUBSYSTEMS.join(", ")
            )));
        }

        if merged.testnet && merged.simnet {
            return Err("the --testnet and --simnet options may not be used together".to_string());
        }
        let network = if merged.testnet {
            Network::TestNet3
        } else if merged.simnet {
            Network::SimNet
        } else {
            Network::MainNet
        };

        let final_app_data = merged
            .app_data_dir
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or(app_data);

        let debug_level = merged.debug_level.unwrap_or_else(|| "info".to_string());
        validate_debug_level(&debug_level)?;

        let base_data_dir = merged
            .data_dir
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| final_app_data.join(DEFAULT_DATA_DIRNAME));
        let data_dir = base_data_dir.join(network.dir_name());

        let base_log_dir = merged
            .log_dir
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| final_app_data.join(DEFAULT_LOG_DIRNAME));
        let log_dir = base_log_dir.join(network.dir_name());

        let base_wallet_dir = merged
            .wallet_dir
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| final_app_data.join(DEFAULT_WALLET_DIRNAME));
        let wallet_dir = base_wallet_dir.join(network.dir_name());

        let https_cert = merged
            .https_cert
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| final_app_data.join(DEFAULT_HTTPS_CERT_FILENAME));
        let https_key = merged
            .https_key
            .as_deref()
            .map(clean_and_expand_path)
            .unwrap_or_else(|| final_app_data.join(DEFAULT_HTTPS_KEY_FILENAME));

        let default_port = network.default_https_port();
        let listeners = if merged.listeners.is_empty() {
            vec![format!("0.0.0.0:{default_port}")]
        } else {
            merged
                .listeners
                .iter()
                .map(|l| normalize_address(l, default_port))
                .collect::<Result<Vec<_>, _>>()?
        };

        let api_versions = parse_api_versions(merged.api_versions.as_deref())?;

        let confirmations = merged.confirmations.unwrap_or(DEFAULT_CONFIRMATIONS);
        if confirmations <= 0 {
            return Err("confirmations must be greater than 0".to_string());
        }

        let max_digests = merged.max_digests.unwrap_or(DEFAULT_MAX_DIGESTS);
        if max_digests <= 0 {
            return Err("maxdigests must be greater than 0".to_string());
        }

        let api_tokens: Vec<String> = merged
            .api_tokens
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        let store_host = merged
            .store_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| normalize_address(h, default_port))
            .transpose()?;
        let store_cert = merged
            .store_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(clean_and_expand_path);

        let wallet_host = merged
            .wallet_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| normalize_address(h, network.default_wallet_port()))
            .transpose()?;
        let wallet_cert = merged
            .wallet_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(clean_and_expand_path);
        let client_cert = merged
            .client_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(clean_and_expand_path);
        let client_key = merged
            .client_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(clean_and_expand_path);

        let dcrd_host = merged
            .dcrd_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| normalize_address(h, network.default_dcrd_port()))
            .transpose()?;
        let dcrd_cert = merged
            .dcrd_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(clean_and_expand_path);

        let wallet_pass = Zeroizing::new(merged.wallet_pass.unwrap_or_default());
        let dcrd_pass = Zeroizing::new(merged.dcrd_pass.unwrap_or_default());

        // Validate mode-specific requirements.
        if store_host.is_some() {
            let Some(ref sc) = store_cert else {
                return Err("--storecert is required when --storehost is specified".to_string());
            };
            if !sc.is_file() {
                return Err(format!(
                    "store certificate does not exist: {}",
                    sc.display()
                ));
            }
        } else {
            if api_tokens.is_empty() {
                return Err(
                    "at least one non-empty --apitoken is required in store mode".to_string(),
                );
            }
            if merged.embedded_wallet {
                if wallet_pass.is_empty() {
                    return Err(
                        "--walletpass is required when --embeddedwallet is enabled".to_string()
                    );
                }
                if dcrd_host.is_some() {
                    let Some(ref dc) = dcrd_cert else {
                        return Err(
                            "--dcrdcert is required when --dcrdhost is specified".to_string()
                        );
                    };
                    if !dc.is_file() {
                        return Err(format!(
                            "dcrd TLS certificate does not exist: {}",
                            dc.display()
                        ));
                    }
                }
            } else {
                if wallet_host.is_none() {
                    return Err(
                        "--wallethost (or --embeddedwallet) is required in store mode".to_string(),
                    );
                }
                let Some(ref wc) = wallet_cert else {
                    return Err("--walletcert is required when using --wallethost".to_string());
                };
                if !wc.is_file() {
                    return Err(format!(
                        "wallet TLS certificate does not exist: {}",
                        wc.display()
                    ));
                }
                let Some(ref cc) = client_cert else {
                    return Err("--cert is required when using --wallethost".to_string());
                };
                let Some(ref ck) = client_key else {
                    return Err("--key is required when using --wallethost".to_string());
                };
                if !cc.is_file() {
                    return Err(format!(
                        "client TLS certificate does not exist: {}",
                        cc.display()
                    ));
                }
                if !ck.is_file() {
                    return Err(format!("client TLS key does not exist: {}", ck.display()));
                }
            }
        }

        let mut server_limits = ServerLimits::default();
        if let Some(mc) = merged.max_connections {
            server_limits.max_connections = mc;
        }
        if let Some(secs) = merged.tls_timeout_secs {
            server_limits.tls_handshake_timeout = Duration::from_secs(secs);
        }
        if let Some(secs) = merged.read_timeout_secs {
            server_limits.header_read_timeout = Duration::from_secs(secs);
            server_limits.body_read_timeout = Duration::from_secs(secs);
        }
        if let Some(n) = merged.max_verify_digests {
            server_limits.max_verify_digests = n;
        }
        if let Some(n) = merged.max_verify_timestamps {
            server_limits.max_verify_timestamps = n;
        }

        Ok(LoadOutcome::Run(Box::new(Config {
            app_data_dir: final_app_data,
            config_file,
            data_dir,
            log_dir,
            listeners,
            https_cert,
            https_key,
            network,
            debug_level,
            store_host,
            store_cert,
            wallet_host,
            wallet_cert,
            client_cert,
            client_key,
            embedded_wallet: merged.embedded_wallet,
            wallet_dir,
            wallet_pass,
            spv_connect: merged.spv_connect,
            dcrd_host,
            dcrd_user: merged.dcrd_user.unwrap_or_default(),
            dcrd_pass,
            dcrd_cert,
            wallet_account: merged.wallet_account.unwrap_or(0),
            api_tokens,
            api_versions,
            confirmations,
            enable_collections: merged.enable_collections,
            max_digests,
            flush_interval_secs: merged.flush_interval_secs,
            server_limits,
        })))
    }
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

/// Normalizes a `host[:port]` or `:port` string by filling in `default_port`
/// when no port is present.
///
/// # Errors
///
/// Returns an error if the address is empty or contains an invalid port.
pub fn normalize_address(addr: &str, default_port: &str) -> Result<String, String> {
    let s = addr.trim();
    if s.is_empty() {
        return Err("empty network address".to_string());
    }
    if s.parse::<SocketAddr>().is_ok() {
        return Ok(s.to_string());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(match ip {
            IpAddr::V4(_) => format!("{s}:{default_port}"),
            IpAddr::V6(_) => format!("[{s}]:{default_port}"),
        });
    }
    if let Some(port_part) = s.strip_prefix(':') {
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port in address '{s}'"))?;
        return Ok(format!("0.0.0.0:{port}"));
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid port in address '{s}'"))?;
            return Ok(format!("[{host}]:{port}"));
        }
        if let Some(host) = rest.strip_suffix(']') {
            return Ok(format!("[{host}]:{default_port}"));
        }
        return Err(format!("malformed bracketed address '{s}'"));
    }
    if let Some((host, port_str)) = s.rsplit_once(':')
        && !host.contains(':')
    {
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port in address '{s}'"))?;
        return Ok(format!("{host}:{port}"));
    }
    Ok(format!("{s}:{default_port}"))
}

fn parse_api_versions(spec: Option<&str>) -> Result<Vec<u32>, String> {
    let Some(raw) = spec else {
        return Ok(vec![1, 2]);
    };
    let mut versions = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: u32 = trimmed
            .parse()
            .map_err(|_| format!("invalid API version '{trimmed}' (supported: 1, 2)"))?;
        if v != 1 && v != 2 {
            return Err(format!("unsupported API version {v} (supported: 1, 2)"));
        }
        if !versions.contains(&v) {
            versions.push(v);
        }
    }
    if versions.is_empty() {
        return Err("at least one API version must be enabled".to_string());
    }
    versions.sort_unstable();
    Ok(versions)
}

#[derive(Default)]
struct RawOptions {
    show_help: bool,
    show_version: bool,
    app_data_dir: Option<String>,
    config_file: Option<String>,
    data_dir: Option<String>,
    log_dir: Option<String>,
    listeners: Vec<String>,
    https_cert: Option<String>,
    https_key: Option<String>,
    testnet: bool,
    testnet_set: bool,
    simnet: bool,
    simnet_set: bool,
    debug_level: Option<String>,
    store_host: Option<String>,
    store_cert: Option<String>,
    wallet_host: Option<String>,
    wallet_cert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    embedded_wallet: bool,
    embedded_wallet_set: bool,
    wallet_dir: Option<String>,
    wallet_pass: Option<String>,
    spv_connect: Vec<String>,
    dcrd_host: Option<String>,
    dcrd_user: Option<String>,
    dcrd_pass: Option<String>,
    dcrd_cert: Option<String>,
    wallet_account: Option<u32>,
    api_tokens: Vec<String>,
    api_versions: Option<String>,
    confirmations: Option<i32>,
    enable_collections: bool,
    enable_collections_set: bool,
    max_digests: Option<i32>,
    flush_interval_secs: Option<u64>,
    max_connections: Option<usize>,
    tls_timeout_secs: Option<u64>,
    read_timeout_secs: Option<u64>,
    max_verify_digests: Option<usize>,
    max_verify_timestamps: Option<usize>,
}

impl RawOptions {
    fn overlay(&mut self, cli: Self) {
        if cli.app_data_dir.is_some() {
            self.app_data_dir = cli.app_data_dir;
        }
        if cli.config_file.is_some() {
            self.config_file = cli.config_file;
        }
        if cli.data_dir.is_some() {
            self.data_dir = cli.data_dir;
        }
        if cli.log_dir.is_some() {
            self.log_dir = cli.log_dir;
        }
        if !cli.listeners.is_empty() {
            self.listeners = cli.listeners;
        }
        if cli.https_cert.is_some() {
            self.https_cert = cli.https_cert;
        }
        if cli.https_key.is_some() {
            self.https_key = cli.https_key;
        }
        if cli.testnet_set {
            self.testnet = cli.testnet;
        }
        if cli.simnet_set {
            self.simnet = cli.simnet;
        }
        if cli.debug_level.is_some() {
            self.debug_level = cli.debug_level;
        }
        if cli.store_host.is_some() {
            self.store_host = cli.store_host;
        }
        if cli.store_cert.is_some() {
            self.store_cert = cli.store_cert;
        }
        if cli.wallet_host.is_some() {
            self.wallet_host = cli.wallet_host;
        }
        if cli.wallet_cert.is_some() {
            self.wallet_cert = cli.wallet_cert;
        }
        if cli.client_cert.is_some() {
            self.client_cert = cli.client_cert;
        }
        if cli.client_key.is_some() {
            self.client_key = cli.client_key;
        }
        if cli.embedded_wallet_set {
            self.embedded_wallet = cli.embedded_wallet;
        }
        if cli.wallet_dir.is_some() {
            self.wallet_dir = cli.wallet_dir;
        }
        if cli.wallet_pass.is_some() {
            self.wallet_pass = cli.wallet_pass;
        }
        if !cli.spv_connect.is_empty() {
            self.spv_connect = cli.spv_connect;
        }
        if cli.dcrd_host.is_some() {
            self.dcrd_host = cli.dcrd_host;
        }
        if cli.dcrd_user.is_some() {
            self.dcrd_user = cli.dcrd_user;
        }
        if cli.dcrd_pass.is_some() {
            self.dcrd_pass = cli.dcrd_pass;
        }
        if cli.dcrd_cert.is_some() {
            self.dcrd_cert = cli.dcrd_cert;
        }
        if cli.wallet_account.is_some() {
            self.wallet_account = cli.wallet_account;
        }
        if !cli.api_tokens.is_empty() {
            self.api_tokens = cli.api_tokens;
        }
        if cli.api_versions.is_some() {
            self.api_versions = cli.api_versions;
        }
        if cli.confirmations.is_some() {
            self.confirmations = cli.confirmations;
        }
        if cli.enable_collections_set {
            self.enable_collections = cli.enable_collections;
        }
        if cli.max_digests.is_some() {
            self.max_digests = cli.max_digests;
        }
        if cli.flush_interval_secs.is_some() {
            self.flush_interval_secs = cli.flush_interval_secs;
        }
        if cli.max_connections.is_some() {
            self.max_connections = cli.max_connections;
        }
        if cli.tls_timeout_secs.is_some() {
            self.tls_timeout_secs = cli.tls_timeout_secs;
        }
        if cli.read_timeout_secs.is_some() {
            self.read_timeout_secs = cli.read_timeout_secs;
        }
        if cli.max_verify_digests.is_some() {
            self.max_verify_digests = cli.max_verify_digests;
        }
        if cli.max_verify_timestamps.is_some() {
            self.max_verify_timestamps = cli.max_verify_timestamps;
        }
    }

    fn apply_kv(&mut self, key: &str, value: Option<&str>, is_ini: bool) -> Result<(), String> {
        let k = key.to_ascii_lowercase();
        let need_val = || -> Result<String, String> {
            value
                .map(ToString::to_string)
                .ok_or_else(|| format!("option '--{key}' requires a value"))
        };
        let parse_bool = |v: Option<&str>| -> Result<bool, String> {
            match v {
                None => Ok(true),
                Some(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "t" | "yes" | "on" => Ok(true),
                    "0" | "false" | "f" | "no" | "off" => Ok(false),
                    _ => Err(format!("invalid boolean '{s}' for '--{key}'")),
                },
            }
        };

        match k.as_str() {
            "h" | "help" => self.show_help = true,
            "v" | "version" => {
                if key == "V" || k == "version" {
                    self.show_version = true;
                } else {
                    return Err(format!("unknown option '-{key}' (use -V for version)"));
                }
            }
            "a" | "appdata" => self.app_data_dir = Some(need_val()?),
            "c" | "configfile" => self.config_file = Some(need_val()?),
            "b" | "datadir" => self.data_dir = Some(need_val()?),
            "logdir" => self.log_dir = Some(need_val()?),
            "listen" => self.listeners.push(need_val()?),
            "httpscert" => self.https_cert = Some(need_val()?),
            "httpskey" => self.https_key = Some(need_val()?),
            "testnet" => {
                self.testnet = parse_bool(value)?;
                self.testnet_set = true;
            }
            "simnet" => {
                self.simnet = parse_bool(value)?;
                self.simnet_set = true;
            }
            "d" | "debuglevel" => self.debug_level = Some(need_val()?),
            "storehost" => self.store_host = Some(need_val()?),
            "storecert" => self.store_cert = Some(need_val()?),
            "wallethost" => self.wallet_host = Some(need_val()?),
            "walletcert" => self.wallet_cert = Some(need_val()?),
            "cert" => self.client_cert = Some(need_val()?),
            "key" => self.client_key = Some(need_val()?),
            "embeddedwallet" => {
                self.embedded_wallet = parse_bool(value)?;
                self.embedded_wallet_set = true;
            }
            "walletdir" => self.wallet_dir = Some(need_val()?),
            "walletpass" => self.wallet_pass = Some(need_val()?),
            "spvconnect" => self.spv_connect.push(need_val()?),
            "dcrdhost" => self.dcrd_host = Some(need_val()?),
            "dcrduser" => self.dcrd_user = Some(need_val()?),
            "dcrdpass" => self.dcrd_pass = Some(need_val()?),
            "dcrdcert" => self.dcrd_cert = Some(need_val()?),
            "walletaccount" => {
                let s = need_val()?;
                self.wallet_account = Some(
                    s.parse::<u32>()
                        .map_err(|_| format!("invalid --walletaccount '{s}'"))?,
                );
            }
            "apitoken" => self.api_tokens.push(need_val()?),
            "apiversions" => self.api_versions = Some(need_val()?),
            "confirmations" => {
                let s = need_val()?;
                self.confirmations = Some(
                    s.parse::<i32>()
                        .map_err(|_| format!("invalid --confirmations '{s}'"))?,
                );
            }
            "enablecollections" => {
                self.enable_collections = parse_bool(value)?;
                self.enable_collections_set = true;
            }
            "maxdigests" => {
                let s = need_val()?;
                self.max_digests = Some(
                    s.parse::<i32>()
                        .map_err(|_| format!("invalid --maxdigests '{s}'"))?,
                );
            }
            "flushinterval" => {
                let s = need_val()?;
                let secs = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --flushinterval '{s}'"))?;
                if secs == 0 {
                    return Err("--flushinterval must be greater than 0".to_string());
                }
                self.flush_interval_secs = Some(secs);
            }
            "maxconns" => {
                let s = need_val()?;
                let n = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --maxconns '{s}'"))?;
                if n == 0 {
                    return Err("--maxconns must be greater than 0".to_string());
                }
                self.max_connections = Some(n);
            }
            "tlstimeout" => {
                let s = need_val()?;
                let secs = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --tlstimeout '{s}'"))?;
                if secs == 0 {
                    return Err("--tlstimeout must be greater than 0".to_string());
                }
                self.tls_timeout_secs = Some(secs);
            }
            "readtimeout" => {
                let s = need_val()?;
                let secs = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --readtimeout '{s}'"))?;
                if secs == 0 {
                    return Err("--readtimeout must be greater than 0".to_string());
                }
                self.read_timeout_secs = Some(secs);
            }
            "maxverifydigests" => {
                let s = need_val()?;
                let n = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --maxverifydigests '{s}'"))?;
                if n == 0 {
                    return Err("--maxverifydigests must be greater than 0".to_string());
                }
                self.max_verify_digests = Some(n);
            }
            "maxverifytimestamps" => {
                let s = need_val()?;
                let n = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --maxverifytimestamps '{s}'"))?;
                if n == 0 {
                    return Err("--maxverifytimestamps must be greater than 0".to_string());
                }
                self.max_verify_timestamps = Some(n);
            }
            // Upstream Go profiling flags accepted for config-file compatibility.
            "profile" | "cpuprofile" | "memprofile" => {
                let _ = value;
            }
            _ => {
                let src = if is_ini { "config file" } else { "CLI" };
                return Err(format!("unknown {src} option '{key}'"));
            }
        }
        Ok(())
    }

    fn parse_ini(raw: &str) -> Result<Self, String> {
        let mut opts = Self::default();
        for (line_no, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with(';')
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = strip_inline_comment(v.trim());
                opts.apply_kv(key, Some(&val), true)
                    .map_err(|err| format!("config line {}: {err}", line_no.saturating_add(1)))?;
            } else {
                opts.apply_kv(trimmed, None, true)
                    .map_err(|err| format!("config line {}: {err}", line_no.saturating_add(1)))?;
            }
        }
        Ok(opts)
    }

    fn parse_cli(args: &[String]) -> Result<Self, String> {
        let mut opts = Self::default();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                break;
            }
            let stripped = arg
                .strip_prefix("--")
                .or_else(|| arg.strip_prefix('-'))
                .ok_or_else(|| format!("unexpected positional argument '{arg}'"))?;

            if let Some((k, v)) = stripped.split_once('=') {
                opts.apply_kv(k, Some(v), false)?;
                i = i.saturating_add(1);
                continue;
            }

            if is_bool_flag(stripped) {
                opts.apply_kv(stripped, None, false)?;
                i = i.saturating_add(1);
                continue;
            }

            let next_idx = i.saturating_add(1);
            let val = args
                .get(next_idx)
                .map(String::as_str)
                .ok_or_else(|| format!("option '-{stripped}' requires a value"))?;
            opts.apply_kv(stripped, Some(val), false)?;
            i = i.saturating_add(2);
        }
        Ok(opts)
    }
}

fn is_bool_flag(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "h" | "help"
            | "v"
            | "version"
            | "testnet"
            | "simnet"
            | "enablecollections"
            | "embeddedwallet"
    )
}

fn strip_inline_comment(val: &str) -> String {
    let trimmed = val.trim();
    if let Some(unquoted) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return unquoted.to_string();
    }
    if let Some(unquoted) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return unquoted.to_string();
    }
    let mut out = trimmed;
    for marker in [" ;", " #", "\t;", "\t#"] {
        if let Some((before, _)) = out.split_once(marker) {
            out = before.trim_end();
        }
    }
    out.to_string()
}

/// Returns CLI usage text for `dcrtimed --help`.
#[must_use]
pub fn usage_text() -> String {
    "\
Usage:
  dcrtimed [OPTIONS]
  dcrtimed <dumpdb | fsck | unflush | timestamp | initwallet> [SUBCOMMAND OPTIONS]

Daemon Options:
  -A, --appdata=DIR          Application home directory
  -V, --version              Display version information and exit
  -C, --configfile=PATH      Path to configuration file (default: <appdata>/dcrtimed.conf)
  -b, --datadir=DIR          Directory to store timestamp database
      --logdir=DIR           Directory to store rotating log files
      --listen=ADDR          HTTPS listen address (repeatable, default: 0.0.0.0:49152/59152)
      --httpscert=PATH       HTTPS server TLS certificate path
      --httpskey=PATH        HTTPS server TLS private key path
      --testnet              Use Decred TestNet3
      --simnet               Use Decred SimNet
  -d, --debuglevel=LEVEL     Log level {trace,debug,info,warn,error,critical} or SUBSYS=level
      --storehost=HOST       Upstream Store host:port (enables public Proxy mode)
      --storecert=PATH       Upstream Store TLS certificate (required with --storehost)
      --wallethost=HOST      External dcrwallet/dcr-purse gRPC host:port
      --walletcert=PATH      External wallet CA certificate (rpc.cert)
      --cert=PATH            mTLS client certificate for external wallet
      --key=PATH             mTLS client private key for external wallet
      --embeddedwallet       Use embedded pure-Rust dcr-purse wallet (SPV or RPC)
      --walletdir=DIR        Embedded wallet directory (default: <appdata>/wallet)
      --walletpass=PASS      Embedded wallet private passphrase
      --spvconnect=PEER      Persistent SPV peer host[:port] (repeatable)
      --dcrdhost=HOST        dcrd/dcroxide JSON-RPC host:port (switches embedded wallet to RPC)
      --dcrduser=USER        dcrd/dcroxide JSON-RPC username
      --dcrdpass=PASS        dcrd/dcroxide JSON-RPC password
      --dcrdcert=PATH        dcrd/dcroxide TLS certificate (rpc.cert)
      --walletaccount=NUM    Source wallet account number (default: 0)
      --apitoken=TOKEN       Authorized API token for balance endpoint (repeatable)
      --apiversions=LIST     Comma-separated enabled API versions (default: 1,2)
      --confirmations=NUM    Confirmations required before finalizing anchor (default: 6)
      --enablecollections    Allow querying timestamp collections and /v2/last-digests
      --maxdigests=NUM       Max digests returned by /v2/last-digests (default: 20)
      --flushinterval=SECS   Override hourly flush cadence (for testing)
      --maxconns=NUM         Max concurrent HTTPS connections (default: 512)
      --tlstimeout=SECS      TLS handshake timeout in seconds (default: 10)
      --readtimeout=SECS     HTTP header/body/idle read timeout in seconds (default: 30)
      --maxverifydigests=NUM Max digests per verify batch request (default: 4096)
      --maxverifytimestamps=NUM Max timestamps per verify batch request (default: 64)
  -h, --help                 Show this help message
"
    .to_string()
}

/// Checks whether a certificate file exists on disk (helper used by config & tests).
#[must_use]
pub fn path_exists(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_overrides_ini_and_validates_store_and_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert = dir.path().join("rpc.cert");
        let ccert = dir.path().join("client.pem");
        let ckey = dir.path().join("client-key.pem");
        fs::write(&cert, "cert").unwrap();
        fs::write(&ccert, "ccert").unwrap();
        fs::write(&ckey, "ckey").unwrap();

        let conf = dir.path().join("dcrtimed.conf");
        fs::write(
            &conf,
            format!(
                "[Application Options]\n\
                 testnet=1\n\
                 apitoken=from-ini\n\
                 wallethost=127.0.0.1\n\
                 walletcert={}\n\
                 cert={}\n\
                 key={}\n\
                 confirmations=4\n",
                cert.display(),
                ccert.display(),
                ckey.display()
            ),
        )
        .unwrap();

        let args: Vec<String> = vec![
            "-C",
            conf.to_str().unwrap(),
            "-A",
            dir.path().to_str().unwrap(),
            "--confirmations",
            "2",
            "--enablecollections",
            "--maxconns",
            "128",
            "--tlstimeout",
            "5",
            "--readtimeout",
            "15",
            "--maxverifydigests",
            "256",
            "--maxverifytimestamps",
            "16",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();

        let LoadOutcome::Run(cfg) = Config::load(&args).expect("load config") else {
            panic!("expected Run");
        };
        assert_eq!(cfg.network, Network::TestNet3);
        assert_eq!(cfg.confirmations, 2);
        assert!(cfg.enable_collections);
        assert_eq!(cfg.wallet_host.as_deref(), Some("127.0.0.1:19111"));
        assert_eq!(cfg.api_tokens, vec!["from-ini"]);
        assert!(cfg.data_dir.ends_with("testnet3"));
        assert_eq!(cfg.server_limits.max_connections, 128);
        assert_eq!(
            cfg.server_limits.tls_handshake_timeout,
            Duration::from_secs(5)
        );
        assert_eq!(
            cfg.server_limits.header_read_timeout,
            Duration::from_secs(15)
        );
        assert_eq!(cfg.server_limits.body_read_timeout, Duration::from_secs(15));
        assert_eq!(cfg.server_limits.max_verify_digests, 256);
        assert_eq!(cfg.server_limits.max_verify_timestamps, 16);
    }

    #[test]
    fn proxy_mode_requires_existing_storecert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.cert");
        let args: Vec<String> = vec![
            "-A",
            dir.path().to_str().unwrap(),
            "--storehost",
            "127.0.0.1:49152",
            "--storecert",
            missing.to_str().unwrap(),
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();

        let err = Config::load(&args).unwrap_err();
        assert!(err.contains("store certificate does not exist"), "{err}");
    }

    #[test]
    fn normalize_address_handles_ipv4_ipv6_and_ports() {
        assert_eq!(
            normalize_address(":49152", "49152").unwrap(),
            "0.0.0.0:49152"
        );
        assert_eq!(
            normalize_address("127.0.0.1", "9111").unwrap(),
            "127.0.0.1:9111"
        );
        assert_eq!(normalize_address("::1", "9111").unwrap(), "[::1]:9111");
        assert_eq!(
            normalize_address("[::1]:19558", "9111").unwrap(),
            "[::1]:19558"
        );
    }

    #[test]
    fn missing_explicit_configfile_returns_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store_cert = dir.path().join("store.cert");
        fs::write(&store_cert, b"dummy").expect("write cert");
        let missing = dir.path().join("does-not-exist.conf");
        let args: Vec<String> = vec![
            "-C",
            missing.to_str().unwrap(),
            "-A",
            dir.path().to_str().unwrap(),
            "--storehost",
            "127.0.0.1:49152",
            "--storecert",
            store_cert.to_str().unwrap(),
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();

        let err = Config::load(&args).expect_err(
            "explicit missing --configfile must fail instead of falling back to defaults",
        );
        assert!(err.contains("read config file"), "{err}");

        // Default config discovery still succeeds when dcrtimed.conf is absent.
        let default_args: Vec<String> = vec![
            "-A",
            dir.path().to_str().unwrap(),
            "--storehost",
            "127.0.0.1:49152",
            "--storecert",
            store_cert.to_str().unwrap(),
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        assert!(Config::load(&default_args).is_ok());
    }
}
