// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust HTTPS daemon supporting both Store mode (local `redb` database +
//! external gRPC or embedded `dcr-purse` wallet) and public Proxy mode.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use dcroxide_chainhash::Hash;
use dcrtime_api::{ErrorReply, decode_sha256_hex, encode_hex_lower, is_valid_sha256_hex, v1, v2};
use dcrtime_merkle::Digest;
use dcrtime_net::cert::gen_cert_pair;
use dcrtime_net::http_client::AsyncHttpClient;
use dcrtime_net::tls::{build_https_server_tls_config, build_pinned_client_tls_config};
use dcrtimed_store::redb_store::{RedbBackend, RedbBackendConfig, next_hourly_flush_delay};
use dcrtimed_store::{
    Backend, ERROR_EXISTS, ERROR_NOT_ALLOWED, ERROR_NOT_FOUND, ERROR_OK, GetResult, StoreError,
    TimestampResult,
};
use dcrtimed_wallet::embedded::{EmbeddedPurseWallet, EmbeddedSyncMode, EmbeddedWalletConfig};
use dcrtimed_wallet::grpc::{GrpcAnchorWallet, GrpcWalletConfig};
use dcrtimed_wallet::{AnchorWallet, DEFAULT_WALLET_MIN_CONF};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::net::TcpListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::config::{Config, ServerLimits};
use crate::logging::{Level, Logger, Subsystem};

const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_IN_FLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 16;
const MAX_API_TOKEN_BYTES: usize = 4096;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const GRACEFUL_CONN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

struct ActiveRequestGuard {
    active: Arc<AtomicUsize>,
    activity: Arc<Notify>,
}

impl ActiveRequestGuard {
    fn new(active: Arc<AtomicUsize>, activity: Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        activity.notify_one();
        Self { active, activity }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        self.activity.notify_one();
    }
}

/// Resolves once a connection has had zero active requests continuously for
/// `idle_timeout`.
async fn wait_until_idle_timeout(
    active: Arc<AtomicUsize>,
    activity: Arc<Notify>,
    idle_timeout: Duration,
) {
    loop {
        while active.load(Ordering::Acquire) > 0 {
            activity.notified().await;
        }
        // Register interest before re-checking `active` so a concurrent
        // request start cannot miss the wakeup.
        let notified = activity.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if active.load(Ordering::Acquire) > 0 {
            continue;
        }
        tokio::select! {
            () = &mut notified => {}
            () = tokio::time::sleep(idle_timeout) => {
                if active.load(Ordering::Acquire) == 0 {
                    return;
                }
            }
        }
    }
}

enum ServerMode {
    Store {
        backend: Arc<dyn Backend>,
        api_tokens: Vec<String>,
    },
    Proxy {
        store_host: String,
        client: AsyncHttpClient,
    },
}

struct AppState {
    api_versions: Vec<u32>,
    mode: ServerMode,
    limits: ServerLimits,
    in_flight_requests: Arc<Semaphore>,
    body_bytes_semaphore: Arc<Semaphore>,
    logger: Arc<Logger>,
}

impl AppState {
    fn api_enabled(&self, version: u32) -> bool {
        self.api_versions.contains(&version)
    }
}

/// Running `dcrtimed` HTTPS server instance (Store or Proxy mode).
pub struct DcrtimedServer {
    addrs: Vec<SocketAddr>,
    backend: Option<Arc<dyn Backend>>,
    shutdown_tx: watch::Sender<bool>,
    conn_semaphore: Arc<Semaphore>,
    max_connections: usize,
    tasks: Vec<JoinHandle<()>>,
    logger: Arc<Logger>,
}

impl DcrtimedServer {
    /// Starts `dcrtimed` using `cfg`, optionally injecting a pre-built
    /// [`Backend`] (used by tests and library callers).
    ///
    /// # Errors
    ///
    /// Returns an error if TLS setup, wallet initialization, database open, or
    /// listener binding fails.
    pub async fn start(
        cfg: Config,
        logger: Arc<Logger>,
        custom_backend: Option<Arc<dyn Backend>>,
    ) -> Result<Self, String> {
        ensure_https_cert_pair(&cfg, &logger)?;

        let cert_pem = fs::read(&cfg.https_cert)
            .map_err(|err| format!("read HTTPS certificate {}: {err}", cfg.https_cert.display()))?;
        let key_pem = fs::read(&cfg.https_key)
            .map_err(|err| format!("read HTTPS key {}: {err}", cfg.https_key.display()))?;
        let server_tls = build_https_server_tls_config(&cert_pem, &key_pem)?;
        let acceptor = TlsAcceptor::from(server_tls);

        let (mode, backend_opt) = if let Some(ref store_host) = cfg.store_host {
            let store_cert_path = cfg
                .store_cert
                .as_ref()
                .ok_or_else(|| "--storecert is required in proxy mode".to_string())?;
            let store_cert_pem = fs::read(store_cert_path).map_err(|err| {
                format!(
                    "read store certificate {}: {err}",
                    store_cert_path.display()
                )
            })?;
            let client_tls = build_pinned_client_tls_config(&store_cert_pem, None, Vec::new())?;
            let client = AsyncHttpClient::with_tls_config(client_tls);
            logger.info(
                Subsystem::Dcrt,
                &format!("Operating in proxy mode -> https://{store_host}"),
            );
            (
                ServerMode::Proxy {
                    store_host: store_host.clone(),
                    client,
                },
                None,
            )
        } else {
            let backend = match custom_backend {
                Some(b) => b,
                None => {
                    let cfg_clone = cfg.clone();
                    let log_clone = Arc::clone(&logger);
                    tokio::task::spawn_blocking(move || build_store_backend(&cfg_clone, &log_clone))
                        .await
                        .map_err(|err| format!("store backend init task failed: {err}"))??
                }
            };
            logger.info(
                Subsystem::Dcrt,
                &format!(
                    "Operating in store mode (data dir: {}, collections: {}, confirmations: {})",
                    cfg.data_dir.display(),
                    cfg.enable_collections,
                    cfg.confirmations
                ),
            );
            (
                ServerMode::Store {
                    backend: Arc::clone(&backend),
                    api_tokens: cfg.api_tokens.clone(),
                },
                Some(backend),
            )
        };

        let mut listeners = Vec::with_capacity(cfg.listeners.len());
        let mut addrs = Vec::with_capacity(cfg.listeners.len());
        for addr_str in &cfg.listeners {
            let listener = TcpListener::bind(addr_str)
                .await
                .map_err(|err| format!("listen on {addr_str}: {err}"))?;
            let local = listener
                .local_addr()
                .map_err(|err| format!("local_addr on {addr_str}: {err}"))?;
            logger.info(Subsystem::Dcrt, &format!("Listening on https://{local}"));
            addrs.push(local);
            listeners.push(listener);
        }

        let max_conns = cfg.server_limits.max_connections.max(1);
        let body_budget = max_conns
            .saturating_mul(MAX_REQUEST_BODY_BYTES)
            .min(MAX_IN_FLIGHT_BODY_BYTES);
        let state = Arc::new(AppState {
            api_versions: cfg.api_versions.clone(),
            mode,
            limits: cfg.server_limits.clone(),
            in_flight_requests: Arc::new(Semaphore::new(max_conns)),
            body_bytes_semaphore: Arc::new(Semaphore::new(body_budget)),
            logger: Arc::clone(&logger),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let conn_semaphore = Arc::new(Semaphore::new(max_conns));
        let mut tasks = Vec::new();

        for listener in listeners {
            let acc = acceptor.clone();
            let st = Arc::clone(&state);
            let sem = Arc::clone(&conn_semaphore);
            let mut rx = shutdown_rx.clone();
            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, peer_addr)) => {
                                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                        if st.logger.is_enabled(Subsystem::Dcrt, Level::Debug) {
                                            st.logger.debug(
                                                Subsystem::Dcrt,
                                                &format!("Connection limit reached; closing {peer_addr}"),
                                            );
                                        }
                                        drop(stream);
                                        continue;
                                    };
                                    let _ = stream.set_nodelay(true);
                                    let acc_conn = acc.clone();
                                    let st_conn = Arc::clone(&st);
                                    let mut conn_rx = rx.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        if *conn_rx.borrow() {
                                            return;
                                        }
                                        let tls_res = tokio::select! {
                                            changed = conn_rx.changed() => {
                                                if changed.is_err() || *conn_rx.borrow() {
                                                    return;
                                                }
                                                return;
                                            }
                                            res = tokio::time::timeout(
                                                st_conn.limits.tls_handshake_timeout,
                                                acc_conn.accept(stream),
                                            ) => res,
                                        };
                                        let tls_stream = match tls_res {
                                            Ok(Ok(s)) => s,
                                            Ok(Err(err)) => {
                                                if st_conn.logger.is_enabled(Subsystem::Dcrt, Level::Debug) {
                                                    st_conn.logger.debug(
                                                        Subsystem::Dcrt,
                                                        &format!("TLS accept from {peer_addr}: {err}"),
                                                    );
                                                }
                                                return;
                                            }
                                            Err(_) => {
                                                if st_conn.logger.is_enabled(Subsystem::Dcrt, Level::Debug) {
                                                    st_conn.logger.debug(
                                                        Subsystem::Dcrt,
                                                        &format!("TLS handshake timeout from {peer_addr}"),
                                                    );
                                                }
                                                return;
                                            }
                                        };
                                        let io = TokioIo::new(tls_stream);
                                        let st_svc = Arc::clone(&st_conn);
                                        let active_requests = Arc::new(AtomicUsize::new(0));
                                        let activity = Arc::new(Notify::new());
                                        let active_svc = Arc::clone(&active_requests);
                                        let activity_svc = Arc::clone(&activity);
                                        let svc = service_fn(move |req: Request<Incoming>| {
                                            let st_req = Arc::clone(&st_svc);
                                            let _guard = ActiveRequestGuard::new(
                                                Arc::clone(&active_svc),
                                                Arc::clone(&activity_svc),
                                            );
                                            async move {
                                                let _guard = _guard;
                                                let resp = handle_request(st_req, peer_addr, req).await;
                                                Ok::<_, Infallible>(resp)
                                            }
                                        });
                                        let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                                        builder
                                            .http1()
                                            .timer(TokioTimer::new())
                                            .header_read_timeout(Some(st_conn.limits.header_read_timeout));
                                        builder
                                            .http2()
                                            .timer(TokioTimer::new())
                                            .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
                                            .keep_alive_interval(Some(st_conn.limits.header_read_timeout))
                                            .keep_alive_timeout(st_conn.limits.tls_handshake_timeout);

                                        let conn = builder.serve_connection(io, svc);
                                        tokio::pin!(conn);
                                        if *conn_rx.borrow() {
                                            conn.as_mut().graceful_shutdown();
                                            let _ = tokio::time::timeout(
                                                GRACEFUL_CONN_DRAIN_TIMEOUT,
                                                conn,
                                            )
                                            .await;
                                            return;
                                        }
                                        tokio::select! {
                                            res = conn.as_mut() => {
                                                if let Err(err) = res
                                                    && st_conn.logger.is_enabled(Subsystem::Dcrt, Level::Debug)
                                                {
                                                    st_conn.logger.debug(
                                                        Subsystem::Dcrt,
                                                        &format!("HTTP connection error from {peer_addr}: {err}"),
                                                    );
                                                }
                                            }
                                            () = wait_until_idle_timeout(
                                                Arc::clone(&active_requests),
                                                Arc::clone(&activity),
                                                st_conn.limits.header_read_timeout,
                                            ) => {
                                                if st_conn.logger.is_enabled(Subsystem::Dcrt, Level::Debug) {
                                                    st_conn.logger.debug(
                                                        Subsystem::Dcrt,
                                                        &format!("Idle HTTP connection timeout from {peer_addr}"),
                                                    );
                                                }
                                                conn.as_mut().graceful_shutdown();
                                                let drain = st_conn
                                                    .limits
                                                    .tls_handshake_timeout
                                                    .min(GRACEFUL_CONN_DRAIN_TIMEOUT);
                                                let _ = tokio::time::timeout(drain, conn).await;
                                            }
                                            _ = conn_rx.changed() => {
                                                if *conn_rx.borrow() {
                                                    conn.as_mut().graceful_shutdown();
                                                    let _ = tokio::time::timeout(
                                                        GRACEFUL_CONN_DRAIN_TIMEOUT,
                                                        conn,
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                    });
                                }
                                Err(err) => {
                                    st.logger.warn(
                                        Subsystem::Dcrt,
                                        &format!("TCP accept error: {err}"),
                                    );
                                    tokio::select! {
                                        changed = rx.changed() => {
                                            if changed.is_err() || *rx.borrow() {
                                                break;
                                            }
                                        }
                                        () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                                    }
                                }
                            }
                        }
                    }
                }
            });
            tasks.push(handle);
        }

        // Background hourly flusher in Store mode.
        if let Some(ref backend) = backend_opt {
            let flush_backend = Arc::clone(backend);
            let flush_logger = Arc::clone(&logger);
            let flush_interval = cfg.flush_interval_secs;
            let mut rx = shutdown_rx.clone();
            let flusher = tokio::spawn(async move {
                loop {
                    let delay = match flush_interval {
                        Some(secs) => Duration::from_secs(secs),
                        None => next_hourly_flush_delay(SystemTime::now()),
                    };
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(delay) => {
                            let b = Arc::clone(&flush_backend);
                            let log = Arc::clone(&flush_logger);
                            let _ = tokio::task::spawn_blocking(move || {
                                match b.do_flush() {
                                    Ok(n) if n > 0 => {
                                        log.info(
                                            Subsystem::Fsbe,
                                            &format!("Flushed {n} collection(s)"),
                                        );
                                    }
                                    Ok(_) => {}
                                    Err(err) => {
                                        log.error(
                                            Subsystem::Fsbe,
                                            &format!("Scheduled flush failed: {err}"),
                                        );
                                    }
                                }
                            })
                            .await;
                        }
                    }
                }
            });
            tasks.push(flusher);
        }

        Ok(Self {
            addrs,
            backend: backend_opt,
            shutdown_tx,
            conn_semaphore,
            max_connections: max_conns,
            tasks,
            logger,
        })
    }

    /// Returns the bound listener socket addresses.
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Returns the Store backend if operating in Store mode.
    #[must_use]
    pub fn backend(&self) -> Option<&Arc<dyn Backend>> {
        self.backend.as_ref()
    }

    /// Gracefully stops listeners and background flusher, closes the backend
    /// (and wallet), and flushes the log rotator.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        let drain_timeout = GRACEFUL_CONN_DRAIN_TIMEOUT.saturating_add(Duration::from_millis(250));
        let max_permits = u32::try_from(self.max_connections).unwrap_or(u32::MAX);
        let _ = tokio::time::timeout(drain_timeout, self.conn_semaphore.acquire_many(max_permits))
            .await;
        if let Some(backend) = self.backend {
            let _ = tokio::task::spawn_blocking(move || backend.close()).await;
        }
        self.logger.info(Subsystem::Dcrt, "Shutdown complete");
        self.logger.close_rotator();
    }
}

fn ensure_https_cert_pair(cfg: &Config, logger: &Logger) -> Result<(), String> {
    let cert_exists = cfg.https_cert.exists();
    let key_exists = cfg.https_key.exists();
    if cert_exists != key_exists {
        return Err(format!(
            "HTTPS cert ({}) and key ({}) must either both exist or both be absent",
            cfg.https_cert.display(),
            cfg.https_key.display()
        ));
    }
    if !cert_exists && !key_exists {
        logger.info(
            Subsystem::Dcrt,
            &format!(
                "Generating self-signed P-521 HTTPS TLS keypair at {}",
                cfg.https_cert.display()
            ),
        );
        let extra = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        gen_cert_pair(
            "dcrtimed autogenerated cert",
            &cfg.https_cert,
            &cfg.https_key,
            &extra,
        )?;
    }
    Ok(())
}

fn build_store_backend(cfg: &Config, logger: &Arc<Logger>) -> Result<Arc<dyn Backend>, String> {
    let wallet: Arc<dyn AnchorWallet> = if cfg.embedded_wallet {
        let sync_mode = if let Some(ref dcrd_host) = cfg.dcrd_host {
            let cert_path = cfg
                .dcrd_cert
                .as_ref()
                .ok_or_else(|| "--dcrdcert is required with --dcrdhost".to_string())?;
            let cert_pem = fs::read(cert_path)
                .map_err(|err| format!("read dcrd cert {}: {err}", cert_path.display()))?;
            logger.info(
                Subsystem::Dcrw,
                &format!(
                    "Opening embedded dcr-purse wallet ({}) with RPC sync -> {dcrd_host}",
                    cfg.wallet_dir.display()
                ),
            );
            EmbeddedSyncMode::Rpc {
                host: dcrd_host.clone(),
                default_port: cfg.network.default_dcrd_port().to_string(),
                user: cfg.dcrd_user.clone(),
                pass: cfg.dcrd_pass.clone(),
                cert_pem,
            }
        } else {
            logger.info(
                Subsystem::Dcrw,
                &format!(
                    "Opening embedded dcr-purse wallet ({}) with SPV sync",
                    cfg.wallet_dir.display()
                ),
            );
            EmbeddedSyncMode::Spv {
                persistent_peers: cfg.spv_connect.clone(),
            }
        };

        let wcfg = EmbeddedWalletConfig {
            params: cfg.network.chain_params(),
            wallet_dir: cfg.wallet_dir.clone(),
            passphrase: zeroize::Zeroizing::new(cfg.wallet_pass.as_bytes().to_vec()),
            account: cfg.wallet_account,
            min_confirmations: DEFAULT_WALLET_MIN_CONF,
            sync_mode,
        };
        Arc::new(EmbeddedPurseWallet::open(wcfg)?)
    } else {
        let host = cfg
            .wallet_host
            .clone()
            .ok_or_else(|| "--wallethost is required".to_string())?;
        let wallet_cert = cfg
            .wallet_cert
            .clone()
            .ok_or_else(|| "--walletcert is required".to_string())?;
        let client_cert = cfg
            .client_cert
            .clone()
            .ok_or_else(|| "--cert is required".to_string())?;
        let client_key = cfg
            .client_key
            .clone()
            .ok_or_else(|| "--key is required".to_string())?;
        let server_cert_pem = fs::read(&wallet_cert)
            .map_err(|err| format!("read wallet certificate {}: {err}", wallet_cert.display()))?;
        let client_cert_pem = fs::read(&client_cert)
            .map_err(|err| format!("read client certificate {}: {err}", client_cert.display()))?;
        let client_key_pem = fs::read(&client_key)
            .map_err(|err| format!("read client key {}: {err}", client_key.display()))?;
        logger.info(
            Subsystem::Dcrw,
            &format!("Connecting external gRPC wallet at {host}"),
        );
        let gcfg = GrpcWalletConfig {
            host,
            server_cert_pem,
            client_cert_pem,
            client_key_pem,
            passphrase: zeroize::Zeroizing::new(cfg.wallet_pass.as_bytes().to_vec()),
            account: cfg.wallet_account,
            min_confirmations: DEFAULT_WALLET_MIN_CONF,
        };
        Arc::new(GrpcAnchorWallet::connect(gcfg)?)
    };

    let info_logger = Arc::clone(logger);
    let err_logger = Arc::clone(logger);
    let store_cfg = RedbBackendConfig {
        enable_collections: cfg.enable_collections,
        confirmations: cfg.confirmations,
        max_digests: cfg.max_digests,
        wallet: Some(wallet),
        log_info: Some(Arc::new(move |msg| {
            info_logger.info(Subsystem::Fsbe, msg);
        })),
        log_error: Some(Arc::new(move |msg| {
            err_logger.error(Subsystem::Fsbe, msg);
        })),
        ..RedbBackendConfig::default()
    };

    let backend = RedbBackend::open(&cfg.data_dir, store_cfg)
        .map_err(|err| format!("open timestamp store: {err}"))?;
    Ok(Arc::new(backend))
}

enum BodyReadError {
    TooLarge,
    MemoryBudgetExceeded,
    ReadFailed,
}

async fn read_body_with_budget(
    mut body: Incoming,
    max_bytes: usize,
    budget: &Arc<Semaphore>,
) -> Result<(Bytes, Option<OwnedSemaphorePermit>), BodyReadError> {
    let mut buf = Vec::new();
    let mut held_permit: Option<OwnedSemaphorePermit> = None;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| BodyReadError::ReadFailed)?;
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            let next_len = buf
                .len()
                .checked_add(data.len())
                .ok_or(BodyReadError::TooLarge)?;
            if next_len > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            let chunk_permits = u32::try_from(data.len()).map_err(|_| BodyReadError::TooLarge)?;
            let permit = Arc::clone(budget)
                .try_acquire_many_owned(chunk_permits)
                .map_err(|_| BodyReadError::MemoryBudgetExceeded)?;
            match &mut held_permit {
                Some(existing) => existing.merge(permit),
                None => held_permit = Some(permit),
            }
            buf.extend_from_slice(&data);
        }
    }

    Ok((Bytes::from(buf), held_permit))
}

async fn handle_request(
    state: Arc<AppState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let path = parts.uri.path();
    let query = parts.uri.query().unwrap_or("");

    // CORS preflight
    if method == Method::OPTIONS {
        return add_cors(
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .expect("build OPTIONS response"),
        );
    }

    let Ok(_req_permit) = Arc::clone(&state.in_flight_requests).try_acquire_owned() else {
        return add_cors(json_error(StatusCode::SERVICE_UNAVAILABLE, "server busy"));
    };

    let (body_bytes, _body_permit) = match tokio::time::timeout(
        state.limits.body_read_timeout,
        read_body_with_budget(body, MAX_REQUEST_BODY_BYTES, &state.body_bytes_semaphore),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(BodyReadError::TooLarge)) => {
            return add_cors(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
        Ok(Err(BodyReadError::MemoryBudgetExceeded)) => {
            return add_cors(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server busy: request body buffer limit exceeded",
            ));
        }
        Ok(Err(BodyReadError::ReadFailed)) => {
            return add_cors(json_error(
                StatusCode::BAD_REQUEST,
                "failed to read request body",
            ));
        }
        Err(_) => {
            return add_cors(json_error(
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            ));
        }
    };

    if state.logger.is_enabled(Subsystem::Dcrt, Level::Debug) {
        state
            .logger
            .debug(Subsystem::Dcrt, &format!("{peer_addr} {method} {path}"));
    }

    let resp = route_request(
        &state,
        peer_addr,
        method,
        path,
        query,
        &parts.headers,
        body_bytes,
    )
    .await;

    add_cors(resp)
}

async fn route_request(
    state: &Arc<AppState>,
    peer_addr: SocketAddr,
    method: Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Full<Bytes>> {
    // Version discovery endpoint (GET /version)
    if path == v2::VERSION_ROUTE {
        if method != Method::GET {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let mut prefixes = Vec::with_capacity(state.api_versions.len());
        for &v in &state.api_versions {
            match v {
                1 => prefixes.push(v1::ROUTE_PREFIX.to_string()),
                2 => prefixes.push(v2::ROUTE_PREFIX.to_string()),
                _ => {}
            }
        }
        return json_ok(&v2::VersionReply {
            versions: state.api_versions.clone(),
            route_prefixes: prefixes,
        });
    }

    // Check API version gating
    if path.starts_with("/v1/") || path == "/v1" {
        if !state.api_enabled(1) {
            return json_error(StatusCode::NOT_FOUND, "API v1 is disabled");
        }
    } else if (path.starts_with("/v2/") || path == "/v2") && !state.api_enabled(2) {
        return json_error(StatusCode::NOT_FOUND, "API v2 is disabled");
    }

    match &state.mode {
        ServerMode::Proxy { store_host, client } => {
            let content_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let xff = headers
                .get("X-Forwarded-For")
                .and_then(|v| v.to_str().ok())
                .map(|existing| format!("{existing}, {}", peer_addr.ip()))
                .unwrap_or_else(|| peer_addr.ip().to_string());
            handle_proxy_request(
                store_host,
                client,
                method,
                path,
                query,
                content_type,
                &xff,
                body,
            )
            .await
        }
        ServerMode::Store {
            backend,
            api_tokens,
        } => {
            handle_store_request(
                Arc::clone(backend),
                api_tokens,
                &state.limits,
                method,
                path,
                query,
                body,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_request(
    store_host: &str,
    client: &AsyncHttpClient,
    method: Method,
    path: &str,
    query: &str,
    content_type: &str,
    xff: &str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let base = format!("https://{store_host}");

    // Validate known routes and apply clean URL-encoded forwarding for v2 form endpoints.
    match path {
        // API v1 routes
        v1::STATUS_ROUTE | v1::STATUS_ALT_ROUTE
        | v1::TIMESTAMP_ROUTE | "/v1/timestamp"
        | v1::VERIFY_ROUTE | "/v1/verify"
        | v1::WALLET_BALANCE_ROUTE
        | v1::LAST_ANCHOR_ROUTE
        // API v2 JSON/GET routes (NOTE: /v2/last-digests forwards to /v2/last-digests, fixing upstream bug #1)
        | v2::STATUS_ROUTE
        | v2::TIMESTAMP_BATCH_ROUTE
        | v2::VERIFY_BATCH_ROUTE
        | v2::WALLET_BALANCE_ROUTE
        | v2::LAST_ANCHOR_ROUTE
        | v2::LAST_DIGESTS_ROUTE => {
            let url = if query.is_empty() {
                format!("{base}{path}")
            } else {
                format!("{base}{path}?{query}")
            };
            let ct = if content_type.is_empty() {
                None
            } else {
                Some(content_type)
            };
            forward_upstream(client, method, &url, ct, xff, body).await
        }
        // API v2 single-digest form endpoints (Bug #2 fix: preserve method + URL-encode id/digest/timestamp)
        v2::TIMESTAMP_ROUTE => {
            if method != Method::GET && method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let pairs = match parse_form_params_keys(query, &body, &["id", "digest"]) {
                Ok(p) => p,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            };
            let mut forward_pairs: Vec<(&str, &str)> = Vec::new();
            if let Some(id) = v2::form_get(&pairs, "id") {
                forward_pairs.push(("id", id));
            }
            if let Some(digest) = v2::form_get(&pairs, "digest") {
                forward_pairs.push(("digest", digest));
            }
            let encoded = v2::encode_urlencoded_form(&forward_pairs);
            if method == Method::GET {
                let url = if encoded.is_empty() {
                    format!("{base}{path}")
                } else {
                    format!("{base}{path}?{encoded}")
                };
                forward_upstream(client, Method::GET, &url, None, xff, Bytes::new()).await
            } else {
                let url = format!("{base}{path}");
                forward_upstream(
                    client,
                    Method::POST,
                    &url,
                    Some("application/x-www-form-urlencoded"),
                    xff,
                    Bytes::from(encoded.into_bytes()),
                )
                .await
            }
        }
        v2::VERIFY_ROUTE => {
            if method != Method::GET && method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let pairs = match parse_form_params_keys(query, &body, &["id", "digest", "timestamp"]) {
                Ok(p) => p,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            };
            let mut forward_pairs: Vec<(&str, &str)> = Vec::new();
            if let Some(id) = v2::form_get(&pairs, "id") {
                forward_pairs.push(("id", id));
            }
            if let Some(digest) = v2::form_get(&pairs, "digest") {
                forward_pairs.push(("digest", digest));
            }
            if let Some(ts) = v2::form_get(&pairs, "timestamp") {
                forward_pairs.push(("timestamp", ts));
            }
            let encoded = v2::encode_urlencoded_form(&forward_pairs);
            if method == Method::GET {
                let url = if encoded.is_empty() {
                    format!("{base}{path}")
                } else {
                    format!("{base}{path}?{encoded}")
                };
                forward_upstream(client, Method::GET, &url, None, xff, Bytes::new()).await
            } else {
                let url = format!("{base}{path}");
                forward_upstream(
                    client,
                    Method::POST,
                    &url,
                    Some("application/x-www-form-urlencoded"),
                    xff,
                    Bytes::from(encoded.into_bytes()),
                )
                .await
            }
        }
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn forward_upstream(
    client: &AsyncHttpClient,
    method: Method,
    url: &str,
    content_type: Option<&str>,
    xff: &str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    match client
        .send(method, url, content_type, Some(xff), body)
        .await
    {
        Ok(up) => {
            let status = StatusCode::from_u16(up.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(status);
            if !up.content_type.is_empty() {
                builder = builder.header(header::CONTENT_TYPE, up.content_type);
            }
            builder
                .body(Full::new(Bytes::from(up.body)))
                .unwrap_or_else(|_| json_error(StatusCode::BAD_GATEWAY, "proxy build error"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, &format!("store error: {err}")),
    }
}

async fn handle_store_request(
    backend: Arc<dyn Backend>,
    api_tokens: &[String],
    limits: &ServerLimits,
    method: Method,
    path: &str,
    query: &str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    match path {
        // ---- API v1 ----
        v1::STATUS_ROUTE | v1::STATUS_ALT_ROUTE => {
            if method == Method::GET {
                return json_ok(&v1::StatusReply::default());
            }
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let st: v1::Status = if body.is_empty() {
                v1::Status::default()
            } else {
                match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(err) => {
                        return json_error(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid JSON: {err}"),
                        );
                    }
                }
            };
            json_ok(&v1::StatusReply { id: st.id })
        }
        v1::TIMESTAMP_ROUTE | "/v1/timestamp" => {
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let req: v1::Timestamp = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {err}"));
                }
            };
            if req.digests.len() > limits.max_batch_digests {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many digests in request (max {})",
                        limits.max_batch_digests
                    ),
                );
            }
            let (norm_hex, raw_digests) = match parse_and_dedup_digests(&req.digests) {
                Ok(v) => v,
                Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
            };
            let put_res = tokio::task::spawn_blocking(move || backend.put(&raw_digests)).await;
            match put_res {
                Ok(Ok((server_ts, results))) => {
                    let codes = results
                        .into_iter()
                        .map(|r| map_store_code_to_v1(r.error_code))
                        .collect();
                    json_ok_bounded(
                        &v1::TimestampReply {
                            id: req.id,
                            server_timestamp: server_ts,
                            digests: norm_hex,
                            results: codes,
                        },
                        limits.max_response_body_bytes,
                    )
                }
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v1::VERIFY_ROUTE | "/v1/verify" => {
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let req: v1::Verify = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {err}"));
                }
            };
            if req.digests.len() > limits.max_verify_digests {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many digests in request (max {})",
                        limits.max_verify_digests
                    ),
                );
            }
            if req.timestamps.len() > limits.max_verify_timestamps {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many timestamps in request (max {})",
                        limits.max_verify_timestamps
                    ),
                );
            }
            let raw_digests = match parse_digests_allow_dup(&req.digests) {
                Ok(v) => v,
                Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
            };
            let (unique_digests, digest_indices) = dedup_with_indices(&raw_digests);
            let (unique_timestamps, ts_indices) = dedup_with_indices(&req.timestamps);
            let res = tokio::task::spawn_blocking(move || -> Result<_, StoreError> {
                let d_res = if unique_digests.is_empty() {
                    Vec::new()
                } else {
                    backend.get(&unique_digests)?
                };
                let t_res = if unique_timestamps.is_empty() {
                    Vec::new()
                } else {
                    backend.get_timestamps(&unique_timestamps)?
                };
                Ok((d_res, t_res))
            })
            .await;

            match res {
                Ok(Ok((d_res, t_res))) => {
                    if estimated_verify_response_bytes(&d_res, &digest_indices, &t_res, &ts_indices)
                        > limits.max_response_body_bytes
                    {
                        return json_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "response exceeds maximum allowed size",
                        );
                    }
                    let unique_v1_d: Vec<v1::VerifyDigest> =
                        d_res.into_iter().map(to_v1_verify_digest).collect();
                    let unique_v1_t: Vec<v1::VerifyTimestamp> =
                        t_res.into_iter().map(to_v1_verify_timestamp).collect();
                    let digests = expand_from_indices(unique_v1_d, &digest_indices);
                    let timestamps = expand_from_indices(unique_v1_t, &ts_indices);
                    json_ok_bounded(
                        &v1::VerifyReply {
                            id: req.id,
                            digests,
                            timestamps,
                        },
                        limits.max_response_body_bytes,
                    )
                }
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v1::WALLET_BALANCE_ROUTE => {
            if method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            if !check_api_token(query, api_tokens) {
                return unauthorized_token_response();
            }
            let res = tokio::task::spawn_blocking(move || backend.get_balance()).await;
            match res {
                Ok(Ok(bal)) => json_ok(&v1::WalletBalanceReply {
                    total: bal.total,
                    spendable: bal.spendable,
                    unconfirmed: bal.unconfirmed,
                }),
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v1::LAST_ANCHOR_ROUTE => {
            if method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let res = tokio::task::spawn_blocking(move || backend.last_anchor()).await;
            match res {
                Ok(Ok(last)) => json_ok(&v1::LastAnchorReply {
                    chain_timestamp: last.chain_timestamp,
                    transaction: hash_to_string_or_empty(last.tx),
                    block_hash: last.block_hash,
                    block_height: last.block_height,
                }),
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }

        // ---- API v2 ----
        v2::STATUS_ROUTE => {
            let id = if method == Method::GET {
                let pairs = match v2::parse_urlencoded_form_keys(
                    query,
                    &["id"],
                    v2::DEFAULT_MAX_FORM_PAIRS,
                    v2::DEFAULT_MAX_FORM_DECODED_BYTES,
                ) {
                    Ok(p) => p,
                    Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
                };
                v2::form_get(&pairs, "id").unwrap_or("").to_string()
            } else if method == Method::POST {
                if body.is_empty() {
                    String::new()
                } else {
                    match serde_json::from_slice::<v2::Status>(&body) {
                        Ok(s) => s.id,
                        Err(err) => {
                            return json_error(
                                StatusCode::BAD_REQUEST,
                                &format!("invalid JSON: {err}"),
                            );
                        }
                    }
                }
            } else {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            };
            json_ok(&v2::StatusReply { id })
        }
        v2::TIMESTAMP_ROUTE => {
            if method != Method::POST && method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let pairs = match parse_form_params_keys(query, &body, &["id", "digest"]) {
                Ok(p) => p,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            };
            let id = v2::form_get(&pairs, "id").unwrap_or("").to_string();
            let digest_hex = v2::form_get(&pairs, "digest").unwrap_or("").trim();
            if !is_valid_sha256_hex(digest_hex) {
                return json_error(StatusCode::BAD_REQUEST, "invalid digest");
            }
            let digest = match decode_sha256_hex(digest_hex) {
                Ok(d) => d,
                Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid digest"),
            };
            let norm = encode_hex_lower(&digest);
            let put_res = tokio::task::spawn_blocking(move || backend.put(&[digest])).await;
            match put_res {
                Ok(Ok((server_ts, results))) => {
                    let code = results
                        .first()
                        .map(|r| map_store_code_to_v2(r.error_code))
                        .unwrap_or(v2::RESULT_INVALID);
                    json_ok(&v2::TimestampReply {
                        id,
                        server_timestamp: server_ts,
                        digest: norm,
                        result: code,
                    })
                }
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v2::TIMESTAMP_BATCH_ROUTE => {
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let req: v2::TimestampBatch = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {err}"));
                }
            };
            if req.digests.len() > limits.max_batch_digests {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many digests in request (max {})",
                        limits.max_batch_digests
                    ),
                );
            }
            let (norm_hex, raw_digests) = match parse_and_dedup_digests(&req.digests) {
                Ok(v) => v,
                Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
            };
            let put_res = tokio::task::spawn_blocking(move || backend.put(&raw_digests)).await;
            match put_res {
                Ok(Ok((server_ts, results))) => {
                    let codes = results
                        .into_iter()
                        .map(|r| map_store_code_to_v2(r.error_code))
                        .collect();
                    json_ok_bounded(
                        &v2::TimestampBatchReply {
                            id: req.id,
                            server_timestamp: server_ts,
                            digests: norm_hex,
                            results: codes,
                        },
                        limits.max_response_body_bytes,
                    )
                }
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v2::VERIFY_ROUTE => {
            if method != Method::POST && method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let pairs = match parse_form_params_keys(query, &body, &["id", "digest", "timestamp"]) {
                Ok(p) => p,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
            };
            let id = v2::form_get(&pairs, "id").unwrap_or("").to_string();
            let digest_opt = v2::form_get(&pairs, "digest")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let ts_opt = v2::form_get(&pairs, "timestamp")
                .map(str::trim)
                .filter(|s| !s.is_empty());

            match (digest_opt, ts_opt) {
                (Some(d_hex), None) => {
                    let Ok(d) = decode_sha256_hex(d_hex) else {
                        return json_error(StatusCode::BAD_REQUEST, "invalid digest");
                    };
                    let res = tokio::task::spawn_blocking(move || backend.get(&[d])).await;
                    match res {
                        Ok(Ok(mut list)) => {
                            let vd = list.pop().map(to_v2_verify_digest).unwrap_or_default();
                            json_ok_bounded(
                                &v2::VerifyReply {
                                    id,
                                    digest: vd,
                                    timestamp: v2::VerifyTimestamp::default(),
                                },
                                limits.max_response_body_bytes,
                            )
                        }
                        Ok(Err(err)) => store_err_response(err),
                        Err(err) => json_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("backend task failed: {err}"),
                        ),
                    }
                }
                (None, Some(ts_str)) => {
                    let Ok(ts) = ts_str.parse::<i64>() else {
                        return json_error(StatusCode::BAD_REQUEST, "invalid timestamp");
                    };
                    let res =
                        tokio::task::spawn_blocking(move || backend.get_timestamps(&[ts])).await;
                    match res {
                        Ok(Ok(mut list)) => {
                            if let Some(first) = list.first()
                                && first.digests.len().saturating_mul(67)
                                    > limits.max_response_body_bytes
                            {
                                return json_error(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "response exceeds maximum allowed size",
                                );
                            }
                            let vt = list.pop().map(to_v2_verify_timestamp).unwrap_or_default();
                            json_ok_bounded(
                                &v2::VerifyReply {
                                    id,
                                    digest: v2::VerifyDigest::default(),
                                    timestamp: vt,
                                },
                                limits.max_response_body_bytes,
                            )
                        }
                        Ok(Err(err)) => store_err_response(err),
                        Err(err) => json_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("backend task failed: {err}"),
                        ),
                    }
                }
                (Some(_), Some(_)) => json_error(
                    StatusCode::BAD_REQUEST,
                    "cannot specify both digest and timestamp",
                ),
                (None, None) => json_error(
                    StatusCode::BAD_REQUEST,
                    "either digest or timestamp must be provided",
                ),
            }
        }
        v2::VERIFY_BATCH_ROUTE => {
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let req: v2::VerifyBatch = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {err}"));
                }
            };
            if req.digests.len() > limits.max_verify_digests {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many digests in request (max {})",
                        limits.max_verify_digests
                    ),
                );
            }
            if req.timestamps.len() > limits.max_verify_timestamps {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "too many timestamps in request (max {})",
                        limits.max_verify_timestamps
                    ),
                );
            }
            let raw_digests = match parse_digests_allow_dup(&req.digests) {
                Ok(v) => v,
                Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
            };
            let (unique_digests, digest_indices) = dedup_with_indices(&raw_digests);
            let (unique_timestamps, ts_indices) = dedup_with_indices(&req.timestamps);
            let res = tokio::task::spawn_blocking(move || -> Result<_, StoreError> {
                let d_res = if unique_digests.is_empty() {
                    Vec::new()
                } else {
                    backend.get(&unique_digests)?
                };
                let t_res = if unique_timestamps.is_empty() {
                    Vec::new()
                } else {
                    backend.get_timestamps(&unique_timestamps)?
                };
                Ok((d_res, t_res))
            })
            .await;

            match res {
                Ok(Ok((d_res, t_res))) => {
                    if estimated_verify_response_bytes(&d_res, &digest_indices, &t_res, &ts_indices)
                        > limits.max_response_body_bytes
                    {
                        return json_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "response exceeds maximum allowed size",
                        );
                    }
                    let unique_v2_d: Vec<v2::VerifyDigest> =
                        d_res.into_iter().map(to_v2_verify_digest).collect();
                    let unique_v2_t: Vec<v2::VerifyTimestamp> =
                        t_res.into_iter().map(to_v2_verify_timestamp).collect();
                    let digests = expand_from_indices(unique_v2_d, &digest_indices);
                    let timestamps = expand_from_indices(unique_v2_t, &ts_indices);
                    json_ok_bounded(
                        &v2::VerifyBatchReply {
                            id: req.id,
                            digests,
                            timestamps,
                        },
                        limits.max_response_body_bytes,
                    )
                }
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v2::WALLET_BALANCE_ROUTE => {
            if method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            if !check_api_token(query, api_tokens) {
                return unauthorized_token_response();
            }
            let res = tokio::task::spawn_blocking(move || backend.get_balance()).await;
            match res {
                Ok(Ok(bal)) => json_ok(&v2::WalletBalanceReply {
                    total: bal.total,
                    spendable: bal.spendable,
                    unconfirmed: bal.unconfirmed,
                }),
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v2::LAST_ANCHOR_ROUTE => {
            if method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            let res = tokio::task::spawn_blocking(move || backend.last_anchor()).await;
            match res {
                Ok(Ok(last)) => json_ok(&v2::LastAnchorReply {
                    chain_timestamp: last.chain_timestamp,
                    transaction: hash_to_string_or_empty(last.tx),
                    block_hash: last.block_hash,
                    block_height: last.block_height,
                }),
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        v2::LAST_DIGESTS_ROUTE => {
            let n = if method == Method::POST {
                match serde_json::from_slice::<v2::LastDigests>(&body) {
                    Ok(ld) => ld.n,
                    Err(err) => {
                        return json_error(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid JSON: {err}"),
                        );
                    }
                }
            } else if method == Method::GET {
                let pairs = match v2::parse_urlencoded_form_keys(
                    query,
                    &["number", "n"],
                    v2::DEFAULT_MAX_FORM_PAIRS,
                    v2::DEFAULT_MAX_FORM_DECODED_BYTES,
                ) {
                    Ok(p) => p,
                    Err(err) => return json_error(StatusCode::BAD_REQUEST, &err.to_string()),
                };
                match v2::form_get(&pairs, "number").or_else(|| v2::form_get(&pairs, "n")) {
                    Some(s) => match s.parse::<i32>() {
                        Ok(v) => v,
                        Err(_) => {
                            return json_error(StatusCode::BAD_REQUEST, "invalid number");
                        }
                    },
                    None => 10,
                }
            } else {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            };

            let res = tokio::task::spawn_blocking(move || backend.last_digests(n)).await;
            match res {
                Ok(Ok(list)) => json_ok_bounded(
                    &v2::LastDigestsReply {
                        digests: list.into_iter().map(to_v2_verify_digest).collect(),
                    },
                    limits.max_response_body_bytes,
                ),
                Ok(Err(err)) => store_err_response(err),
                Err(err) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("backend task failed: {err}"),
                ),
            }
        }
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

fn parse_form_params_keys(
    query: &str,
    body: &[u8],
    allowed_keys: &[&str],
) -> Result<Vec<(String, String)>, v2::FormError> {
    let mut pairs = v2::parse_urlencoded_form_keys(
        query,
        allowed_keys,
        v2::DEFAULT_MAX_FORM_PAIRS,
        v2::DEFAULT_MAX_FORM_DECODED_BYTES,
    )?;
    if !body.is_empty()
        && let Ok(s) = std::str::from_utf8(body)
    {
        let used_bytes: usize = pairs
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let remaining_bytes = v2::DEFAULT_MAX_FORM_DECODED_BYTES.saturating_sub(used_bytes);
        let body_pairs = v2::parse_urlencoded_form_keys(
            s,
            allowed_keys,
            v2::DEFAULT_MAX_FORM_PAIRS,
            remaining_bytes,
        )?;
        for (k, v) in body_pairs {
            if !pairs.iter().any(|(ek, _)| ek == &k) {
                pairs.push((k, v));
            }
        }
    }
    Ok(pairs)
}

fn dedup_with_indices<T: Copy + Eq + std::hash::Hash>(items: &[T]) -> (Vec<T>, Vec<usize>) {
    let mut unique = Vec::with_capacity(items.len());
    let mut seen: HashMap<T, usize> = HashMap::with_capacity(items.len());
    let mut indices = Vec::with_capacity(items.len());
    for &item in items {
        if let Some(&idx) = seen.get(&item) {
            indices.push(idx);
        } else {
            let idx = unique.len();
            seen.insert(item, idx);
            unique.push(item);
            indices.push(idx);
        }
    }
    (unique, indices)
}

fn expand_from_indices<T: Clone>(unique: Vec<T>, indices: &[usize]) -> Vec<T> {
    if unique.len() == indices.len() {
        return unique;
    }
    let mut out = Vec::with_capacity(indices.len());
    for &idx in indices {
        out.push(unique[idx].clone());
    }
    out
}

fn estimated_verify_response_bytes(
    d_res: &[GetResult],
    digest_indices: &[usize],
    t_res: &[TimestampResult],
    ts_indices: &[usize],
) -> usize {
    let mut total = 64usize;
    for &idx in digest_indices {
        let hashes = d_res[idx].merkle_path.hashes.len();
        let entry_est = 220usize.saturating_add(hashes.saturating_mul(96));
        total = total.saturating_add(entry_est);
    }
    for &idx in ts_indices {
        let digests = t_res[idx].digests.len();
        let entry_est = 220usize.saturating_add(digests.saturating_mul(67));
        total = total.saturating_add(entry_est);
    }
    total
}

fn parse_and_dedup_digests(digests: &[String]) -> Result<(Vec<String>, Vec<Digest>), String> {
    if digests.is_empty() {
        return Err("no digests provided".to_string());
    }
    let mut seen = HashSet::with_capacity(digests.len());
    let mut hex_out = Vec::with_capacity(digests.len());
    let mut raw_out = Vec::with_capacity(digests.len());
    for d in digests {
        let raw = decode_sha256_hex(d.trim()).map_err(|_| format!("invalid digest: {d}"))?;
        if !seen.insert(raw) {
            return Err(format!("duplicate digest in request: {d}"));
        }
        hex_out.push(encode_hex_lower(&raw));
        raw_out.push(raw);
    }
    Ok((hex_out, raw_out))
}

fn parse_digests_allow_dup(digests: &[String]) -> Result<Vec<Digest>, String> {
    let mut raw_out = Vec::with_capacity(digests.len());
    for d in digests {
        let raw = decode_sha256_hex(d.trim()).map_err(|_| format!("invalid digest: {d}"))?;
        raw_out.push(raw);
    }
    Ok(raw_out)
}

fn map_store_code_to_v1(code: u32) -> i32 {
    match code {
        ERROR_OK => v1::RESULT_OK,
        ERROR_EXISTS => v1::RESULT_EXISTS_ERROR,
        ERROR_NOT_FOUND => v1::RESULT_DOESNT_EXIST_ERROR,
        ERROR_NOT_ALLOWED => v1::RESULT_DISABLED,
        _ => v1::RESULT_DOESNT_EXIST_ERROR,
    }
}

fn map_store_code_to_v2(code: u32) -> i32 {
    match code {
        ERROR_OK => v2::RESULT_OK,
        ERROR_EXISTS => v2::RESULT_EXISTS_ERROR,
        ERROR_NOT_FOUND => v2::RESULT_DOESNT_EXIST_ERROR,
        ERROR_NOT_ALLOWED => v2::RESULT_DISABLED,
        _ => v2::RESULT_INVALID,
    }
}

fn to_v1_verify_digest(r: GetResult) -> v1::VerifyDigest {
    let chain_information = if r.error_code == ERROR_OK {
        v1::ChainInformation {
            chain_timestamp: r.anchored_timestamp,
            transaction: r.tx.to_string(),
            merkle_root: encode_hex_lower(&r.merkle_root),
            merkle_path: r.merkle_path,
        }
    } else {
        v1::ChainInformation::default()
    };
    v1::VerifyDigest {
        digest: encode_hex_lower(&r.digest),
        server_timestamp: r.timestamp,
        result: map_store_code_to_v1(r.error_code),
        chain_information,
    }
}

fn to_v1_verify_timestamp(r: TimestampResult) -> v1::VerifyTimestamp {
    let collection_information = if r.error_code == ERROR_OK {
        v1::CollectionInformation {
            chain_timestamp: r.anchored_timestamp,
            transaction: r.tx.to_string(),
            merkle_root: encode_hex_lower(&r.merkle_root),
            digests: r.digests.iter().map(|d| encode_hex_lower(d)).collect(),
        }
    } else {
        v1::CollectionInformation::default()
    };
    v1::VerifyTimestamp {
        server_timestamp: r.timestamp,
        result: map_store_code_to_v1(r.error_code),
        collection_information,
    }
}

fn to_v2_verify_digest(r: GetResult) -> v2::VerifyDigest {
    let chain_information = if r.error_code == ERROR_OK {
        v2::ChainInformation {
            chain_timestamp: r.anchored_timestamp,
            confirmations: r.confirmations,
            min_confirmations: r.min_confirmations,
            transaction: r.tx.to_string(),
            merkle_root: encode_hex_lower(&r.merkle_root),
            merkle_path: r.merkle_path,
        }
    } else {
        v2::ChainInformation::default()
    };
    v2::VerifyDigest {
        digest: encode_hex_lower(&r.digest),
        server_timestamp: r.timestamp,
        flush_timestamp: r.flush_timestamp,
        result: map_store_code_to_v2(r.error_code),
        chain_information,
    }
}

fn to_v2_verify_timestamp(r: TimestampResult) -> v2::VerifyTimestamp {
    let collection_information = if r.error_code == ERROR_OK {
        v2::CollectionInformation {
            chain_timestamp: r.anchored_timestamp,
            confirmations: r.confirmations,
            min_confirmations: r.min_confirmations,
            transaction: r.tx.to_string(),
            merkle_root: encode_hex_lower(&r.merkle_root),
            digests: r.digests.iter().map(|d| encode_hex_lower(d)).collect(),
        }
    } else {
        v2::CollectionInformation::default()
    };
    v2::VerifyTimestamp {
        server_timestamp: r.timestamp,
        flush_timestamp: r.flush_timestamp,
        result: map_store_code_to_v2(r.error_code),
        collection_information,
    }
}

fn hash_to_string_or_empty(h: Hash) -> String {
    if h == Hash::default() {
        String::new()
    } else {
        h.to_string()
    }
}

fn check_api_token(query: &str, valid_tokens: &[String]) -> bool {
    let Ok(pairs) = v2::parse_urlencoded_form_keys(
        query,
        &["apitoken"],
        v2::DEFAULT_MAX_FORM_PAIRS,
        MAX_API_TOKEN_BYTES,
    ) else {
        return false;
    };
    let Some(candidate) = v2::form_get(&pairs, "apitoken") else {
        return false;
    };
    let mut matched = false;
    for tok in valid_tokens {
        if constant_time_eq(candidate.as_bytes(), tok.as_bytes()) {
            matched = true;
        }
    }
    matched
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unauthorized_token_response() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(b"Invalid API token\n")))
        .expect("build 401 response")
}

fn store_err_response(err: StoreError) -> Response<Full<Bytes>> {
    match err {
        StoreError::TryAgainLater => json_error(StatusCode::SERVICE_UNAVAILABLE, &err.to_string()),
        StoreError::InvalidRequest(msg) => json_error(StatusCode::BAD_REQUEST, &msg),
        StoreError::Internal(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &msg),
    }
}

struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "response exceeds maximum allowed size",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_ok<T: serde::Serialize>(payload: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(payload) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Full::new(Bytes::from(bytes)))
            .expect("build JSON response"),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("serialize JSON: {err}"),
        ),
    }
}

fn json_ok_bounded<T: serde::Serialize>(payload: &T, max_bytes: usize) -> Response<Full<Bytes>> {
    let mut writer = BoundedWriter {
        buf: Vec::new(),
        limit: max_bytes,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, payload) {
        Ok(()) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Full::new(Bytes::from(writer.buf)))
            .expect("build JSON response"),
        Err(_) if writer.exceeded => json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "response exceeds maximum allowed size",
        ),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("serialize JSON: {err}"),
        ),
    }
}

fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ErrorReply {
        error: msg.to_string(),
    })
    .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .expect("build error response")
}

fn add_cors(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS, POST"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Network;
    use dcrtime_net::http_client::SyncHttpClient;
    use dcrtimed_wallet::{TxLookupResult, WalletBalance};
    use std::sync::atomic::{AtomicI64, Ordering};

    struct StubWallet;
    impl AnchorWallet for StubWallet {
        fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
            Ok(Hash(merkle_root))
        }
        fn lookup_tx(&self, _tx: Hash) -> Result<TxLookupResult, String> {
            Ok(TxLookupResult {
                block_hash: Hash([0x99u8; 32]),
                timestamp: 1_700_005_000,
                confirmations: 6,
                block_height: 100,
            })
        }
        fn get_balance(&self) -> Result<WalletBalance, String> {
            Ok(WalletBalance {
                total: 500_000_000,
                spendable: 400_000_000,
                unconfirmed: 100_000_000,
            })
        }
        fn close(&self) {}
    }

    fn test_config(
        dir: &std::path::Path,
        store_host: Option<String>,
        store_cert: Option<std::path::PathBuf>,
    ) -> Config {
        Config {
            app_data_dir: dir.to_path_buf(),
            config_file: dir.join("dcrtimed.conf"),
            data_dir: dir.join("data"),
            log_dir: dir.join("logs"),
            listeners: vec!["127.0.0.1:0".to_string()],
            https_cert: dir.join("https.cert"),
            https_key: dir.join("https.key"),
            network: Network::SimNet,
            debug_level: "info".to_string(),
            store_host,
            store_cert,
            wallet_host: None,
            wallet_cert: None,
            client_cert: None,
            client_key: None,
            embedded_wallet: false,
            wallet_dir: dir.join("wallet"),
            wallet_pass: zeroize::Zeroizing::new(String::new()),
            spv_connect: Vec::new(),
            dcrd_host: None,
            dcrd_user: String::new(),
            dcrd_pass: zeroize::Zeroizing::new(String::new()),
            dcrd_cert: None,
            wallet_account: 0,
            api_tokens: vec!["tok-123".to_string()],
            api_versions: vec![1, 2],
            confirmations: 6,
            enable_collections: true,
            max_digests: 20,
            flush_interval_secs: None,
            server_limits: ServerLimits::default(),
        }
    }

    #[tokio::test]
    async fn proxy_and_store_v1_v2_and_bug_fixes() {
        let store_dir = tempfile::tempdir().unwrap();
        let proxy_dir = tempfile::tempdir().unwrap();
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);

        let backend = Arc::new(
            RedbBackend::open(
                &store_dir.path().join("data"),
                RedbBackendConfig {
                    enable_collections: true,
                    confirmations: 6,
                    max_digests: 20,
                    wallet: Some(Arc::new(StubWallet)),
                    clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                    ..RedbBackendConfig::default()
                },
            )
            .unwrap(),
        );

        let store_cfg = test_config(store_dir.path(), None, None);
        let store_srv = DcrtimedServer::start(
            store_cfg,
            Logger::silent(),
            Some(Arc::clone(&backend) as Arc<dyn Backend>),
        )
        .await
        .expect("start store");
        let store_addr = store_srv.addrs()[0];

        let proxy_cfg = test_config(
            proxy_dir.path(),
            Some(store_addr.to_string()),
            Some(store_dir.path().join("https.cert")),
        );
        let proxy_srv = DcrtimedServer::start(proxy_cfg, Logger::silent(), None)
            .await
            .expect("start proxy");
        let proxy_addr = proxy_srv.addrs()[0];
        let proxy_ca = fs::read(proxy_dir.path().join("https.cert")).unwrap();

        let digest_hex = "ab".repeat(32);
        let d_clone = digest_hex.clone();
        let clk_for_test = Arc::clone(&clock_val);
        let backend_for_test = Arc::clone(&backend);

        tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&proxy_ca), false).unwrap();
            let base = format!("https://{proxy_addr}");

            // GET /version
            let ver = client.get(&format!("{base}/version")).unwrap();
            assert_eq!(ver.status, 200);
            let vr: v2::VersionReply = serde_json::from_slice(&ver.body).unwrap();
            assert_eq!(vr.versions, vec![1, 2]);

            // POST /v2/timestamp (single form with spaces in id — verifies Bug #2 fix)
            let form = v2::encode_urlencoded_form(&[("id", "my id & 1"), ("digest", &d_clone)]);
            let ts_resp = client
                .post_form(&format!("{base}/v2/timestamp"), form.as_bytes())
                .unwrap();
            assert_eq!(ts_resp.status, 200);
            let tsr: v2::TimestampReply = serde_json::from_slice(&ts_resp.body).unwrap();
            assert_eq!(tsr.id, "my id & 1");
            assert_eq!(tsr.result, v2::RESULT_OK);

            // Advance 1 hour and flush
            clk_for_test.store(1_700_003_600, Ordering::SeqCst);
            assert_eq!(backend_for_test.do_flush().unwrap(), 1);

            // POST /v2/last-digests through proxy (verifies Bug #1 fix!)
            let ld_body = serde_json::to_vec(&v2::LastDigests { n: 5 }).unwrap();
            let ld_resp = client
                .post_json(&format!("{base}/v2/last-digests"), &ld_body)
                .unwrap();
            assert_eq!(ld_resp.status, 200);
            let ldr: v2::LastDigestsReply = serde_json::from_slice(&ld_resp.body).unwrap();
            assert_eq!(ldr.digests.len(), 1);
            assert_eq!(ldr.digests[0].digest, d_clone);
            assert!(ldr.digests[0].flush_timestamp > 0);

            // GET /v2/balance auth check (401 vs 200)
            let bad_bal = client
                .get(&format!("{base}/v2/balance?apitoken=wrong"))
                .unwrap();
            assert_eq!(bad_bal.status, 401);
            let ok_bal = client
                .get(&format!("{base}/v2/balance?apitoken=tok-123"))
                .unwrap();
            assert_eq!(ok_bal.status, 200);
            let bal: v2::WalletBalanceReply = serde_json::from_slice(&ok_bal.body).unwrap();
            assert_eq!(bal.total, 500_000_000);
        })
        .await
        .unwrap();

        proxy_srv.shutdown().await;
        store_srv.shutdown().await;
    }

    #[tokio::test]
    async fn listener_enforces_connection_cap_and_timeouts() {
        use tokio::io::AsyncReadExt as _;
        use tokio::net::TcpStream;

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            RedbBackend::open(&dir.path().join("data"), RedbBackendConfig::default()).unwrap(),
        );
        let mut cfg = test_config(dir.path(), None, None);
        cfg.server_limits.max_connections = 1;
        cfg.server_limits.tls_handshake_timeout = Duration::from_millis(120);
        cfg.server_limits.header_read_timeout = Duration::from_millis(150);
        cfg.server_limits.body_read_timeout = Duration::from_millis(150);

        let srv = DcrtimedServer::start(cfg, Logger::silent(), Some(backend as Arc<dyn Backend>))
            .await
            .expect("start server");
        let addr = srv.addrs()[0];
        let ca = fs::read(dir.path().join("https.cert")).unwrap();

        // Open a raw TCP socket that stalls during TLS handshake.
        // Because tls_handshake_timeout is 120ms, the server must close it promptly
        // and release the single connection permit.
        let mut stalled = TcpStream::connect(addr).await.expect("connect stalled");
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut buf))
            .await
            .expect("stalled TLS socket must be closed by timeout");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "expected EOF/reset on stalled TLS socket, got {read_res:?}"
        );

        // Immediately afterwards, a real HTTPS request must succeed cleanly.
        let resp = tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&ca), false).unwrap();
            client.get(&format!("https://{addr}/version")).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(resp.status, 200);

        // Hold the sole connection slot occupied and verify shutdown still completes without deadlock.
        let _held = TcpStream::connect(addr).await.expect("connect held");
        tokio::time::timeout(Duration::from_secs(2), srv.shutdown())
            .await
            .expect("shutdown must not deadlock with active connections");
    }

    #[tokio::test]
    async fn server_rejects_form_flood_and_caps_dedups_verify_batches() {
        use std::sync::atomic::AtomicUsize;

        struct CountingBackend {
            inner: RedbBackend,
            get_item_calls: AtomicUsize,
            ts_item_calls: AtomicUsize,
        }

        impl Backend for CountingBackend {
            fn get(&self, digests: &[Digest]) -> Result<Vec<GetResult>, StoreError> {
                self.get_item_calls
                    .fetch_add(digests.len(), Ordering::SeqCst);
                self.inner.get(digests)
            }
            fn get_timestamps(
                &self,
                timestamps: &[i64],
            ) -> Result<Vec<TimestampResult>, StoreError> {
                self.ts_item_calls
                    .fetch_add(timestamps.len(), Ordering::SeqCst);
                self.inner.get_timestamps(timestamps)
            }
            fn last_digests(&self, n: i32) -> Result<Vec<GetResult>, StoreError> {
                self.inner.last_digests(n)
            }
            fn put(
                &self,
                hashes: &[Digest],
            ) -> Result<(i64, Vec<dcrtimed_store::PutResult>), StoreError> {
                self.inner.put(hashes)
            }
            fn do_flush(&self) -> Result<usize, StoreError> {
                self.inner.do_flush()
            }
            fn dump(&self, writer: &mut dyn io::Write, verbose: bool) -> Result<(), StoreError> {
                self.inner.dump(writer, verbose)
            }
            fn fsck(&self, options: &dcrtimed_store::FsckOptions) -> Result<(), StoreError> {
                self.inner.fsck(options)
            }
            fn get_balance(&self) -> Result<dcrtimed_store::GetBalanceResult, StoreError> {
                self.inner.get_balance()
            }
            fn last_anchor(&self) -> Result<dcrtimed_store::LastAnchorResult, StoreError> {
                self.inner.last_anchor()
            }
            fn close(&self) {
                self.inner.close();
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
        let clk = Arc::clone(&clock_val);
        let inner = RedbBackend::open(
            &dir.path().join("data"),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 6,
                wallet: Some(Arc::new(StubWallet)),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                ..RedbBackendConfig::default()
            },
        )
        .unwrap();

        let d1 = [0x11u8; 32];
        let d2 = [0x22u8; 32];
        let (ts0, _) = inner.put(&[d1, d2]).unwrap();
        clock_val.store(1_700_003_600, Ordering::SeqCst);
        assert_eq!(inner.do_flush().unwrap(), 1);

        let counting = Arc::new(CountingBackend {
            inner,
            get_item_calls: AtomicUsize::new(0),
            ts_item_calls: AtomicUsize::new(0),
        });

        let mut cfg = test_config(dir.path(), None, None);
        cfg.server_limits.max_verify_digests = 10;
        cfg.server_limits.max_verify_timestamps = 4;
        cfg.server_limits.max_response_body_bytes = 4096;

        let srv = DcrtimedServer::start(
            cfg,
            Logger::silent(),
            Some(Arc::clone(&counting) as Arc<dyn Backend>),
        )
        .await
        .expect("start server");
        let addr = srv.addrs()[0];
        let ca = fs::read(dir.path().join("https.cert")).unwrap();
        let counting_c = Arc::clone(&counting);

        tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&ca), false).unwrap();
            let base = format!("https://{addr}");

            // 1. Form flood (`a=&` repeated 50,000 times) rejected with 400 Bad Request.
            let flood = "a=&".repeat(50_000);
            let flood_resp = client
                .post_form(&format!("{base}/v2/timestamp"), flood.as_bytes())
                .unwrap();
            assert_eq!(flood_resp.status, 400);

            // 2. Duplicate digests & timestamps in verify batch are deduped before backend
            //    while preserving caller order and count.
            let d1_hex = encode_hex_lower(&d1);
            let d2_hex = encode_hex_lower(&d2);
            let req = v2::VerifyBatch {
                id: "dup-check".to_string(),
                digests: vec![d1_hex.clone(), d2_hex.clone(), d1_hex.clone()],
                timestamps: vec![ts0, ts0],
            };
            let resp = client
                .post_json(
                    &format!("{base}/v2/verify/batch"),
                    &serde_json::to_vec(&req).unwrap(),
                )
                .unwrap();
            assert_eq!(resp.status, 200);
            let reply: v2::VerifyBatchReply = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(reply.digests.len(), 3);
            assert_eq!(reply.digests[0].digest, d1_hex);
            assert_eq!(reply.digests[1].digest, d2_hex);
            assert_eq!(reply.digests[2].digest, d1_hex);
            assert_eq!(reply.timestamps.len(), 2);
            // Backend was called only for the 2 unique digests and 1 unique timestamp!
            assert_eq!(counting_c.get_item_calls.load(Ordering::SeqCst), 2);
            assert_eq!(counting_c.ts_item_calls.load(Ordering::SeqCst), 1);

            // 3. Exceeding max_verify_digests returns 400 Bad Request.
            let over_digests = v2::VerifyBatch {
                id: String::new(),
                digests: vec![d1_hex.clone(); 11],
                timestamps: Vec::new(),
            };
            let over_resp = client
                .post_json(
                    &format!("{base}/v2/verify/batch"),
                    &serde_json::to_vec(&over_digests).unwrap(),
                )
                .unwrap();
            assert_eq!(over_resp.status, 400);

            // 4. Exceeding max_response_body_bytes returns 413 Payload Too Large.
            let big_reply_req = v2::VerifyBatch {
                id: "x".repeat(4500),
                digests: vec![d1_hex],
                timestamps: Vec::new(),
            };
            let too_large = client
                .post_json(
                    &format!("{base}/v2/verify/batch"),
                    &serde_json::to_vec(&big_reply_req).unwrap(),
                )
                .unwrap();
            assert_eq!(too_large.status, 413);
        })
        .await
        .unwrap();

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn idle_http2_connection_times_out_and_releases_permit() {
        use rustls::pki_types::ServerName;
        use tokio::net::TcpStream;
        use tokio_rustls::TlsConnector;

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            RedbBackend::open(&dir.path().join("data"), RedbBackendConfig::default()).unwrap(),
        );
        let mut cfg = test_config(dir.path(), None, None);
        cfg.server_limits.max_connections = 1;
        cfg.server_limits.tls_handshake_timeout = Duration::from_millis(120);
        cfg.server_limits.header_read_timeout = Duration::from_millis(150);
        cfg.server_limits.body_read_timeout = Duration::from_millis(150);

        let srv = DcrtimedServer::start(cfg, Logger::silent(), Some(backend as Arc<dyn Backend>))
            .await
            .expect("start server");
        let addr = srv.addrs()[0];
        let ca = fs::read(dir.path().join("https.cert")).unwrap();

        // Establish an HTTP/2 connection that stays idle while replying to server PING frames.
        let tls_cfg = build_pinned_client_tls_config(&ca, None, vec![b"h2".to_vec()]).unwrap();
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let server_name = ServerName::from(addr.ip());
        let tls = connector
            .connect(server_name, tcp)
            .await
            .expect("tls connect");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

        let (_sender, h2_conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
            TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .expect("h2 handshake");
        let conn_task = tokio::spawn(h2_conn);

        // Server must close the idle HTTP/2 connection shortly after header_read_timeout (150ms),
        // even though hyper's HTTP/2 client automatically answers PING frames.
        let closed = tokio::time::timeout(Duration::from_secs(1), conn_task).await;
        assert!(
            closed.is_ok(),
            "idle HTTP/2 connection must time out and release its connection permit"
        );

        // Once closed, the single connection permit is available for another client.
        let resp = tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&ca), false).unwrap();
            client.get(&format!("https://{addr}/version")).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(resp.status, 200);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn http2_multiplexed_streams_respect_global_in_flight_limit() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use hyper::body::{Body, Frame};
        use rustls::pki_types::ServerName;
        use tokio::net::TcpStream;
        use tokio::sync::mpsc;
        use tokio_rustls::TlsConnector;

        struct ChannelBody {
            rx: mpsc::Receiver<Bytes>,
        }

        impl Body for ChannelBody {
            type Data = Bytes;
            type Error = Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                match self.rx.poll_recv(cx) {
                    Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                    Poll::Ready(None) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            RedbBackend::open(&dir.path().join("data"), RedbBackendConfig::default()).unwrap(),
        );
        let mut cfg = test_config(dir.path(), None, None);
        cfg.server_limits.max_connections = 2;
        cfg.server_limits.header_read_timeout = Duration::from_secs(5);
        cfg.server_limits.body_read_timeout = Duration::from_secs(5);

        let srv = DcrtimedServer::start(cfg, Logger::silent(), Some(backend as Arc<dyn Backend>))
            .await
            .expect("start server");
        let addr = srv.addrs()[0];
        let ca = fs::read(dir.path().join("https.cert")).unwrap();

        let tls_cfg = build_pinned_client_tls_config(&ca, None, vec![b"h2".to_vec()]).unwrap();
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let tls = connector
            .connect(ServerName::from(addr.ip()), tcp)
            .await
            .expect("tls connect");

        let (mut sender, h2_conn) = hyper::client::conn::http2::handshake::<_, _, ChannelBody>(
            TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .expect("h2 handshake");
        let conn_task = tokio::spawn(h2_conn);

        // Hold 2 HTTP/2 streams in flight (saturating max_connections = 2).
        let (tx1, rx1) = mpsc::channel(2);
        let (tx2, rx2) = mpsc::channel(2);
        tx1.send(Bytes::from_static(b"{")).await.unwrap();
        tx2.send(Bytes::from_static(b"{")).await.unwrap();

        let req1 = Request::builder()
            .method(Method::POST)
            .uri("/v2/status")
            .body(ChannelBody { rx: rx1 })
            .unwrap();
        let req2 = Request::builder()
            .method(Method::POST)
            .uri("/v2/status")
            .body(ChannelBody { rx: rx2 })
            .unwrap();
        let fut1 = sender.send_request(req1);
        let fut2 = sender.send_request(req2);

        // Give the server a brief moment to enter handle_request on both streams.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // A 3rd multiplexed stream on the same HTTP/2 connection exceeds the server-wide
        // in-flight limit (max_connections = 2) and must be rejected with 503.
        let (_tx3, rx3) = mpsc::channel(1);
        drop(_tx3);
        let req3 = Request::builder()
            .method(Method::GET)
            .uri("/version")
            .body(ChannelBody { rx: rx3 })
            .unwrap();
        let resp3 = sender.send_request(req3).await.expect("send 3rd stream");
        assert_eq!(
            resp3.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "3rd concurrent HTTP/2 stream must be rejected with 503 when global in-flight cap is full"
        );

        // Release the 2 held streams and verify subsequent requests succeed again.
        drop(tx1);
        drop(tx2);
        let _ = fut1.await;
        let _ = fut2.await;

        let (_tx4, rx4) = mpsc::channel(1);
        drop(_tx4);
        let req4 = Request::builder()
            .method(Method::GET)
            .uri("/version")
            .body(ChannelBody { rx: rx4 })
            .unwrap();
        let resp4 = sender.send_request(req4).await.expect("send 4th stream");
        assert_eq!(resp4.status(), StatusCode::OK);

        drop(sender);
        let _ = conn_task.await;
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn multi_listener_does_not_starve_sibling_when_max_connections_is_small() {
        use tokio::net::TcpStream;

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            RedbBackend::open(&dir.path().join("data"), RedbBackendConfig::default()).unwrap(),
        );
        let mut cfg = test_config(dir.path(), None, None);
        cfg.listeners = vec!["127.0.0.1:0".to_string(), "127.0.0.1:0".to_string()];
        cfg.server_limits.max_connections = 2;
        cfg.server_limits.tls_handshake_timeout = Duration::from_secs(5);

        let srv = DcrtimedServer::start(cfg, Logger::silent(), Some(backend as Arc<dyn Backend>))
            .await
            .expect("start dual-listener server");
        let addrs = srv.addrs().to_vec();
        assert_eq!(addrs.len(), 2);
        let ca = fs::read(dir.path().join("https.cert")).unwrap();

        // Give both listener accept loops a moment to enter their steady state.
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Occupy 1 connection slot on listener 0 (1 of 2 allowed active connections).
        let _held = TcpStream::connect(addrs[0]).await.expect("connect held");
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Listener 0 must still be able to serve a 2nd concurrent connection because
        // idle listener 1 must not be hoarding the remaining permit before accept().
        let addr0 = addrs[0];
        let res = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || {
                let client = SyncHttpClient::new(Some(&ca), false).unwrap();
                client.get(&format!("https://{addr0}/version"))
            }),
        )
        .await;
        let resp = res
            .expect("listener 0 must not starve due to idle sibling pre-acquiring permit")
            .unwrap()
            .expect("GET /version should succeed");
        assert_eq!(resp.status, 200);

        drop(_held);
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_rejects_unsupported_http_methods_on_v2_form_routes() {
        let store_dir = tempfile::tempdir().unwrap();
        let proxy_dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            RedbBackend::open(&store_dir.path().join("data"), RedbBackendConfig::default())
                .unwrap(),
        );
        let store_srv = DcrtimedServer::start(
            test_config(store_dir.path(), None, None),
            Logger::silent(),
            Some(Arc::clone(&backend) as Arc<dyn Backend>),
        )
        .await
        .expect("start store");
        let store_addr = store_srv.addrs()[0];

        let proxy_srv = DcrtimedServer::start(
            test_config(
                proxy_dir.path(),
                Some(store_addr.to_string()),
                Some(store_dir.path().join("https.cert")),
            ),
            Logger::silent(),
            None,
        )
        .await
        .expect("start proxy");
        let proxy_addr = proxy_srv.addrs()[0];
        let proxy_ca = fs::read(proxy_dir.path().join("https.cert")).unwrap();

        let digest_hex = encode_hex_lower(&[0x55u8; 32]);
        let d_clone = digest_hex.clone();
        tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&proxy_ca), false).unwrap();
            let base = format!("https://{proxy_addr}");

            for method in ["DELETE", "PUT", "PATCH"] {
                let ts_resp = client
                    .request(
                        method,
                        &format!("{base}/v2/timestamp?digest={d_clone}"),
                        None,
                        None,
                        &[],
                    )
                    .unwrap();
                assert_eq!(
                    ts_resp.status, 405,
                    "{method} /v2/timestamp through proxy must return 405, got {}",
                    ts_resp.status
                );

                let vf_resp = client
                    .request(
                        method,
                        &format!("{base}/v2/verify?digest={d_clone}"),
                        None,
                        None,
                        &[],
                    )
                    .unwrap();
                assert_eq!(
                    vf_resp.status, 405,
                    "{method} /v2/verify through proxy must return 405, got {}",
                    vf_resp.status
                );
            }
        })
        .await
        .unwrap();

        // Confirm the rejected DELETE/PUT/PATCH calls did not mutate the store.
        let got = backend.get(&[[0x55u8; 32]]).unwrap();
        assert_eq!(got[0].error_code, ERROR_NOT_FOUND);

        proxy_srv.shutdown().await;
        store_srv.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_waits_for_in_flight_request_before_closing_backend() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;

        struct ShutdownOrderBackend {
            inner: RedbBackend,
            entered_tx: Mutex<Option<mpsc::Sender<()>>>,
            closed: Arc<AtomicBool>,
            closed_before_get_finished: Arc<AtomicBool>,
        }

        impl Backend for ShutdownOrderBackend {
            fn get(&self, digests: &[Digest]) -> Result<Vec<GetResult>, StoreError> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::thread::sleep(Duration::from_millis(150));
                if self.closed.load(Ordering::SeqCst) {
                    self.closed_before_get_finished
                        .store(true, Ordering::SeqCst);
                }
                self.inner.get(digests)
            }
            fn get_timestamps(
                &self,
                timestamps: &[i64],
            ) -> Result<Vec<TimestampResult>, StoreError> {
                self.inner.get_timestamps(timestamps)
            }
            fn last_digests(&self, n: i32) -> Result<Vec<GetResult>, StoreError> {
                self.inner.last_digests(n)
            }
            fn put(
                &self,
                hashes: &[Digest],
            ) -> Result<(i64, Vec<dcrtimed_store::PutResult>), StoreError> {
                self.inner.put(hashes)
            }
            fn do_flush(&self) -> Result<usize, StoreError> {
                self.inner.do_flush()
            }
            fn dump(&self, writer: &mut dyn io::Write, verbose: bool) -> Result<(), StoreError> {
                self.inner.dump(writer, verbose)
            }
            fn fsck(&self, options: &dcrtimed_store::FsckOptions) -> Result<(), StoreError> {
                self.inner.fsck(options)
            }
            fn get_balance(&self) -> Result<dcrtimed_store::GetBalanceResult, StoreError> {
                self.inner.get_balance()
            }
            fn last_anchor(&self) -> Result<dcrtimed_store::LastAnchorResult, StoreError> {
                self.inner.last_anchor()
            }
            fn close(&self) {
                self.closed.store(true, Ordering::SeqCst);
                self.inner.close();
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let inner =
            RedbBackend::open(&dir.path().join("data"), RedbBackendConfig::default()).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_before_get_finished = Arc::new(AtomicBool::new(false));
        let backend = Arc::new(ShutdownOrderBackend {
            inner,
            entered_tx: Mutex::new(Some(entered_tx)),
            closed: Arc::clone(&closed),
            closed_before_get_finished: Arc::clone(&closed_before_get_finished),
        });

        let srv = DcrtimedServer::start(
            test_config(dir.path(), None, None),
            Logger::silent(),
            Some(backend as Arc<dyn Backend>),
        )
        .await
        .expect("start server");
        let addr = srv.addrs()[0];
        let ca = fs::read(dir.path().join("https.cert")).unwrap();
        let digest_hex = encode_hex_lower(&[0x77u8; 32]);

        let req_task = tokio::task::spawn_blocking(move || {
            let client = SyncHttpClient::new(Some(&ca), false).unwrap();
            client
                .get(&format!("https://{addr}/v2/verify?digest={digest_hex}"))
                .unwrap()
        });

        // Wait until the handler is actively inside Backend::get.
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("request entered Backend::get");
        })
        .await
        .unwrap();

        srv.shutdown().await;
        let resp = req_task.await.unwrap();
        assert_eq!(resp.status, 200);
        assert!(
            closed.load(Ordering::SeqCst),
            "backend must be closed after shutdown"
        );
        assert!(
            !closed_before_get_finished.load(Ordering::SeqCst),
            "shutdown() must wait for active HTTP connection tasks to finish before calling backend.close()"
        );
    }
}
