// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2019 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! External `walletrpc.WalletService` mTLS gRPC client compatible with both
//! `dcr-purse` and Go `dcrwallet`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use dcroxide_chainhash::Hash;
use dcrtime_api::build_op_return_merkle_script;
use dcrtime_merkle::Digest;
use dcrtime_net::tls::{build_pinned_client_tls_config, server_name_for_host};
use http::{Request, Response, Uri};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use purse_walletrpc as pb;
use purse_walletrpc::wallet_service_client::WalletServiceClient;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio::runtime::{Builder as RuntimeBuilder, Handle as RuntimeHandle, Runtime};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tonic::body::Body as TonicBody;
use tower_service::Service;
use zeroize::Zeroizing;

use crate::{
    AnchorWallet, DEFAULT_WALLET_ACCOUNT, DEFAULT_WALLET_MIN_CONF, TxLookupResult, WalletBalance,
};

/// Default timeout for establishing TCP + mTLS + HTTP/2 connection to the
/// wallet gRPC server.
const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default timeout for individual wallet gRPC calls.
const GRPC_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Connection settings for [`GrpcAnchorWallet`].
#[derive(Clone)]
pub struct GrpcWalletConfig {
    /// Wallet gRPC `host:port` (e.g. `127.0.0.1:9111` or `127.0.0.1:19111`).
    pub host: String,
    /// PEM-encoded wallet gRPC server certificate (`rpc.cert`).
    pub server_cert_pem: Vec<u8>,
    /// PEM-encoded client certificate (`client.pem`).
    pub client_cert_pem: Vec<u8>,
    /// PEM-encoded client private key (`client-key.pem`).
    pub client_key_pem: Vec<u8>,
    /// Wallet private passphrase used for `SignTransaction`.
    pub passphrase: Zeroizing<Vec<u8>>,
    /// Source wallet account number (defaults to `0`).
    pub account: u32,
    /// Minimum confirmations for UTXO selection and spendable balance (defaults to `2`).
    pub min_confirmations: i32,
}

impl GrpcWalletConfig {
    /// Creates a new configuration with upstream defaults (`account = 0`,
    /// `min_confirmations = 2`).
    #[must_use]
    pub fn new(
        host: String,
        server_cert_pem: Vec<u8>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
        passphrase: Vec<u8>,
    ) -> Self {
        Self {
            host,
            server_cert_pem,
            client_cert_pem,
            client_key_pem,
            passphrase: Zeroizing::new(passphrase),
            account: DEFAULT_WALLET_ACCOUNT,
            min_confirmations: DEFAULT_WALLET_MIN_CONF,
        }
    }
}

#[derive(Clone)]
struct MtlsH2Channel {
    sender: hyper::client::conn::http2::SendRequest<TonicBody>,
    authority: String,
}

impl MtlsH2Channel {
    async fn connect(host_port: &str, tls_cfg: Arc<ClientConfig>) -> Result<Self, String> {
        let host_only = split_host_only(host_port)?;
        let server_name = server_name_for_host(&host_only)?;
        let connector = TlsConnector::from(tls_cfg);

        tokio::time::timeout(GRPC_CONNECT_TIMEOUT, async move {
            let tcp = TcpStream::connect(host_port)
                .await
                .map_err(|err| format!("connect wallet gRPC {host_port}: {err}"))?;
            let _ = tcp.set_nodelay(true);
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|err| format!("wallet gRPC mTLS handshake ({host_port}): {err}"))?;

            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .map_err(|err| format!("wallet gRPC HTTP/2 handshake ({host_port}): {err}"))?;

            tokio::spawn(async move {
                let _ = conn.await;
            });

            Ok(Self {
                sender,
                authority: host_port.to_string(),
            })
        })
        .await
        .map_err(|_| format!("connect wallet gRPC {host_port} timed out"))?
    }

    fn is_ready(&self) -> bool {
        self.sender.is_ready()
    }
}

impl Service<Request<TonicBody>> for MtlsH2Channel {
    type Response = Response<Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.sender.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<TonicBody>) -> Self::Future {
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_string();
        let authority = &self.authority;
        if let Ok(uri) = format!("https://{authority}{path_and_query}").parse::<Uri>() {
            *req.uri_mut() = uri;
        }
        Box::pin(self.sender.send_request(req))
    }
}

struct RuntimeOwner(Option<Runtime>);

impl RuntimeOwner {
    fn new() -> Result<Self, String> {
        Ok(Self(Some(build_dedicated_runtime()?)))
    }

    fn run<F>(&self, fut: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let rt = self.0.as_ref().expect("wallet runtime active");
        if RuntimeHandle::try_current().is_ok() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            rt.spawn(async move {
                let _ = tx.send(fut.await);
            });
            rx.recv().expect("grpc wallet runtime task")
        } else {
            rt.block_on(fut)
        }
    }
}

impl Drop for RuntimeOwner {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

struct GrpcWalletInner {
    host: String,
    tls_cfg: Arc<ClientConfig>,
    passphrase: Zeroizing<Vec<u8>>,
    account: u32,
    min_confirmations: i32,
    channel: AsyncMutex<Option<MtlsH2Channel>>,
}

/// External `walletrpc.WalletService` mTLS gRPC anchor wallet client.
///
/// Automatically reconnects on broken or closed HTTP/2 connections so hourly
/// flush windows and wallet restarts do not wedge `dcrtimed`.
pub struct GrpcAnchorWallet {
    inner: Arc<GrpcWalletInner>,
    rt: RuntimeOwner,
}

impl GrpcAnchorWallet {
    /// Connects to the wallet gRPC server over mTLS + HTTP/2 using a dedicated
    /// lightweight Tokio runtime (safe to call from synchronous threads or from
    /// inside an existing Tokio runtime).
    ///
    /// # Errors
    ///
    /// Returns an error if TLS material is invalid or the initial mTLS + HTTP/2
    /// connection fails.
    pub fn connect(cfg: GrpcWalletConfig) -> Result<Self, String> {
        let tls_cfg = build_pinned_client_tls_config(
            &cfg.server_cert_pem,
            Some((&cfg.client_cert_pem, &cfg.client_key_pem)),
            vec![b"h2".to_vec()],
        )?;

        let rt = RuntimeOwner::new()?;
        let host = cfg.host;
        let connect_host = host.clone();
        let connect_tls = Arc::clone(&tls_cfg);
        let ch = rt.run(async move { MtlsH2Channel::connect(&connect_host, connect_tls).await })?;
        Ok(Self {
            inner: Arc::new(GrpcWalletInner {
                host,
                tls_cfg,
                passphrase: cfg.passphrase,
                account: cfg.account,
                min_confirmations: cfg.min_confirmations,
                channel: AsyncMutex::new(Some(ch)),
            }),
            rt,
        })
    }
}

impl GrpcWalletInner {
    async fn get_client(&self) -> Result<WalletServiceClient<MtlsH2Channel>, String> {
        let mut guard = self.channel.lock().await;
        if let Some(ch) = guard.as_ref()
            && ch.is_ready()
        {
            return Ok(WalletServiceClient::new(ch.clone()));
        }
        let ch = MtlsH2Channel::connect(&self.host, Arc::clone(&self.tls_cfg)).await?;
        let client = WalletServiceClient::new(ch.clone());
        *guard = Some(ch);
        Ok(client)
    }

    async fn invalidate_channel(&self) {
        let mut guard = self.channel.lock().await;
        *guard = None;
    }

    async fn construct_and_publish_async(&self, merkle_root: Digest) -> Result<Hash, String> {
        let mut attempt = 0u8;
        loop {
            let mut client = self.get_client().await?;
            match self
                .construct_and_publish_once(&mut client, merkle_root)
                .await
            {
                Ok(h) => return Ok(h),
                Err((err, retryable)) if retryable && attempt == 0 => {
                    attempt = 1;
                    self.invalidate_channel().await;
                    let _ = err;
                }
                Err((err, _)) => return Err(err),
            }
        }
    }

    async fn construct_and_publish_once(
        &self,
        client: &mut WalletServiceClient<MtlsH2Channel>,
        merkle_root: Digest,
    ) -> Result<Hash, (String, bool)> {
        let script = build_op_return_merkle_script(&merkle_root);
        let construct_req = pb::ConstructTransactionRequest {
            source_account: self.account,
            required_confirmations: self.min_confirmations,
            fee_per_kb: 0,
            output_selection_algorithm:
                pb::construct_transaction_request::OutputSelectionAlgorithm::Unspecified as i32,
            non_change_outputs: vec![pb::construct_transaction_request::Output {
                destination: Some(pb::construct_transaction_request::OutputDestination {
                    script,
                    script_version: 0,
                    address: String::new(),
                }),
                amount: 0,
            }],
            change_destination: None,
        };

        let construct_resp = tokio::time::timeout(
            GRPC_RPC_TIMEOUT,
            client.construct_transaction(construct_req),
        )
        .await
        .map_err(|_| ("ConstructTransaction timed out".to_string(), true))?
        .map_err(|st| {
            (
                format!("ConstructTransaction: {st}"),
                is_transport_status(&st),
            )
        })?
        .into_inner();

        let sign_req = pb::SignTransactionRequest {
            passphrase: self.passphrase.to_vec(),
            serialized_transaction: construct_resp.unsigned_transaction,
            additional_scripts: Vec::new(),
        };
        let sign_resp = tokio::time::timeout(GRPC_RPC_TIMEOUT, client.sign_transaction(sign_req))
            .await
            .map_err(|_| ("SignTransaction timed out".to_string(), false))?
            .map_err(|st| (format!("SignTransaction: {st}"), false))?
            .into_inner();

        let publish_req = pb::PublishTransactionRequest {
            signed_transaction: sign_resp.transaction,
        };
        let publish_resp =
            tokio::time::timeout(GRPC_RPC_TIMEOUT, client.publish_transaction(publish_req))
                .await
                .map_err(|_| ("PublishTransaction timed out".to_string(), false))?
                .map_err(|st| (format!("PublishTransaction: {st}"), false))?
                .into_inner();

        let hash = Hash::new(&publish_resp.transaction_hash)
            .map_err(|err| (format!("invalid published tx hash: {err}"), false))?;
        Ok(hash)
    }

    async fn lookup_tx_async(&self, tx: Hash) -> Result<TxLookupResult, String> {
        let mut attempt = 0u8;
        loop {
            let mut client = self.get_client().await?;
            match self.lookup_tx_once(&mut client, tx).await {
                Ok(res) => return Ok(res),
                Err((err, retryable)) if retryable && attempt == 0 => {
                    attempt = 1;
                    self.invalidate_channel().await;
                    let _ = err;
                }
                Err((err, _)) => return Err(err),
            }
        }
    }

    async fn lookup_tx_once(
        &self,
        client: &mut WalletServiceClient<MtlsH2Channel>,
        tx: Hash,
    ) -> Result<TxLookupResult, (String, bool)> {
        // Keep `req_tx` alive until AFTER receiving the response so we do not
        // send a half-close EOF that causes dcrwallet / dcr-purse (Spec 19 Q8)
        // to terminate ConfirmationNotifications with `Unknown: EOF`.
        let (req_tx, req_rx) = mpsc::channel(1);
        req_tx
            .send(pb::ConfirmationNotificationsRequest {
                tx_hashes: vec![tx.0.to_vec()],
                stop_after: 0,
            })
            .await
            .map_err(|_| ("failed to enqueue confirmation request".to_string(), true))?;

        let mut resp_stream = tokio::time::timeout(
            GRPC_RPC_TIMEOUT,
            client.confirmation_notifications(ReceiverStream::new(req_rx)),
        )
        .await
        .map_err(|_| ("ConfirmationNotifications open timed out".to_string(), true))?
        .map_err(|st| {
            (
                format!("ConfirmationNotifications: {st}"),
                is_transport_status(&st),
            )
        })?
        .into_inner();

        let reply = tokio::time::timeout(GRPC_RPC_TIMEOUT, resp_stream.message())
            .await
            .map_err(|_| ("ConfirmationNotifications recv timed out".to_string(), true))?
            .map_err(|st| {
                (
                    format!("ConfirmationNotifications recv: {st}"),
                    is_transport_status(&st),
                )
            })?
            .ok_or_else(|| {
                (
                    "ConfirmationNotifications stream closed early".to_string(),
                    true,
                )
            })?;

        // Explicitly drop the request sender only after reading the reply.
        drop(req_tx);
        drop(resp_stream);

        if reply.confirmations.len() != 1 {
            return Err((
                format!("invalid reply length: {}", reply.confirmations.len()),
                false,
            ));
        }

        let conf = &reply.confirmations[0];
        let got_hash = Hash::new(&conf.tx_hash)
            .map_err(|err| (format!("invalid tx hash in reply: {err}"), false))?;
        if got_hash != tx {
            return Err((format!("invalid tx hash: {tx}"), false));
        }

        if conf.confirmations <= 0 {
            return Ok(TxLookupResult {
                block_hash: Hash::default(),
                timestamp: 0,
                confirmations: conf.confirmations,
                block_height: 0,
            });
        }

        let block_info = tokio::time::timeout(
            GRPC_RPC_TIMEOUT,
            client.block_info(pb::BlockInfoRequest {
                block_hash: conf.block_hash.clone(),
                block_height: 0,
            }),
        )
        .await
        .map_err(|_| ("BlockInfo timed out".to_string(), true))?
        .map_err(|st| (format!("BlockInfo: {st}"), is_transport_status(&st)))?
        .into_inner();

        let block_hash = Hash::new(&block_info.block_hash)
            .map_err(|err| (format!("invalid block hash in BlockInfo: {err}"), false))?;

        Ok(TxLookupResult {
            block_hash,
            timestamp: block_info.timestamp,
            confirmations: block_info.confirmations,
            block_height: block_info.block_height,
        })
    }

    async fn get_balance_async(&self) -> Result<WalletBalance, String> {
        let mut attempt = 0u8;
        loop {
            let mut client = self.get_client().await?;
            let req = pb::BalanceRequest {
                account_number: self.account,
                required_confirmations: self.min_confirmations,
            };
            let res = tokio::time::timeout(GRPC_RPC_TIMEOUT, client.balance(req)).await;
            match res {
                Ok(Ok(resp)) => {
                    let b = resp.into_inner();
                    return Ok(WalletBalance {
                        total: b.total,
                        spendable: b.spendable,
                        unconfirmed: b.unconfirmed,
                    });
                }
                Ok(Err(st)) if is_transport_status(&st) && attempt == 0 => {
                    attempt = 1;
                    self.invalidate_channel().await;
                }
                Ok(Err(st)) => return Err(format!("Balance: {st}")),
                Err(_) if attempt == 0 => {
                    attempt = 1;
                    self.invalidate_channel().await;
                }
                Err(_) => return Err("Balance timed out".to_string()),
            }
        }
    }
}

impl AnchorWallet for GrpcAnchorWallet {
    fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
        let inner = Arc::clone(&self.inner);
        self.rt
            .run(async move { inner.construct_and_publish_async(merkle_root).await })
    }

    fn lookup_tx(&self, tx: Hash) -> Result<TxLookupResult, String> {
        let inner = Arc::clone(&self.inner);
        self.rt.run(async move { inner.lookup_tx_async(tx).await })
    }

    fn get_balance(&self) -> Result<WalletBalance, String> {
        let inner = Arc::clone(&self.inner);
        self.rt.run(async move { inner.get_balance_async().await })
    }

    fn close(&self) {
        let inner = Arc::clone(&self.inner);
        self.rt.run(async move { inner.invalidate_channel().await });
    }
}

fn is_transport_status(st: &tonic::Status) -> bool {
    matches!(
        st.code(),
        tonic::Code::Unavailable | tonic::Code::Cancelled | tonic::Code::Unknown
    ) && (st.message().contains("transport")
        || st.message().contains("connection")
        || st.message().contains("closed")
        || st.message().contains("broken"))
}

fn build_dedicated_runtime() -> Result<Runtime, String> {
    RuntimeBuilder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("dcrtime-grpc-wallet")
        .build()
        .map_err(|err| format!("build wallet gRPC runtime: {err}"))
}

fn split_host_only(host_port: &str) -> Result<String, String> {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6, _)) = after_open.split_once(']') else {
            return Err(format!("invalid IPv6 wallet address: {host_port}"));
        };
        return Ok(ipv6.to_string());
    }
    match host_port.rsplit_once(':') {
        Some((h, _)) if !h.is_empty() => Ok(h.to_string()),
        _ => Err(format!("wallet address missing host:port: {host_port}")),
    }
}
