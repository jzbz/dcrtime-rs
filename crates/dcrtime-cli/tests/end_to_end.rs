// Copyright (c) 2026 The dcrtime-rs developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Full end-to-end tests exercising:
//! 1. `dcrtime` CLI (API v1 & v2) -> `dcrtimed` Proxy -> `dcrtimed` Store ->
//!    `GrpcAnchorWallet` -> live `purse-grpc` SimNet wallet -> `dcrtime_checker`
//!    against a local mock `dcrdata` `/api/tx/{txid}/out` server.
//! 2. `dcrtimed initwallet` -> `EmbeddedPurseWallet` -> `RedbBackend` flush ->
//!    `dcrtimed dumpdb` / `--restore` / `fsck --offline` / `timestamp` /
//!    `unflush --reset` / `unflush`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use dcroxide_chaincfg::simnet_params;
use dcroxide_chainhash::Hash;
use dcroxide_txscript::stdaddr::Address;
use dcroxide_wire::{
    BlockHeader, MAX_BLOCK_HEADER_PAYLOAD, MsgBlock, MsgTx, OutPoint, TxIn, TxOut, TxSerializeType,
};
use dcrtime_api::{encode_hex_lower, extract_null_data_merkle_root_v0, v1, v2};
use dcrtime_cli::{run_dcrtime, run_dcrtime_checker};
use dcrtime_net::cert::gen_cert_pair_pem;
use dcrtimed::config::{Config, Network, ServerLimits};
use dcrtimed::logging::Logger;
use dcrtimed::server::DcrtimedServer;
use dcrtimed::subcommands::{run_dumpdb, run_fsck, run_initwallet, run_timestamp, run_unflush};
use dcrtimed_store::Backend;
use dcrtimed_store::redb_store::{RedbBackend, RedbBackendConfig};
use dcrtimed_wallet::AnchorWallet;
use dcrtimed_wallet::embedded::{
    EmbeddedPurseWallet, EmbeddedSyncMode, EmbeddedWalletConfig, INSECURE_PUB_PASSPHRASE,
    default_purse_wallet_config,
};
use dcrtimed_wallet::grpc::{GrpcAnchorWallet, GrpcWalletConfig};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use purse_ctx::{Cancel, Ctx};
use purse_dcrutil::Amount;
use purse_errors::{AnyError, Kind, Op, e};
use purse_grpc::{
    GrpcRouter, GrpcServer, GrpcServerConfig, GrpcServiceContext, GrpcTlsConfig, LoaderReadiness,
};
use purse_loader::Loader;
use purse_store::{Hash32, HeaderBytes};
use purse_wallet::{FilterProof, GapPolicy, MixMessage, NetworkBackend, RescanSave, Wallet};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

#[derive(Default)]
struct RecordingBackend {
    published: Mutex<Vec<MsgTx>>,
    by_hash: Mutex<HashMap<String, MsgTx>>,
}

impl RecordingBackend {
    fn take_published(&self) -> Vec<MsgTx> {
        let mut g = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *g)
    }

    fn get_tx(&self, txid: &str) -> Option<MsgTx> {
        let g = self
            .by_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.get(txid).cloned()
    }
}

impl NetworkBackend for RecordingBackend {
    fn blocks(&self, _ctx: &Ctx, _block_hashes: &[Hash]) -> Result<Vec<MsgBlock>, AnyError> {
        Err(e!(Op::new("e2e.Blocks"), Kind::NotExist, "no blocks").into())
    }

    fn cfilters_v2(
        &self,
        _ctx: &Ctx,
        _block_hashes: &[Hash],
    ) -> Result<Vec<FilterProof>, AnyError> {
        Ok(Vec::new())
    }

    fn publish_transactions(&self, _ctx: &Ctx, txs: &[MsgTx]) -> Result<(), AnyError> {
        let mut pub_g = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut map_g = self
            .by_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for tx in txs {
            let h = tx.tx_hash().to_string();
            map_g.insert(h, tx.clone());
            pub_g.push(tx.clone());
        }
        Ok(())
    }

    fn publish_mix_messages(&self, _ctx: &Ctx, _msgs: &[MixMessage]) -> Result<(), AnyError> {
        Ok(())
    }

    fn load_tx_filter(
        &self,
        _ctx: &Ctx,
        _reload: bool,
        _addrs: &[Address],
        _outpoints: &[OutPoint],
    ) -> Result<(), AnyError> {
        Ok(())
    }

    fn rescan(
        &self,
        _ctx: &Ctx,
        _blocks: &[Hash],
        _save: &mut RescanSave<'_>,
    ) -> Result<(), AnyError> {
        Ok(())
    }

    fn stake_difficulty(&self, _ctx: &Ctx) -> Result<Amount, AnyError> {
        Ok(Amount(200_000_000))
    }

    fn synced(&self, _ctx: &Ctx) -> (bool, i32) {
        (true, 10)
    }

    fn wrap_context(&self, ctx: &Ctx) -> (Ctx, Cancel) {
        ctx.with_cancel()
    }
}

fn append_simnet_block(wallet: &Wallet, timestamp: u32) -> (Hash, BlockHeader) {
    let params = simnet_params();
    let (prev_hash, prev_height) = wallet.main_chain_tip();
    let (_, gen_cf) = wallet
        .cfilter_v2(&params.genesis_hash)
        .expect("genesis cfilter");
    let mut hdr = BlockHeader::from_bytes(&[0u8; MAX_BLOCK_HEADER_PAYLOAD])
        .expect("zero header")
        .0;
    hdr.version = 1;
    hdr.vote_bits = 1;
    hdr.prev_block = prev_hash;
    hdr.height = u32::try_from(prev_height.saturating_add(1)).expect("height");
    hdr.timestamp = timestamp;
    hdr.bits = params.pow_limit_bits;
    hdr.nonce = hdr.height.saturating_add(100);
    let bh = hdr.block_hash();

    wallet
        .store()
        .update(|dbtx| -> Result<(), AnyError> {
            wallet.tx_store().extend_main_chain(
                dbtx,
                &HeaderBytes(hdr.serialize()),
                &Hash32(bh.0),
                Some(gen_cf.bytes()),
            )?;
            Ok(())
        })
        .expect("extend main chain");

    (bh, hdr)
}

fn fund_wallet_for_anchoring(wallet: &Wallet) {
    let ctx = Ctx::background();
    let xaddr = wallet
        .new_external_address(&ctx, 0, GapPolicy::Wrap)
        .expect("external address");
    let (script_ver, pk_script) = xaddr.address().payment_script();

    let (b1_hash, b1_hdr) = append_simnet_block(wallet, 1_700_000_060);
    let fund_tx = MsgTx {
        ser_type: TxSerializeType::Full,
        version: 1,
        tx_in: vec![TxIn {
            previous_out_point: OutPoint {
                hash: Hash([0x55u8; 32]),
                index: 0,
                tree: 0,
            },
            sequence: u32::MAX,
            value_in: 500_000_000,
            block_height: 0,
            block_index: 0,
            signature_script: Vec::new(),
        }],
        tx_out: vec![TxOut {
            value: 500_000_000,
            version: script_ver,
            pk_script,
        }],
        lock_time: 0,
        expiry: 0,
    };
    wallet
        .add_transaction_in_block_received(
            &ctx,
            &fund_tx,
            Some(&b1_hash),
            i64::from(b1_hdr.timestamp),
        )
        .expect("add funding tx");

    let _ = append_simnet_block(wallet, 1_700_000_120);
    let _ = append_simnet_block(wallet, 1_700_000_180);
}

fn daemon_config(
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
        wallet_pass: Zeroizing::new(String::new()),
        spv_connect: Vec::new(),
        dcrd_host: None,
        dcrd_user: String::new(),
        dcrd_pass: Zeroizing::new(String::new()),
        dcrd_cert: None,
        wallet_account: 0,
        api_tokens: vec!["secret-e2e-token".to_string()],
        api_versions: vec![1, 2],
        confirmations: 2,
        enable_collections: true,
        max_digests: 20,
        flush_interval_secs: None,
        server_limits: ServerLimits::default(),
    }
}

async fn start_mock_dcrdata(
    net_backend: Arc<RecordingBackend>,
) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let nb = Arc::clone(&net_backend);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let nb = Arc::clone(&nb);
                            async move {
                                let path = req.uri().path();
                                if let Some(rest) = path.strip_prefix("/api/tx/")
                                    && let Some(txid) = rest.strip_suffix("/out")
                                    && let Some(tx) = nb.get_tx(txid)
                                {
                                    let outs: Vec<serde_json::Value> = tx
                                        .tx_out
                                        .iter()
                                        .map(|o| {
                                            let is_null = o.version == 0
                                                && extract_null_data_merkle_root_v0(&o.pk_script)
                                                    .is_some();
                                            serde_json::json!({
                                                "value": o.value,
                                                "version": o.version,
                                                "scriptPubKey": {
                                                    "type": if is_null { "nulldata" } else { "pubkeyhash" },
                                                    "hex": encode_hex_lower(&o.pk_script),
                                                }
                                            })
                                        })
                                        .collect();
                                    let body = serde_json::to_vec(&outs).unwrap();
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("Content-Type", "application/json")
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    );
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (format!("http://{addr}/api/tx/"), tx, handle)
}

fn s(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|v| (*v).to_string()).collect()
}

#[test]
fn e2e_cli_proxy_store_grpc_wallet_and_checker() {
    let tmp = tempfile::tempdir().unwrap();
    let wallet_dir = tmp.path().join("wallet");
    let store_dir = tmp.path().join("store");
    let proxy_dir = tmp.path().join("proxy");
    fs::create_dir_all(&wallet_dir).unwrap();
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&proxy_dir).unwrap();

    // 1. Start live funded SimNet purse-wallet + purse-grpc mTLS server
    let pass = b"e2e-wallet-pass";
    let loader = Arc::new(Loader::new(
        simnet_params(),
        wallet_dir,
        default_purse_wallet_config(),
    ));
    let wallet = loader
        .create_new_wallet(INSECURE_PUB_PASSPHRASE, pass, Some(&[0x33u8; 32]))
        .expect("create simnet wallet");
    wallet
        .upgrade_to_slip0044_coin_type()
        .expect("upgrade slip0044");

    let net_backend = Arc::new(RecordingBackend::default());
    wallet.set_network_backend(Some(Arc::clone(&net_backend) as Arc<dyn NetworkBackend>));
    fund_wallet_for_anchoring(&wallet);

    let (srv_cert, srv_key) =
        gen_cert_pair_pem("e2e-grpc-server", &["127.0.0.1".to_string()]).unwrap();
    let (cli_cert, cli_key) =
        gen_cert_pair_pem("e2e-grpc-client", &["127.0.0.1".to_string()]).unwrap();

    let grpc_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();

    let (tls_cfg, added) =
        GrpcTlsConfig::from_pem(&srv_cert, &srv_key, Some(&cli_cert)).expect("grpc tls config");
    assert!(added, "client cert must be added to CA pool");

    let (parent_ctx, parent_cancel) = Ctx::background().with_cancel();
    let svc_ctx = Arc::new(GrpcServiceContext::new(
        simnet_params(),
        "19556".to_string(),
        Arc::clone(&loader),
        parent_ctx.clone(),
    ));
    let readiness = Arc::new(LoaderReadiness::new(Arc::clone(&loader)));
    let router = GrpcRouter::new(svc_ctx);
    let srv_cfg = GrpcServerConfig::new(simnet_params(), tls_cfg);
    let mut grpc_server =
        GrpcServer::start(parent_ctx, srv_cfg, readiness, router, vec![grpc_listener])
            .expect("start purse-grpc");

    // 2. Connect GrpcAnchorWallet and start dcrtimed Store + Proxy + mock dcrdata
    let anchor_wallet = Arc::new(
        GrpcAnchorWallet::connect(GrpcWalletConfig::new(
            grpc_addr.to_string(),
            srv_cert,
            cli_cert,
            cli_key,
            pass.to_vec(),
        ))
        .expect("connect GrpcAnchorWallet"),
    );

    let clock_val = Arc::new(AtomicI64::new(1_700_000_200));
    let clk = Arc::clone(&clock_val);
    let store_backend = Arc::new(
        RedbBackend::open(
            &store_dir.join("data"),
            RedbBackendConfig {
                enable_collections: true,
                confirmations: 2,
                max_digests: 20,
                wallet: Some(anchor_wallet as Arc<dyn AnchorWallet>),
                clock: Arc::new(move || clk.load(Ordering::SeqCst)),
                tx_lookup_cache_ttl: Duration::ZERO,
                ..RedbBackendConfig::default()
            },
        )
        .expect("open store backend"),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build e2e tokio runtime");

    let (store_srv, proxy_srv, dcrdata_url, dcrdata_stop, dcrdata_handle) = rt.block_on(async {
        let store_srv = DcrtimedServer::start(
            daemon_config(&store_dir, None, None),
            Logger::silent(),
            Some(Arc::clone(&store_backend) as Arc<dyn Backend>),
        )
        .await
        .expect("start store");
        let store_addr = store_srv.addrs()[0];

        let proxy_srv = DcrtimedServer::start(
            daemon_config(
                &proxy_dir,
                Some(store_addr.to_string()),
                Some(store_dir.join("https.cert")),
            ),
            Logger::silent(),
            None,
        )
        .await
        .expect("start proxy");

        let (dcrdata_url, dcrdata_stop, dcrdata_handle) =
            start_mock_dcrdata(Arc::clone(&net_backend)).await;
        (
            store_srv,
            proxy_srv,
            dcrdata_url,
            dcrdata_stop,
            dcrdata_handle,
        )
    });
    let proxy_addr = proxy_srv.addrs()[0];
    let proxy_cert_path = proxy_dir.join("https.cert");

    // 3. Create 3 sample files to timestamp
    let f1 = tmp.path().join("alpha.txt");
    let f2 = tmp.path().join("beta.txt");
    let f3 = tmp.path().join("gamma.txt");
    let f_tampered = tmp.path().join("tampered.txt");
    fs::write(&f1, b"Decred timestamping test file 1").unwrap();
    fs::write(&f2, b"Decred timestamping test file 2").unwrap();
    fs::write(&f3, b"Decred timestamping test file 3").unwrap();
    fs::write(&f_tampered, b"Decred timestamping TAMPERED file").unwrap();

    let host_str = proxy_addr.ip().to_string();
    let port_str = proxy_addr.port().to_string();
    let cert_str = proxy_cert_path.to_str().unwrap().to_string();
    let f1_s = f1.to_str().unwrap().to_string();
    let f2_s = f2.to_str().unwrap().to_string();
    let f3_s = f3.to_str().unwrap().to_string();
    let f_tampered_s = f_tampered.to_str().unwrap().to_string();
    let proof_v2_path = tmp.path().join("proof_v2.json");
    let proof_v1_path = tmp.path().join("proof_v1.json");
    let proof_v2_s = proof_v2_path.to_str().unwrap().to_string();
    let proof_v1_s = proof_v1_path.to_str().unwrap().to_string();

    let wallet_for_mining = Arc::clone(&wallet);
    let backend_for_flush = Arc::clone(&store_backend);
    let net_for_mining = Arc::clone(&net_backend);
    let clk_for_test = Arc::clone(&clock_val);

    {
        // Upload 2 files via API v2 batch, 1 file via API v1
        let mut out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "2", &f1_s, &f2_s,
            ]),
            &mut out,
        )
        .expect("v2 batch timestamp");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("OK"), "{text}");

        let mut out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "1", &f3_s,
            ]),
            &mut out,
        )
        .expect("v1 timestamp");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("OK"), "{text}");

        // Re-upload f1 via API v2 single form -> Exists
        let mut out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "2", &f1_s,
            ]),
            &mut out,
        )
        .expect("v2 duplicate timestamp");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Exists"), "{text}");

        // Verify f1 BEFORE flush -> Pending flush & servertimestamp != 0
        let mut out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-v", "-json", &f1_s,
            ]),
            &mut out,
        )
        .expect("v2 pre-flush verify");
        let pre: v2::VerifyReply = serde_json::from_slice(&out).unwrap();
        assert_eq!(pre.digest.result, v2::RESULT_OK);
        assert!(pre.digest.server_timestamp > 0);
        assert_eq!(pre.digest.chain_information.chain_timestamp, 0);

        // Advance clock 1 hour and flush store -> broadcasts real SimNet OP_RETURN tx!
        clk_for_test.store(1_700_003_800, Ordering::SeqCst);
        assert_eq!(backend_for_flush.do_flush().expect("do_flush"), 1);

        let published = net_for_mining.take_published();
        assert_eq!(published.len(), 1);
        let anchor_tx = &published[0];

        // Mine 1st confirmation block (1/2 confirmations -> confirming, chaintimestamp == 0)
        let (bh1, hdr1) = append_simnet_block(&wallet_for_mining, 1_700_004_000);
        wallet_for_mining
            .add_transaction_in_block_received(
                &Ctx::background(),
                anchor_tx,
                Some(&bh1),
                i64::from(hdr1.timestamp),
            )
            .expect("confirm anchor tx in block 1");

        let mut out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-v", "-json", &f1_s,
            ]),
            &mut out,
        )
        .expect("v2 confirming verify");
        let conf1: v2::VerifyReply = serde_json::from_slice(&out).unwrap();
        assert_eq!(conf1.digest.chain_information.confirmations, Some(1));
        assert_eq!(conf1.digest.chain_information.min_confirmations, 2);
        assert_eq!(conf1.digest.chain_information.chain_timestamp, 0);

        // Mine 2nd confirmation block (2/2 confirmations -> anchored!)
        let _ = append_simnet_block(&wallet_for_mining, 1_700_004_300);

        // Export API v2 batch proof JSON & API v1 proof JSON
        let mut out_v2 = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "2", "-v", "-json",
                &f1_s, &f2_s, &f3_s,
            ]),
            &mut out_v2,
        )
        .expect("v2 anchored verify");
        let anchored_v2: v2::VerifyBatchReply = serde_json::from_slice(&out_v2).unwrap();
        assert_eq!(anchored_v2.digests.len(), 3);
        for vd in &anchored_v2.digests {
            assert_eq!(vd.result, v2::RESULT_OK);
            assert_eq!(vd.chain_information.chain_timestamp, 1_700_004_000);
            assert!(vd.flush_timestamp > 0);
        }
        fs::write(&proof_v2_s, &out_v2).unwrap();

        let mut out_v1 = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "1", "-v", "-json",
                &f3_s,
            ]),
            &mut out_v1,
        )
        .expect("v1 anchored verify");
        let anchored_v1: v1::VerifyReply = serde_json::from_slice(&out_v1).unwrap();
        assert_eq!(
            anchored_v1.digests[0].chain_information.chain_timestamp,
            1_700_004_000
        );
        fs::write(&proof_v1_s, &out_v1).unwrap();

        // Independent dcrtime_checker verification against mock dcrdata (both v2 & v1 proofs!)
        let mut chk_out = Vec::new();
        run_dcrtime_checker(
            &s(&["-f", &f1_s, "-p", &proof_v2_s, "-h", &dcrdata_url, "-v"]),
            &mut chk_out,
        )
        .expect("dcrtime_checker v2 proof pass");
        let chk_text = String::from_utf8(chk_out).unwrap();
        assert!(chk_text.contains("Proof  OK"), "{chk_text}");
        assert!(chk_text.contains("Anchor OK"), "{chk_text}");

        let mut chk_v1 = Vec::new();
        run_dcrtime_checker(
            &s(&[
                "-f",
                &f3_s,
                "-p",
                &proof_v1_s,
                "-h",
                &dcrdata_url,
                "-api",
                "1",
                "-v",
            ]),
            &mut chk_v1,
        )
        .expect("dcrtime_checker v1 proof pass");
        let chk_v1_text = String::from_utf8(chk_v1).unwrap();
        assert!(chk_v1_text.contains("Anchor OK"), "{chk_v1_text}");

        // dcrtime_checker -api 1 must reject a v2-only single-digest proof object,
        // while -api 2 accepts it.
        let mut out_v2_single = Vec::new();
        run_dcrtime(
            &s(&[
                "-h", &host_str, "-p", &port_str, "-cert", &cert_str, "-api", "2", "-v", "-json",
                &f1_s,
            ]),
            &mut out_v2_single,
        )
        .expect("v2 single anchored verify");
        let proof_v2_single = tmp.path().join("proof_v2_single.json");
        fs::write(&proof_v2_single, &out_v2_single).unwrap();
        let proof_v2_single_s = proof_v2_single.to_str().unwrap().to_string();
        let mut chk_single = Vec::new();
        assert!(
            run_dcrtime_checker(
                &s(&[
                    "-f",
                    &f1_s,
                    "-p",
                    &proof_v2_single_s,
                    "-api",
                    "1",
                    "-offline",
                ]),
                &mut chk_single,
            )
            .is_err(),
            "-api 1 must reject v2-only single-digest proof shape"
        );
        run_dcrtime_checker(
            &s(&[
                "-f",
                &f1_s,
                "-p",
                &proof_v2_single_s,
                "-api",
                "2",
                "-offline",
            ]),
            &mut chk_single,
        )
        .expect("-api 2 must accept v2 single-digest proof");

        // dcrtime -debug prints outgoing request URL/payload while redacting apitoken.
        let mut dbg_out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h",
                &host_str,
                "-p",
                &port_str,
                "-cert",
                &cert_str,
                "-debug",
                "-balance",
                "-apitoken",
                "secret-e2e-token",
            ]),
            &mut dbg_out,
        )
        .expect("debug balance");
        let dbg_text = String::from_utf8(dbg_out).unwrap();
        assert!(dbg_text.contains("[debug] GET"), "{dbg_text}");
        assert!(dbg_text.contains("apitoken=<redacted>"), "{dbg_text}");
        assert!(
            !dbg_text.contains("secret-e2e-token"),
            "debug balance must never print secret token: {dbg_text}"
        );

        // Tampered file must FAIL dcrtime_checker
        let mut dummy = Vec::new();
        assert!(
            run_dcrtime_checker(
                &s(&["-f", &f_tampered_s, "-p", &proof_v2_s, "-h", &dcrdata_url]),
                &mut dummy,
            )
            .is_err()
        );

        // Forged non-member proof (replace digest in proof with tampered file's digest while keeping f1's branch) must FAIL!
        let mut forged: v2::VerifyBatchReply = serde_json::from_slice(&out_v2).unwrap();
        let tampered_hex = encode_hex_lower(&dcrtime_cli::sha256_path(&f_tampered_s).unwrap());
        forged.digests[0].digest = tampered_hex;
        let forged_path = proof_v2_s.replace("proof_v2.json", "forged.json");
        fs::write(&forged_path, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(
            run_dcrtime_checker(
                &s(&["-f", &f_tampered_s, "-p", &forged_path, "-h", &dcrdata_url]),
                &mut dummy,
            )
            .is_err()
        );

        // -balance with valid token (must NOT leak token in stdout — Bug #10 fix!)
        let mut bal_out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h",
                &host_str,
                "-p",
                &port_str,
                "-cert",
                &cert_str,
                "-balance",
                "-apitoken",
                "secret-e2e-token",
            ]),
            &mut bal_out,
        )
        .expect("balance valid token");
        let bal_text = String::from_utf8(bal_out).unwrap();
        assert!(bal_text.contains("Total"), "{bal_text}");
        assert!(
            !bal_text.contains("secret-e2e-token"),
            "leaked apitoken: {bal_text}"
        );

        // -balance with wrong token -> 401 failure
        let mut bad_bal = Vec::new();
        let bad_err = run_dcrtime(
            &s(&[
                "-h",
                &host_str,
                "-p",
                &port_str,
                "-cert",
                &cert_str,
                "-balance",
                "-apitoken",
                "wrong-token",
            ]),
            &mut bad_bal,
        )
        .unwrap_err();
        assert!(bad_err.contains("401"), "{bad_err}");

        // -lastanchor through Proxy
        let mut last_out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h",
                &host_str,
                "-p",
                &port_str,
                "-cert",
                &cert_str,
                "-lastanchor",
            ]),
            &mut last_out,
        )
        .expect("lastanchor");
        let last_text = String::from_utf8(last_out).unwrap();
        assert!(
            last_text.contains(&anchor_tx.tx_hash().to_string()),
            "{last_text}"
        );

        // -lastdigests through Proxy (Bug #1 + #4 + #10 fixes!)
        let mut ld_out = Vec::new();
        run_dcrtime(
            &s(&[
                "-h",
                &host_str,
                "-p",
                &port_str,
                "-cert",
                &cert_str,
                "-lastdigests",
                "-digestsnumber",
                "5",
            ]),
            &mut ld_out,
        )
        .expect("lastdigests");
        let ld_text = String::from_utf8(ld_out).unwrap();
        assert!(ld_text.contains("Anchored at 1700004000"), "{ld_text}");
    }

    rt.block_on(async {
        let _ = dcrdata_stop.send(true);
        let _ = dcrdata_handle.await;
        proxy_srv.shutdown().await;
        store_srv.shutdown().await;
    });
    drop(rt);
    parent_cancel.cancel();
    grpc_server.shutdown();
    let _ = loader.unload_wallet();
}

#[test]
fn e2e_embedded_wallet_init_and_admin_subcommands() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("app");
    let db_dir = tmp.path().join("db");
    let restored_dir = tmp.path().join("restored");
    let dump_file = tmp.path().join("dump.json");

    // 1. dcrtimed initwallet --simnet
    run_initwallet(&s(&[
        "--appdata",
        app_dir.to_str().unwrap(),
        "--walletpass",
        "embedded-pass",
        "--simnet",
    ]))
    .expect("initwallet");

    let simnet_wallet_dir = app_dir.join("wallet").join("simnet");
    assert!(simnet_wallet_dir.join("wallet.redb").is_file());

    // 2. Open EmbeddedPurseWallet with synthetic SimNet backend, fund it, and flush a batch in RedbBackend
    let net_backend = Arc::new(RecordingBackend::default());
    let embedded = Arc::new(
        EmbeddedPurseWallet::open(EmbeddedWalletConfig {
            params: simnet_params(),
            wallet_dir: simnet_wallet_dir,
            passphrase: Zeroizing::new(b"embedded-pass".to_vec()),
            account: 0,
            min_confirmations: 2,
            sync_mode: EmbeddedSyncMode::CustomBackend(
                Arc::clone(&net_backend) as Arc<dyn NetworkBackend>
            ),
        })
        .expect("open embedded wallet"),
    );
    fund_wallet_for_anchoring(embedded.wallet());

    let clock_val = Arc::new(AtomicI64::new(1_700_000_000));
    let clk = Arc::clone(&clock_val);
    let backend = RedbBackend::open(
        &db_dir,
        RedbBackendConfig {
            enable_collections: true,
            confirmations: 1,
            max_digests: 20,
            wallet: Some(Arc::clone(&embedded) as Arc<dyn AnchorWallet>),
            clock: Arc::new(move || clk.load(Ordering::SeqCst)),
            ..RedbBackendConfig::default()
        },
    )
    .expect("open redb");

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let (bucket_ts, _) = backend.put(&[d1, d2]).expect("put");
    clock_val.store(1_700_003_600, Ordering::SeqCst);
    assert_eq!(backend.do_flush().expect("flush"), 1);

    let published = net_backend.take_published();
    assert_eq!(published.len(), 1);
    let (bh, hdr) = append_simnet_block(embedded.wallet(), 1_700_004_000);
    embedded
        .wallet()
        .add_transaction_in_block_received(
            &Ctx::background(),
            &published[0],
            Some(&bh),
            i64::from(hdr.timestamp),
        )
        .expect("confirm tx");

    let got = backend.get(&[d1]).expect("get after confirm");
    assert_eq!(got[0].anchored_timestamp, 1_700_004_000);

    // Close before running offline subcommands
    backend.close();
    drop(backend);

    // 3. dcrtimed dumpdb -> dcrtimed dumpdb --restore -> verify parity
    run_dumpdb(&s(&[
        "--source",
        db_dir.to_str().unwrap(),
        "--destination",
        dump_file.to_str().unwrap(),
    ]))
    .expect("dumpdb");

    run_dumpdb(&s(&[
        "--restore",
        "--source",
        dump_file.to_str().unwrap(),
        "--destination",
        restored_dir.to_str().unwrap(),
    ]))
    .expect("dumpdb restore");

    // 4. dcrtimed fsck --offline on restored DB
    run_fsck(&s(&["--root", restored_dir.to_str().unwrap(), "--offline"])).expect("fsck offline");

    // 5. dcrtimed timestamp on restored DB
    let ts_str = bucket_ts.to_string();
    run_timestamp(&s(&[
        "--root",
        restored_dir.to_str().unwrap(),
        "--timestamp",
        &ts_str,
        "-v",
    ]))
    .expect("timestamp inspect");

    // 6. dcrtimed unflush --reset --yes (clears ChainTimestamp to 0)
    run_unflush(&s(&[
        "--root",
        restored_dir.to_str().unwrap(),
        "--timestamp",
        &ts_str,
        "--reset",
        "--yes",
    ]))
    .expect("unflush reset");

    // 7. dcrtimed unflush --yes (removes FlushRecord + GLOBAL_DIGESTS cleanly)
    run_unflush(&s(&[
        "--root",
        restored_dir.to_str().unwrap(),
        "--timestamp",
        &ts_str,
        "--yes",
    ]))
    .expect("unflush full");

    // 8. Restored DB remains fsck-clean after unflush!
    run_fsck(&s(&["--root", restored_dir.to_str().unwrap(), "--offline"]))
        .expect("fsck after unflush");
}
