// Copyright (c) 2026 The dcrtime-rs developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Integration tests for both [`EmbeddedPurseWallet`] and [`GrpcAnchorWallet`]
//! against real `dcr-purse` SimNet wallets and a live `purse-grpc` mTLS HTTP/2
//! server.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use dcroxide_chaincfg::simnet_params;
use dcroxide_chainhash::Hash;
use dcroxide_txscript::stdaddr::Address;
use dcroxide_wire::{
    BlockHeader, MAX_BLOCK_HEADER_PAYLOAD, MsgBlock, MsgTx, OutPoint, TxIn, TxOut, TxSerializeType,
};
use dcrtime_api::extract_null_data_merkle_root_v0;
use dcrtime_net::cert::gen_cert_pair_pem;
use dcrtimed_wallet::AnchorWallet;
use dcrtimed_wallet::embedded::{
    EmbeddedPurseWallet, EmbeddedSyncMode, EmbeddedWalletConfig, INSECURE_PUB_PASSPHRASE,
    default_purse_wallet_config,
};
use dcrtimed_wallet::grpc::{GrpcAnchorWallet, GrpcWalletConfig};
use purse_ctx::{Cancel, Ctx};
use purse_dcrutil::Amount;
use purse_errors::{AnyError, Kind, Op, e};
use purse_grpc::{
    GrpcRouter, GrpcServer, GrpcServerConfig, GrpcServiceContext, GrpcTlsConfig, LoaderReadiness,
};
use purse_loader::Loader;
use purse_store::{Hash32, HeaderBytes};
use purse_wallet::{FilterProof, GapPolicy, MixMessage, NetworkBackend, RescanSave, Wallet};
use zeroize::Zeroizing;

#[derive(Default)]
struct RecordingBackend {
    published: Mutex<Vec<MsgTx>>,
}

impl RecordingBackend {
    fn take_published(&self) -> Vec<MsgTx> {
        let mut g = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *g)
    }
}

impl NetworkBackend for RecordingBackend {
    fn blocks(&self, _ctx: &Ctx, _block_hashes: &[Hash]) -> Result<Vec<MsgBlock>, AnyError> {
        Err(e!(Op::new("test.Blocks"), Kind::NotExist, "no blocks").into())
    }

    fn cfilters_v2(
        &self,
        _ctx: &Ctx,
        _block_hashes: &[Hash],
    ) -> Result<Vec<FilterProof>, AnyError> {
        Ok(Vec::new())
    }

    fn publish_transactions(&self, _ctx: &Ctx, txs: &[MsgTx]) -> Result<(), AnyError> {
        let mut g = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.extend(txs.iter().cloned());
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

/// Extends the wallet's main chain by one synthetic SimNet block and returns
/// `(block_hash, block_header)`.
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

/// Funds account 0 with a confirmed 5 DCR UTXO at block height 1, then mines
/// 2 more blocks so the UTXO has 3 confirmations (satisfies `min_confirmations = 2`).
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

#[test]
fn embedded_purse_wallet_constructs_publishes_and_tracks_confirmations() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let wallet_dir = tmp.path().join("wallet");
    let pass = b"test-secret-pass";

    let seed_hex = EmbeddedPurseWallet::init_wallet(simnet_params(), &wallet_dir, pass, None)
        .expect("init embedded wallet");
    assert_eq!(seed_hex.len(), 64);

    let backend = Arc::new(RecordingBackend::default());
    let embedded = EmbeddedPurseWallet::open(EmbeddedWalletConfig {
        params: simnet_params(),
        wallet_dir,
        passphrase: Zeroizing::new(pass.to_vec()),
        account: 0,
        min_confirmations: 2,
        sync_mode: EmbeddedSyncMode::CustomBackend(Arc::clone(&backend) as Arc<dyn NetworkBackend>),
    })
    .expect("open embedded wallet");

    fund_wallet_for_anchoring(embedded.wallet());

    let bal = embedded.get_balance().expect("get balance");
    assert_eq!(bal.total, 500_000_000);
    assert_eq!(bal.spendable, 500_000_000);

    let merkle_root = [0xABu8; 32];
    let tx_hash = embedded
        .construct_and_publish(merkle_root)
        .expect("construct and publish anchor tx");

    let published = backend.take_published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].tx_hash(), tx_hash);
    let found_root = published[0]
        .tx_out
        .iter()
        .find_map(|o| extract_null_data_merkle_root_v0(&o.pk_script));
    assert_eq!(found_root, Some(merkle_root));

    // Unmined lookup returns 0 confirmations.
    let unmined = embedded.lookup_tx(tx_hash).expect("unmined lookup");
    assert_eq!(unmined.confirmations, 0);
    assert_eq!(unmined.timestamp, 0);

    // Mine the published anchor transaction into block 4, then add block 5.
    let (b4_hash, b4_hdr) = append_simnet_block(embedded.wallet(), 1_700_000_240);
    embedded
        .wallet()
        .add_transaction_in_block_received(
            &Ctx::background(),
            &published[0],
            Some(&b4_hash),
            i64::from(b4_hdr.timestamp),
        )
        .expect("mine anchor tx");
    let _ = append_simnet_block(embedded.wallet(), 1_700_000_300);

    let mined = embedded.lookup_tx(tx_hash).expect("mined lookup");
    assert_eq!(mined.confirmations, 2);
    assert_eq!(mined.block_hash, b4_hash);
    assert_eq!(mined.block_height, 4);
    assert_eq!(mined.timestamp, 1_700_000_240);

    // Unknown tx returns -1 confirmations.
    let unknown = embedded.lookup_tx(Hash([0x99u8; 32])).expect("unknown");
    assert_eq!(unknown.confirmations, -1);

    embedded.close();
}

#[test]
fn grpc_anchor_wallet_talks_mtls_h2_to_live_purse_grpc_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let wallet_dir = tmp.path().join("grpc-wallet");
    let pass = b"grpc-secret-pass";

    // Create & fund a real SimNet dcr-purse wallet behind GrpcServer.
    let loader = Arc::new(Loader::new(
        simnet_params(),
        wallet_dir,
        default_purse_wallet_config(),
    ));
    let seed = [0x33u8; 32];
    let wallet = loader
        .create_new_wallet(INSECURE_PUB_PASSPHRASE, pass, Some(&seed))
        .expect("create wallet");
    wallet
        .upgrade_to_slip0044_coin_type()
        .expect("upgrade slip0044");
    let backend = Arc::new(RecordingBackend::default());
    wallet.set_network_backend(Some(Arc::clone(&backend) as Arc<dyn NetworkBackend>));
    fund_wallet_for_anchoring(&wallet);

    // Generate P-521 self-signed server & client mTLS keypairs via certgen.
    let (server_cert, server_key) = gen_cert_pair_pem("dcrwallet", &[]).expect("gen server cert");
    let (client_cert, client_key) =
        gen_cert_pair_pem("dcrtimed-client", &[]).expect("gen client cert");

    let (tls_cfg, added) = GrpcTlsConfig::from_pem(&server_cert, &server_key, Some(&client_cert))
        .expect("grpc tls config");
    assert!(added, "client cert must be added to CA pool");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");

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
    let mut server = GrpcServer::start(parent_ctx, srv_cfg, readiness, router, vec![listener])
        .expect("start GrpcServer");

    // Connect GrpcAnchorWallet over real TCP + P-521 mTLS + HTTP/2.
    let client = GrpcAnchorWallet::connect(GrpcWalletConfig::new(
        addr.to_string(),
        server_cert,
        client_cert,
        client_key,
        pass.to_vec(),
    ))
    .expect("connect GrpcAnchorWallet");

    // 1. Balance query
    let bal = client.get_balance().expect("grpc balance");
    assert_eq!(bal.total, 500_000_000);
    assert_eq!(bal.spendable, 500_000_000);

    // 2. Construct, sign, and publish OP_RETURN anchor tx
    let merkle_root = [0xCDu8; 32];
    let tx_hash = client
        .construct_and_publish(merkle_root)
        .expect("grpc construct_and_publish");
    let published = backend.take_published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].tx_hash(), tx_hash);
    assert_eq!(
        published[0]
            .tx_out
            .iter()
            .find_map(|o| extract_null_data_merkle_root_v0(&o.pk_script)),
        Some(merkle_root)
    );

    // 3. Unmined lookup via ConfirmationNotifications (no half-close EOF race!)
    let unmined = client.lookup_tx(tx_hash).expect("grpc unmined lookup");
    assert_eq!(unmined.confirmations, 0);
    assert_eq!(unmined.timestamp, 0);

    // 4. Mine anchor tx into block 4 and advance to block 6 (3 confirmations)
    let (b4_hash, b4_hdr) = append_simnet_block(&wallet, 1_700_000_240);
    wallet
        .add_transaction_in_block_received(
            &Ctx::background(),
            &published[0],
            Some(&b4_hash),
            i64::from(b4_hdr.timestamp),
        )
        .expect("mine tx");
    let _ = append_simnet_block(&wallet, 1_700_000_300);
    let _ = append_simnet_block(&wallet, 1_700_000_360);

    let mined = client.lookup_tx(tx_hash).expect("grpc mined lookup");
    assert_eq!(mined.confirmations, 3);
    assert_eq!(mined.block_hash, b4_hash);
    assert_eq!(mined.block_height, 4);
    assert_eq!(mined.timestamp, 1_700_000_240);

    // 5. Calling GrpcAnchorWallet from inside a Tokio spawn_blocking thread
    //    (matching dcrtimed handlers) must succeed via the dedicated runtime.
    let client_arc = Arc::new(client);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("tokio rt");
    let c_clone = Arc::clone(&client_arc);
    let (sb_bal, sb_mined) = rt.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let b = c_clone.get_balance().expect("spawn_blocking balance");
            let l = c_clone.lookup_tx(tx_hash).expect("spawn_blocking lookup");
            (b, l)
        })
        .await
        .expect("join spawn_blocking")
    });
    assert!(sb_bal.total > 0 && sb_bal.total < 500_000_000);
    assert_eq!(sb_bal.spendable, sb_bal.total);
    assert_eq!(sb_mined.confirmations, 3);

    client_arc.close();
    parent_cancel.cancel();
    server.shutdown();
    let _ = loader.unload_wallet();
}
