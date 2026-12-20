// Copyright (c) 2026 The dcrtime-rs developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Embedded pure-Rust `dcr-purse` wallet backend for `dcrtimed`.
//!
//! Runs `purse-loader` + `purse-wallet` directly in-process, synchronized via
//! SPV (`purse-spv`, zero external `dcrd` required), `dcrd`/`dcroxide` JSON-RPC
//! (`purse-rpcsync`), or a custom [`purse_wallet::NetworkBackend`] for tests.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_txscript::SIG_HASH_ALL;
use dcroxide_wire::{BlockHeader, Cursor, TxOut};
use dcrtime_api::{build_op_return_merkle_script, encode_hex_lower};
use dcrtime_merkle::Digest;
use purse_ctx::{Cancel, Ctx};
use purse_dcrutil::Amount;
use purse_errors::Kind as PurseKind;
use purse_loader::Loader;
use purse_p2p::AddrBook;
use purse_rpcsync::{
    DEFAULT_RECONNECT_DELAY as DEFAULT_RPC_RECONNECT_DELAY, RpcOptions, rpc_sync_loop,
};
use purse_seed::walletseed::decode_user_input;
use purse_spv::{DEFAULT_SPV_RESTART_DELAY, SpvLoopOptions, spv_sync_loop};
use purse_store::{BirthState, Hash32};
use purse_txrules::{DEFAULT_RELAY_FEE_PER_KB, tx_pays_high_fees};
use purse_wallet::{
    BlockIdentifier, Config as PurseWalletConfig, NetworkBackend, OutputSelectionAlgorithm,
    ProcessRandom, Wallet,
};
use zeroize::Zeroizing;

use crate::{
    AnchorWallet, DEFAULT_WALLET_ACCOUNT, DEFAULT_WALLET_MIN_CONF, TxLookupResult, WalletBalance,
};

/// Default public passphrase matching `dcrwallet` / `dcr-purse`.
pub const INSECURE_PUB_PASSPHRASE: &[u8] = b"public";

/// Safety lookback (24 hours) stamped onto newly created embedded wallet
/// birthdays so SPV skips historical compact filters while tolerating clock
/// skew.
const NEW_WALLET_BIRTHDAY_LOOKBACK_SECS: i64 = 24 * 60 * 60;

/// Chain synchronization mode for [`EmbeddedPurseWallet`].
pub enum EmbeddedSyncMode {
    /// Lightweight SPV synchronization against Decred P2P peers (default).
    Spv {
        /// Optional persistent peer `host[:port]` list (e.g. for simnet or
        /// pinned full nodes).
        persistent_peers: Vec<String>,
    },
    /// Full-node JSON-RPC synchronization against `dcrd` / `dcroxide`.
    Rpc {
        /// Node RPC `host[:port]`.
        host: String,
        /// Default RPC port when `host` omits one.
        default_port: String,
        /// RPC Basic-auth username.
        user: String,
        /// RPC Basic-auth password.
        pass: Zeroizing<String>,
        /// PEM-encoded node TLS certificate (`rpc.cert`).
        cert_pem: Vec<u8>,
    },
    /// Injected [`NetworkBackend`] for deterministic testing without sockets.
    CustomBackend(Arc<dyn NetworkBackend>),
}

/// Configuration for opening an [`EmbeddedPurseWallet`].
pub struct EmbeddedWalletConfig {
    /// Active Decred network parameters (`mainnet`, `testnet3`, `simnet`).
    pub params: Params,
    /// Directory holding `wallet.redb`.
    pub wallet_dir: PathBuf,
    /// Private wallet passphrase used to sign anchor transactions.
    pub passphrase: Zeroizing<Vec<u8>>,
    /// Source wallet account number (defaults to `0`).
    pub account: u32,
    /// Minimum confirmations for UTXO selection and spendable balance (defaults to `2`).
    pub min_confirmations: i32,
    /// Network synchronization backend.
    pub sync_mode: EmbeddedSyncMode,
}

impl EmbeddedWalletConfig {
    /// Creates an SPV embedded wallet config with default account `0` and
    /// `min_confirmations = 2`.
    #[must_use]
    pub fn spv(
        params: Params,
        wallet_dir: PathBuf,
        passphrase: Vec<u8>,
        persistent_peers: Vec<String>,
    ) -> Self {
        Self {
            params,
            wallet_dir,
            passphrase: Zeroizing::new(passphrase),
            account: DEFAULT_WALLET_ACCOUNT,
            min_confirmations: DEFAULT_WALLET_MIN_CONF,
            sync_mode: EmbeddedSyncMode::Spv { persistent_peers },
        }
    }
}

/// Returns the default embedded `purse_wallet::Config` for `dcrtimed`.
#[must_use]
pub fn default_purse_wallet_config() -> PurseWalletConfig {
    PurseWalletConfig {
        gap_limit: 20,
        account_gap_limit: 10,
        relay_fee: Amount(10_000),
        allow_high_fees: false,
        watch_last: 20,
        disable_coin_type_upgrades: false,
        voting_enabled: false,
        mixing_enabled: false,
        manual_tickets: false,
        vsp_max_fee: Amount(5_000_000),
        mix_split_limit: 10,
    }
}

struct UnlockGuard<'a> {
    wallet: &'a Wallet,
    relock: bool,
}

impl<'a> UnlockGuard<'a> {
    fn acquire(wallet: &'a Wallet, passphrase: &[u8]) -> Result<Self, String> {
        let was_locked = wallet.locked();
        if was_locked {
            wallet
                .unlock(passphrase, None)
                .map_err(|err| format!("unlock embedded wallet: {err}"))?;
        }
        Ok(Self {
            wallet,
            relock: was_locked,
        })
    }
}

impl Drop for UnlockGuard<'_> {
    fn drop(&mut self) {
        if self.relock {
            self.wallet.lock();
        }
    }
}

/// Embedded pure-Rust `dcr-purse` anchor wallet.
pub struct EmbeddedPurseWallet {
    _loader: Arc<Loader>,
    wallet: Arc<Wallet>,
    passphrase: Zeroizing<Vec<u8>>,
    account: u32,
    min_confirmations: i32,
    ctx: Ctx,
    cancel: Mutex<Option<Cancel>>,
    sign_lock: Mutex<()>,
    sync_thread: Mutex<Option<JoinHandle<()>>>,
}

impl EmbeddedPurseWallet {
    /// Initializes a brand-new `wallet.redb` inside `wallet_dir` from either a
    /// freshly generated 32-byte random seed or an existing hex / 33-word PGP
    /// mnemonic seed.
    ///
    /// Returns the hex-encoded seed bytes wrapped in [`Zeroizing`].
    ///
    /// # Errors
    ///
    /// Returns an error if `priv_passphrase` is empty, `seed_input` is invalid,
    /// or `wallet.redb` already exists / cannot be written.
    pub fn init_wallet(
        params: Params,
        wallet_dir: &Path,
        priv_passphrase: &[u8],
        seed_input: Option<&str>,
    ) -> Result<Zeroizing<String>, String> {
        if priv_passphrase.is_empty() {
            return Err("private passphrase must not be empty".to_string());
        }
        std::fs::create_dir_all(wallet_dir).map_err(|err| {
            format!(
                "create embedded wallet directory {}: {err}",
                wallet_dir.display()
            )
        })?;

        let (seed_bytes, is_fresh) = match seed_input {
            Some(raw) if !raw.trim().is_empty() => {
                let decoded = decode_user_input(raw.trim())
                    .map_err(|err| format!("decode wallet seed: {err}"))?;
                (Zeroizing::new(decoded.as_bytes().to_vec()), false)
            }
            _ => {
                let mut buf = Zeroizing::new(vec![0u8; 32]);
                getrandom::fill(&mut buf).map_err(|err| format!("OS CSPRNG: {err}"))?;
                (buf, true)
            }
        };

        let loader = Loader::new(
            params,
            wallet_dir.to_path_buf(),
            default_purse_wallet_config(),
        );
        let wallet = loader
            .create_new_wallet(INSECURE_PUB_PASSPHRASE, priv_passphrase, Some(&seed_bytes))
            .map_err(|err| format!("create embedded wallet: {err}"))?;

        wallet
            .upgrade_to_slip0044_coin_type()
            .map_err(|err| format!("upgrade embedded wallet to SLIP-0044: {err}"))?;

        if is_fresh {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let birth = BirthState {
                set_from_height: false,
                set_from_time: true,
                hash: Hash32::default(),
                height: 0,
                time: now_secs.saturating_sub(NEW_WALLET_BIRTHDAY_LOOKBACK_SECS),
            };
            wallet
                .set_birth_state(&birth)
                .map_err(|err| format!("set embedded wallet birthday: {err}"))?;
        }

        let seed_hex = Zeroizing::new(encode_hex_lower(&seed_bytes));
        drop(wallet);
        loader
            .unload_wallet()
            .map_err(|err| format!("close newly created embedded wallet: {err}"))?;
        Ok(seed_hex)
    }

    /// Opens an existing embedded `dcr-purse` wallet from `cfg.wallet_dir` and
    /// starts its configured synchronization loop.
    ///
    /// # Errors
    ///
    /// Returns an error if `wallet.redb` cannot be opened or the sync thread
    /// cannot be spawned.
    pub fn open(cfg: EmbeddedWalletConfig) -> Result<Self, String> {
        let loader = Arc::new(Loader::new(
            cfg.params.clone(),
            cfg.wallet_dir.clone(),
            default_purse_wallet_config(),
        ));
        let wallet = loader
            .open_existing_wallet(INSECURE_PUB_PASSPHRASE)
            .map_err(|err| {
                format!(
                    "open embedded wallet in {}: {err}",
                    cfg.wallet_dir.display()
                )
            })?;

        let (ctx, cancel) = Ctx::background().with_cancel();
        let sync_thread = match cfg.sync_mode {
            EmbeddedSyncMode::Spv { persistent_peers } => {
                let addr_book = Arc::new(AddrBook::new(&cfg.wallet_dir, None));
                let w = Arc::clone(&wallet);
                let sync_ctx = ctx.clone();
                let opts = SpvLoopOptions {
                    dial: None,
                    disable_relay_tx: false,
                    persistent_peers,
                    peer_log: None,
                    sync_log: None,
                    restart_delay: DEFAULT_SPV_RESTART_DELAY,
                };
                let handle = thread::Builder::new()
                    .name("dcrtimed-spv-sync".to_string())
                    .spawn(move || {
                        spv_sync_loop(&sync_ctx, w, addr_book, opts, |_| {});
                    })
                    .map_err(|err| format!("spawn embedded SPV sync thread: {err}"))?;
                Some(handle)
            }
            EmbeddedSyncMode::Rpc {
                host,
                default_port,
                user,
                pass,
                cert_pem,
            } => {
                let w = Arc::clone(&wallet);
                let sync_ctx = ctx.clone();
                let handle = thread::Builder::new()
                    .name("dcrtimed-rpc-sync".to_string())
                    .spawn(move || {
                        rpc_sync_loop(
                            &sync_ctx,
                            w,
                            move || RpcOptions {
                                address: host.clone(),
                                default_port: default_port.clone(),
                                user: user.clone(),
                                pass: pass.as_str().to_string(),
                                ca: cert_pem.clone(),
                                ..RpcOptions::default()
                            },
                            |_| {},
                            DEFAULT_RPC_RECONNECT_DELAY,
                            None,
                        );
                    })
                    .map_err(|err| format!("spawn embedded RPC sync thread: {err}"))?;
                Some(handle)
            }
            EmbeddedSyncMode::CustomBackend(backend) => {
                wallet.set_network_backend(Some(backend));
                None
            }
        };

        Ok(Self {
            _loader: loader,
            wallet,
            passphrase: cfg.passphrase,
            account: cfg.account,
            min_confirmations: cfg.min_confirmations,
            ctx,
            cancel: Mutex::new(Some(cancel)),
            sign_lock: Mutex::new(()),
            sync_thread: Mutex::new(sync_thread),
        })
    }

    /// Returns a reference to the underlying `purse_wallet::Wallet`.
    #[must_use]
    pub fn wallet(&self) -> &Arc<Wallet> {
        &self.wallet
    }
}

impl AnchorWallet for EmbeddedPurseWallet {
    fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String> {
        let net = self
            .wallet
            .network_backend()
            .map_err(|err| format!("embedded wallet network backend unavailable: {err}"))?;

        let outputs = [TxOut {
            value: 0,
            version: 0,
            pk_script: build_op_return_merkle_script(&merkle_root),
        }];

        let mut rng = ProcessRandom;
        let mut authored = self
            .wallet
            .new_unsigned_transaction(
                &outputs,
                DEFAULT_RELAY_FEE_PER_KB,
                self.account,
                self.min_confirmations,
                OutputSelectionAlgorithm::Default,
                None,
                None,
                &mut rng,
            )
            .map_err(|err| format!("embedded ConstructTransaction: {err}"))?;

        if authored.change_index >= 0 {
            let _ = authored.randomize_change_position();
        }

        {
            let _lock = self
                .sign_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _unlock = UnlockGuard::acquire(&self.wallet, &self.passphrase)?;
            let additional = HashMap::new();
            let no_keys = BTreeMap::new();
            let no_redeem = HashMap::new();
            let (sig_errs, res) = self.wallet.sign_transaction(
                &mut authored.tx,
                SIG_HASH_ALL,
                &additional,
                &no_keys,
                &no_redeem,
            );
            res.map_err(|err| format!("embedded SignTransaction: {err}"))?;
            if !sig_errs.is_empty() {
                return Err(format!(
                    "embedded SignTransaction left {} unsigned inputs",
                    sig_errs.len()
                ));
            }
        }

        if !self.wallet.allows_high_fees() {
            let high =
                tx_pays_high_fees(&authored.tx).map_err(|err| format!("check high fees: {err}"))?;
            if high {
                return Err("embedded PublishTransaction refused: high fees".to_string());
            }
        }

        self.wallet
            .publish_transaction(&self.ctx, &authored.tx, net.as_ref())
            .map_err(|err| format!("embedded PublishTransaction: {err}"))
    }

    fn lookup_tx(&self, tx: Hash) -> Result<TxLookupResult, String> {
        let (_summary, confs, block_hash) = match self.wallet.transaction_summary(&tx) {
            Ok(v) => v,
            Err(err) if err.is_kind(PurseKind::NotExist) => {
                return Ok(TxLookupResult {
                    block_hash: Hash::default(),
                    timestamp: 0,
                    confirmations: -1,
                    block_height: 0,
                });
            }
            Err(err) => return Err(format!("embedded lookup tx {tx}: {err}")),
        };

        if confs <= 0 {
            return Ok(TxLookupResult {
                block_hash: Hash::default(),
                timestamp: 0,
                confirmations: confs,
                block_height: 0,
            });
        }

        let Some(bh) = block_hash else {
            return Ok(TxLookupResult {
                block_hash: Hash::default(),
                timestamp: 0,
                confirmations: confs,
                block_height: 0,
            });
        };

        let info = self
            .wallet
            .block_info(BlockIdentifier::Hash(bh))
            .map_err(|err| format!("embedded block_info {bh}: {err}"))?;
        let mut cur = Cursor::new(&info.header);
        let hdr = BlockHeader::decode(&mut cur)
            .map_err(|err| format!("decode saved block header: {err}"))?;
        let block_height = i32::try_from(hdr.height).unwrap_or(i32::MAX);

        Ok(TxLookupResult {
            block_hash: info.hash,
            timestamp: i64::from(hdr.timestamp),
            confirmations: info.confirmations,
            block_height,
        })
    }

    fn get_balance(&self) -> Result<WalletBalance, String> {
        let b = self
            .wallet
            .account_balance(self.account, self.min_confirmations)
            .map_err(|err| format!("embedded account_balance: {err}"))?;
        Ok(WalletBalance {
            total: b.total.0,
            spendable: b.spendable.0,
            unconfirmed: b.unconfirmed.0,
        })
    }

    fn close(&self) {
        if let Some(cancel) = self
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            cancel.cancel();
        }
        if let Some(handle) = self
            .sync_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
        let _ = self._loader.unload_wallet();
    }
}

impl Drop for EmbeddedPurseWallet {
    fn drop(&mut self) {
        AnchorWallet::close(self);
    }
}

#[cfg(test)]
mod tests {
    use dcroxide_chaincfg::simnet_params;

    use super::*;

    #[test]
    fn drop_cancels_sync_thread_and_releases_wallet_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_dir = dir.path().join("wallet");
        EmbeddedPurseWallet::init_wallet(simnet_params(), &wallet_dir, b"drop-test-pass", None)
            .expect("init wallet");

        let make_cfg = || EmbeddedWalletConfig {
            params: simnet_params(),
            wallet_dir: wallet_dir.clone(),
            passphrase: Zeroizing::new(b"drop-test-pass".to_vec()),
            account: 0,
            min_confirmations: 1,
            sync_mode: EmbeddedSyncMode::Spv {
                persistent_peers: Vec::new(),
            },
        };

        let wallet_weak = {
            let w = EmbeddedPurseWallet::open(make_cfg()).expect("open 1");
            Arc::downgrade(&w.wallet)
            // Drop w WITHOUT calling close()!
        };

        assert!(
            wallet_weak.upgrade().is_none(),
            "dropping EmbeddedPurseWallet must cancel/join its sync thread and unload wallet"
        );

        // Because Drop joined the sync thread and unloaded wallet.redb, reopening
        // the same wallet directory immediately must succeed without lock contention.
        let w2 = EmbeddedPurseWallet::open(make_cfg())
            .expect("reopening wallet.redb after Drop must succeed");
        w2.close();
    }
}
