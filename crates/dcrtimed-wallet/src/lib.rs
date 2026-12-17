// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2019 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Wallet anchoring backends for `dcrtimed`.
//!
//! Provides the unified [`AnchorWallet`] trait and two pure-Rust
//! implementations:
//!
//! - [`grpc::GrpcAnchorWallet`]: connects to an external `dcrwallet` or
//!   `dcr-purse` gRPC server over mTLS + HTTP/2 (`walletrpc.WalletService`);
//! - [`embedded::EmbeddedPurseWallet`]: embeds `dcr-purse` directly in-process
//!   with SPV or `dcrd`/`dcroxide` RPC synchronization.

pub mod embedded;
pub mod grpc;

use dcroxide_chainhash::Hash;
use dcrtime_merkle::Digest;

/// Default wallet account number used for anchor transactions.
pub const DEFAULT_WALLET_ACCOUNT: u32 = 0;

/// Default minimum confirmations required for wallet UTXO selection and
/// spendable balance queries (matching upstream `dcrtimewallet.go`).
pub const DEFAULT_WALLET_MIN_CONF: i32 = 2;

/// Transaction confirmation and block metadata returned by
/// [`AnchorWallet::lookup_tx`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxLookupResult {
    /// Block hash containing the transaction (`Hash::default()` if unmined).
    pub block_hash: Hash,
    /// Block header timestamp in UNIX seconds (`0` if unmined).
    pub timestamp: i64,
    /// Transaction confirmations (`0` if unmined, `-1` if unknown/invalid).
    pub confirmations: i32,
    /// Block height containing the transaction (`0` if unmined).
    pub block_height: i32,
}

/// Account balance summary in atoms returned by [`AnchorWallet::get_balance`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalletBalance {
    /// Total account balance in atoms.
    pub total: i64,
    /// Spendable account balance in atoms.
    pub spendable: i64,
    /// Unconfirmed account balance in atoms.
    pub unconfirmed: i64,
}

/// Abstract wallet interface used by `dcrtimed-store` to anchor Merkle roots on
/// the Decred blockchain, look up confirmation timestamps, and report wallet
/// balances.
pub trait AnchorWallet: Send + Sync {
    /// Constructs, signs, and publishes a Decred transaction containing a V0
    /// `OP_RETURN` output committing `merkle_root`, returning its transaction
    /// hash.
    ///
    /// # Errors
    ///
    /// Returns an error if transaction construction, signing, or broadcast
    /// fails.
    fn construct_and_publish(&self, merkle_root: Digest) -> Result<Hash, String>;

    /// Looks up the confirmation count and block header metadata of `tx`.
    ///
    /// # Errors
    ///
    /// Returns an error on wallet/RPC transport failure or malformed replies.
    fn lookup_tx(&self, tx: Hash) -> Result<TxLookupResult, String>;

    /// Retrieves the wallet account's total, spendable, and unconfirmed balance
    /// in atoms.
    ///
    /// # Errors
    ///
    /// Returns an error if the wallet query fails.
    fn get_balance(&self) -> Result<WalletBalance, String>;

    /// Closes underlying connections or stops background wallet sync tasks.
    fn close(&self);
}
