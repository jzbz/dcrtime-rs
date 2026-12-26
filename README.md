# dcrtime-rs

A pure-Rust rewrite of [decred/dcrtime](https://github.com/decred/dcrtime) — a blockchain-anchored SHA-256 timestamping daemon (`dcrtimed`), client CLI (`dcrtime`), and independent proof verifier (`dcrtime_checker`) for Decred.

## Key Properties

- **100% Pure Rust**: `unsafe_code = "forbid"`, `missing_docs = "deny"`, zero C or assembly dependencies (enforced via `deny.toml` and `CC=/bin/false CXX=/bin/false` in CI).
- **Wire-Compatible REST APIs**: Full wire compatibility with upstream `dcrtime` REST API **v1** (`/v1/*`) and **v2** (`/v2/*`, `/version`), JSON/form payloads, CORS headers, and sorted SHA-256 binary Merkle authentication paths.
- **Pure-Rust ACID Storage**: Backed by `redb` (`dcrtime.redb`) with atomic flush/unflush transactions and a `dumpdb` NDJSON stream format wire-compatible with upstream Go `dcrtime_dumpdb` for seamless store migrations.
- **Dual Wallet Anchoring**:
  - **External gRPC wallet** (`--wallethost`): mTLS HTTP/2 client implementing `walletrpc.WalletService`, compatible with both Go `dcrwallet` and pure-Rust `dcr-purse`.
  - **Embedded `dcr-purse` wallet** (`--embeddedwallet`): Runs an in-process pure-Rust Decred wallet synchronized via SPV (`--spvconnect`, zero `dcrd` required) or full-node JSON-RPC (`--dcrdhost`).
- **Consolidated Binaries**: Ships three binaries (`dcrtimed`, `dcrtime`, `dcrtime_checker`), with administrative tools folded into `dcrtimed` subcommands (`dumpdb`, `fsck`, `unflush`, `timestamp`, `initwallet`).

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/dcrtime-merkle` | Sorted SHA-256 binary Merkle tree, Go-compatible `Branch` JSON encoding, and hardened `verify_auth_path` / `verify_digest_inclusion` |
| `crates/dcrtime-api` | Wire-compatible REST API v1/v2 payloads, routes, result codes, UTC bucket timestamp helpers, URL-encoded form codec, and Decred V0 `OP_RETURN` Merkle root script helpers |
| `crates/dcrtime-net` | Pure-Rust P-521 TLS certificate generation (`dcroxide-certgen`), `rustls` + `dcroxide-tlscrypto` client/server TLS (including `certgen` CA-flagged leaf pinning and TLS 1.2 fallback), sync/async HTTP clients, and `dcrdata` anchor verification |
| `crates/dcrtimed-wallet` | `AnchorWallet` trait with `GrpcAnchorWallet` (mTLS HTTP/2 `WalletService`) and `EmbeddedPurseWallet` (in-process `dcr-purse` SPV/RPC) |
| `crates/dcrtimed-store` | ACID `redb` timestamp store (`RedbBackend`), hourly `:00:10 UTC` flusher, Go-compatible `dumpdb`/`--restore`, 3-phase `fsck`, and atomic `unflush` |
| `crates/dcrtimed` | `dcrtimed` HTTPS Store & Proxy daemon, Go-compatible CLI/INI config, subsystem rotating logger (`DCRT`, `DCRW`, `FSBE`), and offline admin subcommands |
| `crates/dcrtime-cli` | `dcrtime` and `dcrtime_checker` command-line clients plus end-to-end integration tests |

## Building

Requires Rust `1.100.0` (pinned in `rust-toolchain.toml`):

```bash
cargo build --release --locked
```

This produces `dcrtimed`, `dcrtime`, and `dcrtime_checker`.

## Running `dcrtimed`

See `docs/sample-dcrtimed.conf` (and `docs/sample-dcrtime.conf` for the CLI) for supported INI options. CLI flags accept both `-flag` and `--flag` forms and override INI values.

### Store Mode — External `dcrwallet` / `dcr-purse` gRPC

```bash
dcrtimed \
  --testnet \
  --listen 127.0.0.1:59152 \
  --wallethost 127.0.0.1:19111 \
  --walletcert /path/to/rpc.cert \
  --cert /path/to/client.pem \
  --key /path/to/client-key.pem \
  --walletpass 'your-wallet-passphrase' \
  --apitoken 'your-secret-balance-token' \
  --enablecollections
```

### Store Mode — Embedded Pure-Rust `dcr-purse` Wallet (SPV)

Initialize a wallet once (prints the generated seed hex, or pass `--seed` to restore an existing hex or 33-word mnemonic seed):

```bash
dcrtimed initwallet --testnet --walletpass 'your-wallet-passphrase'
```

Run `dcrtimed` using the embedded wallet over SPV (or add `--dcrdhost`, `--dcrduser`, `--dcrdpass`, `--dcrdcert` for JSON-RPC sync):

```bash
dcrtimed \
  --testnet \
  --embeddedwallet \
  --walletpass 'your-wallet-passphrase' \
  --apitoken 'your-secret-balance-token' \
  --enablecollections
```

### Public Proxy Mode

Front an internal Store instance without exposing wallet credentials or the database to the public internet:

```bash
dcrtimed \
  --testnet \
  --listen 0.0.0.0:59152 \
  --storehost 127.0.0.1:59153 \
  --storecert /path/to/store/https.cert
```

If neither `--httpscert` nor `--httpskey` exists at startup, `dcrtimed` automatically generates a self-signed P-521 TLS certificate and key pair (with `0600` key permissions on Unix).

## Administration Subcommands

- `dcrtimed dumpdb [--source PATH] [--destination PATH] [--human] [--restore]` — Dump a `dcrtime.redb` store to Go-compatible NDJSON (or `--human` report), or `--restore` a dump into a fresh database.
- `dcrtimed fsck [--root PATH] [-v] [-p] [--fix] [-u URL] [-o] [-f JOURNAL]` — 3-phase integrity check (bucket & flush records + optional `dcrdata` `OP_RETURN` verification, global reverse index, and duplicate scan) with NDJSON action journaling and optional `--fix`.
- `dcrtimed unflush --root PATH --timestamp TS [--reset] [--force] [--yes]` — Reset a bucket's `ChainTimestamp` to `0` (`--reset`) or atomically unflush the bucket and clean its `GLOBAL_DIGESTS` entries.
- `dcrtimed timestamp --root PATH --timestamp TS [-v]` — Inspect a single hourly collection bucket and its flush record.
- `dcrtimed initwallet [--appdata DIR] [--walletdir DIR] --walletpass PASS [--seed SEED] [--testnet|--simnet]` — Create or restore an embedded `dcr-purse` wallet database (`wallet.redb`).

### Migrating from Go `decred/dcrtime`

Export the existing Go filesystem/LevelDB store with upstream `dcrtime_dumpdb`, then restore directly into `dcrtime-rs`:

```bash
dcrtime_dumpdb -source /path/to/go-dcrtime-data > dump.json
dcrtimed dumpdb --restore --source dump.json --destination /path/to/dcrtime-rs-data/mainnet
dcrtimed fsck --root /path/to/dcrtime-rs-data/mainnet --offline
```

`dcrtimed dumpdb --restore` automatically skips the leading `=== Root: ...` line printed by Go `dcrtime_dumpdb`, accepts both Go's 32-byte integer array and hex encodings for transaction hashes, and preserves `FlushRecord.ServerTimestamp`.

## Using `dcrtime` and `dcrtime_checker`

```bash
# Timestamp one or more files (API v2 default)
dcrtime -h 127.0.0.1 -p 59152 -cert https.cert document.pdf

# Verify and export a JSON proof
dcrtime -h 127.0.0.1 -p 59152 -cert https.cert -v -json document.pdf > proof.json

# Independently verify the file hash, Merkle authentication path, and on-chain dcrdata OP_RETURN anchor
dcrtime_checker -f document.pdf -p proof.json -testnet -v

# Query store balance, last anchor, or recent digests
dcrtime -h 127.0.0.1 -p 59152 -cert https.cert -balance -apitoken 'your-secret-balance-token'
dcrtime -h 127.0.0.1 -p 59152 -cert https.cert -lastanchor
dcrtime -h 127.0.0.1 -p 59152 -cert https.cert -lastdigests -digestsnumber 10
```

## Upstream Bugs Fixed

While maintaining REST/JSON/Merkle wire compatibility, `dcrtime-rs` fixes several bugs present in upstream `decred/dcrtime`:

1. **Proxy `/v2/last-digests` routing**: Upstream forwarded `/v2/last-digests` to `/v2/verify/batch`; `dcrtime-rs` forwards to `/v2/last-digests`.
2. **Proxy `/v2/timestamp` and `/v2/verify` form forwarding**: Preserves HTTP method and properly URL-encodes `id`, `digest`, and `timestamp`.
3. **Proxy error passthrough**: Avoids re-reading an exhausted response body and double-wrapping upstream JSON error strings.
4. **`/v2/last-digests` response completeness**: Populates `flushtimestamp` and emits an empty Merkle `Branch` for unflushed buckets.
5. **Unflushed digest lookup**: Populates `servertimestamp` with the bucket timestamp instead of `0`.
6. **Batch `Put` semantics**: Keeps the current bucket timestamp on previous-bucket collisions; `RedbBackend::put` returns `Exists` for intra-batch duplicate digests while the HTTP batch endpoints reject duplicate digests in a single request with HTTP 400.
7. **Database restore**: Preserves `FlushRecord.ServerTimestamp` from `FlushRecordJSON.timestamp`.
8. **Admin `fsck` & `unflush`**: Walks all timestamp buckets chronologically in Phase 3 and transactionally cleans `GLOBAL_DIGESTS` entries during `unflush`.
9. **Hardened Merkle verifier**: Uses exact integer tree height, bounds `num_leaves`, validates trailing flag bits without panicking, and explicitly verifies that the queried digest is among the branch's matched leaves (`verify_digest_inclusion`).
10. **CLI security & output**: Eliminates the `-balance` stdout leak of the request URL containing `apitoken` and formats `-lastdigests` cleanly.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
CARGO_PROFILE_DEV_OVERFLOW_CHECKS=false cargo test --workspace --locked --no-fail-fast
cargo deny check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
CC=/bin/false CXX=/bin/false cargo check --workspace --locked
```

## License

`dcrtime-rs` is licensed under the [ISC License](LICENSE).
