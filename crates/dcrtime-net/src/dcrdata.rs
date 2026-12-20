// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! `dcrdata` `/api/tx/{txid}/out` OP_RETURN anchor verifier matching upstream
//! `util/dcrdata.go`.

use dcrtime_api::{
    decode_hex, encode_hex_lower, extract_null_data_merkle_root_v0, is_valid_sha256_hex,
};
use dcrtime_merkle::Digest;
use serde::{Deserialize, Serialize};

use crate::http_client::SyncHttpClient;

/// Subset of `dcrdata/api/types.ScriptPubKey` needed for `OP_RETURN` anchor
/// verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcrdataScriptPubKey {
    /// Hex-encoded script bytes.
    #[serde(default)]
    pub hex: String,
    /// Decoded script type (`"nulldata"` for `OP_RETURN` outputs).
    #[serde(rename = "type", default)]
    pub script_type: String,
}

/// Subset of `dcrdata/api/types.TxOut` returned by `/api/tx/{txid}/out`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DcrdataTxOut {
    /// Output value in DCR.
    #[serde(default)]
    pub value: f64,
    /// Output script version.
    #[serde(default)]
    pub version: u16,
    /// Decoded public-key script metadata (`json:"scriptPubKey"`).
    #[serde(rename = "scriptPubKey", default)]
    pub script_pub_key: DcrdataScriptPubKey,
}

/// Queries `{base_tx_url}{txid}/out` on `dcrdata` and verifies that at least
/// one V0 `nulldata` (`OP_RETURN`) output commits `expected_root`.
///
/// # Errors
///
/// Returns an error on HTTP failure, non-200 status, malformed JSON/script, or
/// if `expected_root` is not found in any `nulldata` output of `txid`.
pub fn verify_dcrdata_anchor(
    client: &SyncHttpClient,
    base_tx_url: &str,
    txid: &str,
    expected_root: &Digest,
) -> Result<(), String> {
    if !is_valid_sha256_hex(txid) || txid.bytes().all(|b| b == b'0') {
        return Err(format!("invalid transaction hash: {txid}"));
    }
    let base = if base_tx_url.ends_with('/') {
        base_tx_url.to_string()
    } else {
        format!("{base_tx_url}/")
    };
    let url = format!("{base}{txid}/out");
    let resp = client.get(&url).map_err(|err| format!("HTTP Get: {err}"))?;
    if resp.status != 200 {
        let body = String::from_utf8_lossy(&resp.body);
        return Err(format!("invalid dcrdata answer: {} {body}", resp.status));
    }

    let tx_outs: Vec<DcrdataTxOut> = serde_json::from_slice(&resp.body)
        .map_err(|err| format!("decode dcrdata response: {err}"))?;

    for tx_out in &tx_outs {
        if tx_out.script_pub_key.script_type != "nulldata" {
            continue;
        }
        let script = decode_hex(&tx_out.script_pub_key.hex)
            .map_err(|err| format!("invalid dcrdata script: {err}"))?;
        let Some(data) = extract_null_data_merkle_root_v0(&script) else {
            return Err("invalid script".to_string());
        };
        if data == *expected_root {
            return Ok(());
        }
    }

    Err(format!(
        "merkle root not found: tx {txid} merkle {}",
        encode_hex_lower(expected_root)
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use dcrtime_api::build_op_return_merkle_script;

    use super::*;

    #[test]
    fn verifies_op_return_anchor_against_local_http_server() {
        let root = [0x42u8; 32];
        let script_hex = encode_hex_lower(&build_op_return_merkle_script(&root));
        let json_body = serde_json::to_string(&vec![
            DcrdataTxOut {
                value: 1.0,
                version: 0,
                script_pub_key: DcrdataScriptPubKey {
                    hex: "76a914000000000000000000000000000000000000000088ac".to_string(),
                    script_type: "pubkeyhash".to_string(),
                },
            },
            DcrdataTxOut {
                value: 0.0,
                version: 0,
                script_pub_key: DcrdataScriptPubKey {
                    hex: script_hex,
                    script_type: "nulldata".to_string(),
                },
            },
        ])
        .expect("serialize");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let body_clone = json_body.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_clone.len(),
                    body_clone
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let client = SyncHttpClient::new(None, false).expect("client");
        let base_url = format!("http://{addr}/api/tx/");
        verify_dcrdata_anchor(&client, &base_url, &"ab".repeat(32), &root).expect("matching root");
        assert!(
            verify_dcrdata_anchor(&client, &base_url, &"ab".repeat(32), &[0x99u8; 32]).is_err()
        );
        handle.join().expect("join");
    }

    #[test]
    fn verify_dcrdata_anchor_rejects_non_hex_txid_without_connecting() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let _srv = std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
                );
            }
        });

        let client = SyncHttpClient::new(None, false).expect("client");
        let base_url = format!("http://{addr}/api/tx/");
        for bad in [
            "../../other/endpoint?k=v#",
            "not-a-txid",
            "",
            &"0".repeat(64),
        ] {
            let err = verify_dcrdata_anchor(&client, &base_url, bad, &[0x42u8; 32])
                .expect_err("malformed txid must fail");
            assert!(
                err.contains("transaction") || err.contains("txid"),
                "expected txid validation error for {bad:?}, got {err}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "malformed txid must be rejected before issuing HTTP requests"
        );
    }
}
